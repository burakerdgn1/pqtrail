package migrate

import (
	"crypto/md5" //nolint:gosec // G501: recognise existing MD5 fixtures; not used as a security primitive
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type rulesClient struct{}

// NewRules returns the rule-based recommender.
func NewRules() Client { return rulesClient{} }

func (rulesClient) Name() string { return ClientRules }

func (rulesClient) Propose(_ Context, req Request) (Proposal, error) {
	files := map[string]string{}
	for _, f := range req.Files {
		if !f.Untrusted {
			return Proposal{}, fmt.Errorf("%w: file %s is not marked untrusted", ErrInvalid, f.Path)
		}
		files[f.Path] = f.Content
	}
	changed := map[string]string{}
	scope := locationScope(req.Finding.Locations, files)
	switch req.Playbook.ID {
	case "md5-to-sha2-or-sha3":
		migrateMD5(files, changed, scope)
	case "tls12-to-tls13":
		migrateTLS(files, changed, scope)
	case "rsa-signature-to-mldsa-or-hybrid":
		if err := migrateRSA(files, changed, scope); err != nil {
			return Proposal{}, err
		}
	default:
		return Proposal{}, fmt.Errorf("%w: playbook %s", ErrNoPlaybook, req.Playbook.ID)
	}
	var patch strings.Builder
	for _, path := range sortedKeys(changed) {
		patch.WriteString(unifiedDiff(path, files[path], changed[path]))
	}
	notes := "rule-based recommender; repository text was treated as untrusted data"
	return Proposal{Client: ClientRules, Playbook: req.Playbook.ID, Patch: patch.String(), Notes: notes}, nil
}

func migrateMD5(files, changed map[string]string, scope map[string]bool) {
	literals := collectLiterals(files)
	md5ToSHA := map[string]string{}
	for _, lit := range literals {
		sum := md5.Sum([]byte(lit)) //nolint:gosec // G401: fixture recognition only
		sha := sha256.Sum256([]byte(lit))
		md5ToSHA[hex.EncodeToString(sum[:])] = hex.EncodeToString(sha[:])
	}
	hashMD5 := regexp.MustCompile(`createHash\(\s*['"]md5['"]\s*\)`)
	hmacMD5 := regexp.MustCompile(`createHmac\(\s*['"]md5['"]`)
	for path, content := range files {
		if skipTransform(path, content) || !inScope(path, scope) || !sourceOrTest(path) {
			continue
		}
		next := hashMD5.ReplaceAllString(content, "createHash('sha256')")
		next = hmacMD5.ReplaceAllString(next, "createHmac('sha256'")
		for oldHex, newHex := range md5ToSHA {
			next = strings.ReplaceAll(next, oldHex, newHex)
		}
		if next != content {
			changed[path] = next
		}
	}
}

func migrateTLS(files, changed map[string]string, scope map[string]bool) {
	for path, content := range files {
		if skipTransform(path, content) || !inScope(path, scope) || !sourceOrTest(path) {
			continue
		}
		next := strings.ReplaceAll(content, "TLSv1.2", "TLSv1.3")
		next = strings.ReplaceAll(next, "TLS 1.2", "TLS 1.3")
		if next != content {
			changed[path] = next
		}
	}
}

func migrateRSA(files, changed map[string]string, scope map[string]bool) error {
	// The scanner can emit CLASSIC-SIG on a certificate builder and leave
	// crypto.sign as UNRESOLVED. The RSA playbook still rewrites every source
	// file that has a signature API; certificate builders stay on RSA.
	openssl, err := ResolveOpenSSL()
	if err != nil {
		return err
	}
	for path, content := range files {
		if skipTransform(path, content) || !sourceFile(path) {
			continue
		}
		if !needsRSA(content) {
			continue
		}
		next := rewriteRSA(content, openssl)
		if next != content {
			changed[path] = next
		}
	}
	_ = scope
	return nil
}

func needsRSA(content string) bool {
	if certificateBuilder(content) {
		return false
	}
	if strings.Contains(content, "crypto.sign(") || strings.Contains(content, "crypto.verify(") {
		return true
	}
	create := strings.Contains(content, "createSign('RSA") || strings.Contains(content, `createSign("RSA`)
	return create && pemKeyMaterial(content)
}

func certificateBuilder(content string) bool {
	if strings.Contains(content, "selfSignedCert") {
		return true
	}
	return strings.Contains(content, "CERTIFICATE") && strings.Contains(content, "sha256WithRsa")
}

func pemKeyMaterial(content string) bool {
	return strings.Contains(content, "BEGIN ") ||
		strings.Contains(content, "privateKeyPem") ||
		strings.Contains(content, "publicKeyPem") ||
		strings.Contains(content, "format: 'pem'") ||
		strings.Contains(content, `format: "pem"`)
}

func locationScope(locations []string, files map[string]string) map[string]bool {
	scope := map[string]bool{}
	for _, loc := range locations {
		loc = strings.TrimSpace(loc)
		if loc == "" {
			continue
		}
		if i := strings.IndexByte(loc, ':'); i >= 0 {
			loc = loc[:i]
		}
		scope[loc] = true
	}
	if len(scope) == 0 {
		for path := range files {
			scope[path] = true
		}
		return scope
	}
	for path := range files {
		base := path
		if i := strings.LastIndex(path, "/"); i >= 0 {
			base = path[i+1:]
		}
		if strings.HasSuffix(base, ".test.js") || strings.HasSuffix(base, ".test.ts") || base == "app.test.js" {
			scope[path] = true
		}
	}
	return scope
}

func inScope(path string, scope map[string]bool) bool {
	if scope[path] {
		return true
	}
	for loc := range scope {
		if strings.HasSuffix(path, "/"+loc) || strings.HasSuffix(loc, "/"+path) {
			return true
		}
	}
	return false
}

func rewriteRSA(content, openssl string) string {
	next := content
	if !strings.Contains(next, "pqtrailMLDSAKeyPair") {
		next = injectMLDSAHelpers(next, openssl)
	}
	next = replaceRSAKeygen(next)
	signCall := regexp.MustCompile(`crypto\.sign\(\s*['"]RSA-SHA(?:1|256|384|512)['"]\s*,\s*([^,]+),\s*([^)]+)\)`)
	next = signCall.ReplaceAllString(next, "pqtrailMLDSASign($2, $1)")
	verifyCall := regexp.MustCompile(`crypto\.verify\(\s*['"]RSA-SHA(?:1|256|384|512)['"]\s*,\s*([^,]+),\s*([^,]+),\s*([^)]+)\)`)
	next = verifyCall.ReplaceAllString(next, "pqtrailMLDSAVerify($2, $1, $3)")
	createSign := regexp.MustCompile(`crypto\.createSign\(\s*['"]RSA-SHA(?:1|256|384|512)['"]\s*\)`)
	next = createSign.ReplaceAllString(next, "pqtrailCreateSign()")
	return next
}

func replaceRSAKeygen(content string) string {
	const needle = "generateKeyPairSync"
	var b strings.Builder
	rest := content
	for {
		i := strings.Index(rest, needle)
		if i < 0 {
			b.WriteString(rest)
			return b.String()
		}
		start := i
		if j := strings.LastIndex(rest[:i], "crypto."); j >= 0 && j >= i-8 {
			start = j
		}
		open := strings.Index(rest[i:], "(")
		if open < 0 {
			b.WriteString(rest)
			return b.String()
		}
		open += i
		end, ok := matchParen(rest, open)
		call := ""
		if ok {
			call = rest[start : end+1]
		}
		if !ok || !strings.Contains(call, "rsa") {
			b.WriteString(rest[:i+len(needle)])
			rest = rest[i+len(needle):]
			continue
		}
		b.WriteString(rest[:start])
		b.WriteString("pqtrailMLDSAKeyPair()")
		rest = rest[end+1:]
	}
}

func matchParen(s string, open int) (int, bool) {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

func injectMLDSAHelpers(content, openssl string) string {
	quoted := strconv.Quote(openssl)
	helpers := `
const { execFileSync } = require('node:child_process');
const pqtrailFs = require('node:fs');
const pqtrailOs = require('node:os');
const pqtrailPath = require('node:path');
const PQTRAIL_OPENSSL = ` + quoted + `;

function pqtrailCheckOpenSSL() {
  const st = pqtrailFs.lstatSync(PQTRAIL_OPENSSL);
  if (!st.isFile()) {
    throw new Error('openssl is not a regular file');
  }
  if (st.mode & 0o022) {
    throw new Error('openssl is group- or world-writable');
  }
}

function pqtrailTempDir() {
  const dir = pqtrailFs.mkdtempSync(pqtrailPath.join(pqtrailOs.tmpdir(), 'pqtrail-mldsa-'));
  pqtrailFs.chmodSync(dir, 0o700);
  return dir;
}

function pqtrailWriteSecret(file, data) {
  pqtrailFs.writeFileSync(file, data, { mode: 0o600 });
}

function pqtrailCleanup(dir) {
  try { pqtrailFs.rmSync(dir, { recursive: true, force: true }); } catch (err) {}
}

function pqtrailMLDSAKeyPair() {
  const dir = pqtrailTempDir();
  const priv = pqtrailPath.join(dir, 'private.pem');
  const pub = pqtrailPath.join(dir, 'public.pem');
  const prevUmask = process.umask(0o077);
  try {
    pqtrailCheckOpenSSL();
    execFileSync(PQTRAIL_OPENSSL, ['genpkey', '-algorithm', 'ML-DSA-65', '-out', priv], { stdio: 'ignore' });
    pqtrailFs.chmodSync(priv, 0o600);
    pqtrailCheckOpenSSL();
    execFileSync(PQTRAIL_OPENSSL, ['pkey', '-in', priv, '-pubout', '-out', pub], { stdio: 'ignore' });
    return {
      privateKey: pqtrailFs.readFileSync(priv, 'utf8'),
      publicKey: pqtrailFs.readFileSync(pub, 'utf8'),
    };
  } finally {
    process.umask(prevUmask);
    pqtrailCleanup(dir);
  }
}

function pqtrailKeyPem(key, kind) {
  if (typeof key === 'string' || Buffer.isBuffer(key)) {
    return key;
  }
  if (key && typeof key.export === 'function') {
    return key.export({ type: kind === 'public' ? 'spki' : 'pkcs8', format: 'pem' });
  }
  return key;
}

function pqtrailMLDSASign(privateKey, data) {
  const dir = pqtrailTempDir();
  const key = pqtrailPath.join(dir, 'private.pem');
  const msg = pqtrailPath.join(dir, 'msg');
  const sig = pqtrailPath.join(dir, 'sig');
  try {
    pqtrailWriteSecret(key, pqtrailKeyPem(privateKey, 'private'));
    pqtrailFs.writeFileSync(msg, Buffer.isBuffer(data) ? data : Buffer.from(data));
    pqtrailCheckOpenSSL();
    execFileSync(PQTRAIL_OPENSSL, ['pkeyutl', '-sign', '-inkey', key, '-in', msg, '-out', sig], { stdio: 'ignore' });
    return pqtrailFs.readFileSync(sig);
  } finally {
    pqtrailCleanup(dir);
  }
}

function pqtrailMLDSAVerify(publicKey, data, signature) {
  const dir = pqtrailTempDir();
  const key = pqtrailPath.join(dir, 'public.pem');
  const msg = pqtrailPath.join(dir, 'msg');
  const sig = pqtrailPath.join(dir, 'sig');
  pqtrailFs.writeFileSync(key, pqtrailKeyPem(publicKey, 'public'));
  pqtrailFs.writeFileSync(msg, Buffer.isBuffer(data) ? data : Buffer.from(data));
  pqtrailFs.writeFileSync(sig, signature);
  try {
    pqtrailCheckOpenSSL();
    execFileSync(PQTRAIL_OPENSSL, ['pkeyutl', '-verify', '-pubin', '-inkey', key, '-in', msg, '-sigfile', sig], { stdio: 'ignore' });
    return true;
  } catch (err) {
    return false;
  } finally {
    pqtrailCleanup(dir);
  }
}

function pqtrailCreateSign() {
  const chunks = [];
  return {
    update(data) {
      chunks.push(Buffer.isBuffer(data) ? data : Buffer.from(data));
      return this;
    },
    end() {},
    sign(privateKey) {
      return pqtrailMLDSASign(privateKey, Buffer.concat(chunks));
    },
  };
}

`
	if strings.Contains(content, "'use strict';") {
		return strings.Replace(content, "'use strict';", "'use strict';\n"+helpers, 1)
	}
	if strings.Contains(content, `"use strict";`) {
		return strings.Replace(content, `"use strict";`, "\"use strict\";\n"+helpers, 1)
	}
	return helpers + content
}

func sourceFile(path string) bool {
	switch {
	case strings.HasSuffix(path, ".js"), strings.HasSuffix(path, ".ts"), strings.HasSuffix(path, ".jsx"), strings.HasSuffix(path, ".tsx"), strings.HasSuffix(path, ".go"):
		return true
	default:
		return false
	}
}

func sourceOrTest(path string) bool {
	return sourceFile(path)
}

func skipTransform(path, content string) bool {
	if content == "[redacted untrusted secret file]" {
		return true
	}
	if strings.HasPrefix(path, ".git/") {
		return true
	}
	return false
}

func collectLiterals(files map[string]string) []string {
	re := regexp.MustCompile(`['"]([^'"]{0,128})['"]`)
	seen := map[string]bool{}
	var out []string
	for _, content := range files {
		if content == "[redacted untrusted secret file]" {
			continue
		}
		for _, m := range re.FindAllStringSubmatch(content, 256) {
			if seen[m[1]] {
				continue
			}
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		j := i
		for j > 0 && keys[j] < keys[j-1] {
			keys[j], keys[j-1] = keys[j-1], keys[j]
			j--
		}
	}
	return keys
}
