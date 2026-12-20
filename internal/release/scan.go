// Package release checks a public export tree and local release artifacts.
package release

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

func forbiddenNeedles() []string {
	return []string{
		"wi" + "ya",
		"/Users/" + "burakerdogan",
		"pqtrail-" + "wt-",
		"GROK-" + "F5",
		"wi" + "ya-strategy",
	}
}

// ScanTree walks root and rejects old project names, personal paths,
// _to_delete, and private key material. Test-only fake keys are allowed.
func ScanTree(root string) error {
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("release: %s is not a directory", root)
	}
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		slash := filepath.ToSlash(rel)
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "node_modules" {
				return filepath.SkipDir
			}
			if base == "_to_delete" || strings.Contains(slash, "/_to_delete") || slash == "_to_delete" {
				return fmt.Errorf("release: forbidden path %s", slash)
			}
			if base == "pqtrail-keys" || slash == "keys" {
				return fmt.Errorf("release: key directory %s", slash)
			}
			return nil
		}
		if err := scanPath(slash); err != nil {
			return err
		}
		return scanFile(path, slash)
	})
}

func scanPath(slash string) error {
	lower := strings.ToLower(slash)
	if strings.Contains(slash, "_to_delete") {
		return fmt.Errorf("release: forbidden path %s", slash)
	}
	if strings.Contains(slash, "pqtrail-keys/") || strings.HasPrefix(slash, "keys/") {
		return fmt.Errorf("release: key path %s", slash)
	}
	base := filepath.Base(slash)
	switch {
	case strings.HasSuffix(lower, ".key"), strings.HasSuffix(lower, ".priv"):
		return fmt.Errorf("release: key file %s", slash)
	case base == "id_rsa", base == "id_ed25519", base == "id_ecdsa":
		return fmt.Errorf("release: key file %s", slash)
	}
	return nil
}

func scanFile(path, slash string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("release: symlink %s", slash)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: path comes from walking the export tree
	if err != nil {
		return err
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		return nil
	}
	text := string(raw)
	lower := strings.ToLower(text)
	for _, needle := range forbiddenNeedles() {
		if strings.Contains(lower, strings.ToLower(needle)) {
			return fmt.Errorf("release: %s contains %q", slash, needle)
		}
	}
	if hasPrivateKeyMaterial(text) {
		return fmt.Errorf("release: %s contains a private key block", slash)
	}
	return nil
}

func hasPrivateKeyMaterial(text string) bool {
	lines := strings.Split(text, "\n")
	inBlock := false
	marked := false
	body := false
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "-----BEGIN ") && strings.Contains(trim, "PRIVATE KEY-----") {
			inBlock = true
			marked = strings.Contains(trim, "TEST-ONLY") || strings.Contains(trim, "TESTONLY")
			body = false
			continue
		}
		if inBlock && strings.HasPrefix(trim, "-----END ") && strings.Contains(trim, "PRIVATE KEY-----") {
			if body && !marked {
				return true
			}
			inBlock = false
			continue
		}
		if !inBlock {
			continue
		}
		if strings.Contains(trim, "TEST-ONLY") || strings.Contains(trim, "TESTONLY") {
			marked = true
		}
		if trim == "" || strings.Contains(trim, "REDACTED") || strings.Contains(trim, "<paste") || trim == "..." {
			continue
		}
		if looksPEMBody(trim) {
			body = true
		}
	}
	return false
}

func looksPEMBody(line string) bool {
	if len(line) < 32 {
		return false
	}
	for _, r := range line {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '=' {
			continue
		}
		return false
	}
	return true
}
