package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/transparency-dev/tessera/api/layout"

	"pqtrail/internal/cbom"
	"pqtrail/internal/evidence"
	"pqtrail/internal/httpapi"
	"pqtrail/internal/store"
	"pqtrail/internal/verify"
	"pqtrail/internal/witness"
)

// The same digest the store tests start. The reaper is the pinned Ryuk image
// started once per process before postgres.Run; this test terminates Postgres.
const servePostgresImage = "postgres:17@sha256:2c8b5bd9fc09bfde001dd6a6f7cd19294a20be098d555b64c945a1de8a233a49"

// TestWitnessedScanUpload scans with a witness, uploads the package, and
// accepts it. A witness key that did not sign the checkpoint is rejected.
func TestWitnessedScanUpload(t *testing.T) {
	e := newEnv(t)
	useFingerprintCBOM(t)
	wdir := e.root + "/witness"
	if code, _, errs := e.run("witness", "keygen", "--dir", wdir, "--name", "witness.example/w1"); code != 0 {
		t.Fatalf("witness keygen: %s", errs)
	}
	vkeyPath := wdir + "/" + witness.VKeyFile
	vkeyRaw, err := os.ReadFile(vkeyPath) // #nosec G304 -- vkeyPath is under t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	vkey := strings.TrimSpace(string(vkeyRaw))
	key, err := witness.LoadKey(wdir)
	if err != nil {
		t.Fatal(err)
	}
	logVer, err := evidence.LoadVerifier(e.keys)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ws, err := witness.NewServer(witness.Config{
		Key: key, Logs: []*evidence.Verifier{logVer},
		StatePath: wdir + "/state.json", Init: true,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	hs := httptest.NewServer(ws.Handler())
	t.Cleanup(hs.Close)
	e.scan("--witness-url", hs.URL, "--witness", vkeyPath)
	pkg := witnessedPackage(t, e.log, e.bundlePath(), logVer, vkey)

	ctx := context.Background()
	app := appDatabase(t, ctx)
	st, err := store.Open(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	ed, err := os.ReadFile(e.keys + "/" + evidence.Ed25519PubFile) // #nosec G304 -- key dir from t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	ml, err := os.ReadFile(e.keys + "/" + evidence.MLDSA65PubFile) // #nosec G304 -- key dir from t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	cp, err := os.ReadFile(e.keys + "/" + evidence.CheckpointVKey) // #nosec G304 -- key dir from t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	api, issuer, token := serveForUpload(t, st, httpapi.ScanKeys{
		Ed25519PEM:            string(ed),
		MLDSA65PEM:            string(ml),
		CheckpointVerifierKey: strings.TrimSpace(string(cp)),
		Witnesses:             []string{vkey},
	})
	conn, err := pgx.Connect(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	if _, err := conn.Exec(ctx, `INSERT INTO principals (id, issuer, subject) VALUES ('ada', $1, 'ada')`, issuer); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO role_bindings (id, principal_id, project_id, role_name) VALUES ('b1', 'ada', 'proj', 'scanner')`); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"evidencePackage": string(pkg)})
	if err != nil {
		t.Fatal(err)
	}
	status, resp := postEvidence(t, api, token, body)
	if status != http.StatusAccepted || !strings.Contains(resp, `"id":"`) {
		_, ierr := st.IngestScan(ctx, store.IngestScan{
			ProjectID: "proj", Uploader: "ada", Package: pkg,
			Ed25519PEM: string(ed), MLDSA65PEM: string(ml),
			CheckpointVerifierKey: strings.TrimSpace(string(cp)),
			Witnesses:             []string{vkey},
			Now:                   now,
		})
		t.Fatalf("upload %d %s ingest %v", status, resp, ierr)
	}
	var n int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM scans`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("scans %d %v", n, err)
	}

	other := t.TempDir()
	if err := witness.GenerateKeys(other, "witness.example/w2"); err != nil {
		t.Fatal(err)
	}
	otherRaw, err := os.ReadFile(other + "/" + witness.VKeyFile) // #nosec G304 -- temp witness dir.
	if err != nil {
		t.Fatal(err)
	}
	in := store.IngestScan{
		ProjectID: "proj", Uploader: "ada", Package: pkg,
		Ed25519PEM: string(ed), MLDSA65PEM: string(ml),
		CheckpointVerifierKey: strings.TrimSpace(string(cp)),
		Witnesses:             []string{strings.TrimSpace(string(otherRaw))},
		Now:                   now,
	}
	if _, err := st.IngestScan(ctx, in); err == nil || !strings.Contains(err.Error(), "not from a trusted key") {
		t.Fatalf("unknown witness: %v", err)
	}
	in.Witnesses = nil
	if _, err := st.IngestScan(ctx, in); err == nil || !strings.Contains(err.Error(), "not from a trusted key") {
		t.Fatalf("no witness: %v", err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM scans`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("scans after rejection %d %v", n, err)
	}
}

func witnessedPackage(t *testing.T, logDir, bundlePath string, v *evidence.Verifier, witnessVKey string) []byte {
	t.Helper()
	bundle, err := os.ReadFile(bundlePath) // #nosec G304 -- bundlePath is under t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := v.WithWitness(witnessVKey)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string][]byte{}
	if _, err := verify.Verify(context.Background(), bundle, tileReader{root: logDir, seen: seen}, trusted); err != nil {
		t.Fatal(err)
	}
	var cp []byte
	var tiles []verify.Tile
	for path, b := range seen {
		if path == layout.CheckpointPath {
			cp = b
			continue
		}
		tiles = append(tiles, verify.Tile{Path: path, Bytes: b})
	}
	if len(cp) == 0 || len(tiles) == 0 {
		t.Fatalf("checkpoint %d tiles %d", len(cp), len(tiles))
	}
	pkg, err := verify.BuildPackage(bundle, cp, tiles, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return pkg
}

type tileReader struct {
	root string
	seen map[string][]byte
}

func (r tileReader) Read(_ context.Context, p string) ([]byte, error) {
	if p == "" || strings.Contains(p, "..") || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return nil, os.ErrNotExist
	}
	b, err := os.ReadFile(r.root + "/" + p) // #nosec G304 -- root is the temp log directory.
	if err != nil {
		return nil, err
	}
	if r.seen != nil {
		r.seen[p] = bytes.Clone(b)
	}
	return b, nil
}

func appDatabase(t *testing.T, ctx context.Context) string {
	t.Helper()
	if err := startPinnedRyukOnce(); err != nil {
		t.Fatal(err)
	}
	ctr, err := postgres.Run(ctx, servePostgresImage,
		postgres.BasicWaitStrategies(),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("pqtrail-test"),
		postgres.WithDatabase("pqtrail"),
		onHostPort(),
	)
	// Before the error check: a container that started but never got ready
	// is returned together with the error.
	t.Cleanup(func() {
		if ctr == nil {
			return
		}
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = ctr.Terminate(cctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	admin, err := ctr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `ALTER ROLE pqtrail_app WITH LOGIN PASSWORD 'pqtrail-test'`); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("pqtrail_app", "pqtrail-test")
	app := u.String()
	t.Cleanup(func() { migrateTrustByApp.Delete(app) })
	return app
}

// onHostPort publishes Postgres on a loopback port that is free on the host.
// The Docker daemon's own choice does not look at the host. The port lies
// below the ephemeral ranges of macOS (49152) and Linux (32768), so the kernel
// does not hand it to another socket before Docker binds it.
func onHostPort() testcontainers.CustomizeRequestOption {
	return func(req *testcontainers.GenericContainerRequest) error {
		port, err := freeHostPort()
		if err != nil {
			return err
		}
		return testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
			hc.PortBindings = network.PortMap{network.MustParsePort("5432/tcp"): {{
				HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: strconv.Itoa(port),
			}}}
		})(req)
	}
}

// freeHostPort walks the range from a random start and returns the first port
// this host can bind. The random start keeps parallel test binaries apart.
func freeHostPort() (int, error) {
	const first, count = 20000, 12000
	n, err := rand.Int(rand.Reader, big.NewInt(count))
	if err != nil {
		return 0, err
	}
	for i := range count {
		port := first + (int(n.Int64())+i)%count
		l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		return port, l.Close()
	}
	return 0, errors.New("no free host port")
}

func serveForUpload(t *testing.T, st *store.Store, keys httpapi.ScanKeys) (api, issuer, token string) {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var iss *httptest.Server
	iss = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": iss.URL, "jwks_uri": iss.URL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{uploadJWK(&rsaKey.PublicKey)}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(iss.Close)
	srv, err := httpapi.New(httpapi.Config{
		Issuer: iss.URL, Audience: "pqtrail",
		Now:       func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) },
		Directory: st, Resources: uploadResources{}, Inventory: st, Keys: keys,
	})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return hs.URL, iss.URL, uploadToken(t, rsaKey, iss.URL)
}

type uploadResources struct{}

func (uploadResources) ProjectForApprovalRequest(context.Context, string) (string, bool) {
	return "", false
}
func (uploadResources) ProjectForApproval(context.Context, string) (string, bool) {
	return "", false
}
func (uploadResources) ProjectForScan(context.Context, string) (string, bool) { return "", false }

func postEvidence(t *testing.T, api, token string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, api+"/v1/projects/proj/scans", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", "scan-1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, buf.String()
}

func uploadJWK(pub *rsa.PublicKey) map[string]string {
	return map[string]string{
		"kty": "RSA", "kid": "k", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(new(big.Int).SetInt64(int64(pub.E)).Bytes()),
	}
}

func uploadToken(t *testing.T, key *rsa.PrivateKey, issuer string) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(
		`{"iss":"` + issuer + `","sub":"ada","aud":"pqtrail","exp":4102444800}`,
	))
	sum := sha256.Sum256([]byte(header + "." + payload))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return header + "." + payload + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// useFingerprintCBOM points the scan at a CBOM the inventory can fingerprint.
// The store reads pqtrail:ruleContent and a snippet hash; the stock fixture has neither.
func useFingerprintCBOM(t *testing.T) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(wd, "testdata", "fake.cbom.json")) // #nosec G304 -- fixture next to the test.
	if err != nil {
		t.Fatal(err)
	}
	bom, err := cbom.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	ruleSum := sha256.Sum256([]byte("rule"))
	content := "sha256:" + hex.EncodeToString(ruleSum[:])
	snipSum := sha256.Sum256([]byte("snippet"))
	snippet := "sha256:" + hex.EncodeToString(snipSum[:])
	for i := range bom.Components {
		c := &bom.Components[i]
		if c.CryptoProperties == nil {
			continue
		}
		c.Properties = append(c.Properties,
			cbom.Property{Name: cbom.PropSource, Value: "jsts"},
			cbom.Property{Name: "pqtrail:ruleContent", Value: content},
		)
		if c.Evidence == nil {
			continue
		}
		for j := range c.Evidence.Occurrences {
			o := &c.Evidence.Occurrences[j]
			if strings.Contains(o.AdditionalContext, "pqtrail:snippet=") {
				continue
			}
			if o.AdditionalContext != "" {
				o.AdditionalContext += " "
			}
			o.AdditionalContext += "pqtrail:snippet=" + snippet
		}
	}
	out, err := cbom.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cbomPath := filepath.Join(dir, "cbom.json")
	if err := os.WriteFile(cbomPath, out, 0o600); err != nil {
		t.Fatal(err)
	}
	script := "import fs from 'node:fs';\n" +
		"if (process.argv[2] !== 'scan' || !process.argv[3]) { process.stderr.write('usage: scan <root>\\n'); process.exit(2); }\n" +
		"const p = process.env.PQTRAIL_TEST_CBOM;\n" +
		"if (!p) { process.stderr.write('PQTRAIL_TEST_CBOM is unset\\n'); process.exit(1); }\n" +
		"process.stdout.write(fs.readFileSync(p));\n"
	scanner := filepath.Join(dir, "scanner.mjs")
	if err := os.WriteFile(scanner, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PQTRAIL_SCANNER_JSTS", scanner)
	t.Setenv("PQTRAIL_TEST_CBOM", cbomPath)
}
