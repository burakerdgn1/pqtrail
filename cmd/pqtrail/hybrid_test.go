package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hybrid judges the group with the current pack unless --policy names another
// version.
func TestHybridPolicyFlag(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	srv.StartTLS()
	defer srv.Close()
	targets := filepath.Join(t.TempDir(), "targets.json")
	body := fmt.Sprintf(`{"version":"pqtrail-targets/v0.1","authorization":"local test server","targets":[{"host":"127.0.0.1","port":%d,"allowPrivate":true}]}`,
		srv.Listener.Addr().(*net.TCPAddr).Port)
	if err := os.WriteFile(targets, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"hybrid", "--tls-targets", targets, "--policy-root", filepath.Join("..", "..", "policy"), "--date", "2026-12-25"}

	const usable, notListed = "evaluated TR02102-2-GROUP-HYBRID-USABLE info", "evaluated TR02102-2-GROUP-NOT-LISTED low"
	for _, tc := range []struct {
		flags      []string
		want, miss string
	}{
		{nil, usable, notListed},
		{[]string{"--policy", "tr-02102-2@2026-01.1"}, usable, notListed},
		{[]string{"--policy", "tr-02102-2@2026-01"}, notListed, usable},
	} {
		code, out, errs := runCLI(t, append(args, tc.flags...)...)
		if code != 0 || !strings.Contains(out, tc.want) || strings.Contains(out, tc.miss) {
			t.Errorf("%v: exit %d, want %q\n%s%s", tc.flags, code, tc.want, out, errs)
		}
	}
	for _, bad := range []string{"tr-02102-2", "tr-02102-1@2026-01", "tr-02102-2@2025-01", "../tr-02102-2@2026-01"} {
		if code, out, _ := runCLI(t, append(args, "--policy", bad)...); code == 0 {
			t.Errorf("--policy %s accepted:\n%s", bad, out)
		}
	}
}
