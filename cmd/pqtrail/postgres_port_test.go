package main

import (
	"net/url"
	"strings"
	"testing"
)

// Docker Desktop picks a dynamic host port without asking the host. When that
// port is taken there, the container still starts but nothing listens, and the
// test waits until it times out. The test has to name a port the host has free.
func TestPostgresPortIsCheckedOnTheHost(t *testing.T) {
	u, err := url.Parse(appDatabase(t, t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	id, err := docker(t.Context(), "ps", "-q", "--filter", "publish="+u.Port())
	if err != nil {
		t.Fatal(err)
	}
	got, err := docker(t.Context(), "inspect", "--format",
		`{{range $p, $b := .HostConfig.PortBindings}}{{range $b}}{{$p}}={{.HostPort}} {{end}}{{end}}`, strings.TrimSpace(id))
	if err != nil {
		t.Fatal(err)
	}
	if want := "5432/tcp=" + u.Port(); strings.TrimSpace(got) != want {
		t.Fatalf("requested port binding %q, want only %q", strings.TrimSpace(got), want)
	}
}
