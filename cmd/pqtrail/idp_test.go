package main

import (
	"strings"
	"testing"
)

func TestServerIDPRejectsNonLoopback(t *testing.T) {
	code, _, errs := runCmd(t, "server", "idp", "--listen", "0.0.0.0:8081")
	if code == 0 {
		t.Fatal("non-loopback idp listen accepted")
	}
	if !strings.Contains(errs, "loopback") {
		t.Fatalf("error %q", errs)
	}
}
