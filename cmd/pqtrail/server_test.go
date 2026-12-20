package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestServerUsage(t *testing.T) {
	for _, line := range []string{
		"pqtrail server migrate --database-url URL",
		"pqtrail server rebuild --database-url URL --log DIR",
		"pqtrail server serve [--listen ADDR] --issuer URL --audience AUD --database-url URL --ed25519 FILE --mldsa65 FILE --checkpoint FILE [--trust-root sha256:HEX] [--log DIR --log-keys DIR --witness-url URL] [--witness VKEYFILE]...",
	} {
		if !strings.Contains(usage, line) {
			t.Fatalf("usage missing %q", line)
		}
	}
	cases := [][]string{
		{"server"},
		{"server", "migrate"},
		{"server", "rebuild"},
		{"server", "rebuild", "--database-url", "postgres://example"},
		{"server", "serve"},
		{"server", "serve", "--issuer", "http://127.0.0.1:9"},
		{"server", "nope"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 2 {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
}

func FuzzCheckpointSize(f *testing.F) {
	f.Add([]byte("pqtrail.local/log\n0\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n"))
	f.Add([]byte("origin\n1\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = checkpointSize(raw)
	})
}
