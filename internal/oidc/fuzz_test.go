package oidc

import (
	"errors"
	"testing"
)

func FuzzCompact(f *testing.F) {
	f.Add("")
	f.Add("a.b.c")
	f.Add("a.b")
	f.Add("@@@.@@@.@@@")
	f.Add("none.none.none")
	f.Fuzz(func(t *testing.T, raw string) {
		parts, err := splitParts(raw)
		if err != nil {
			if !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("split: %v", err)
			}
			return
		}
		header, err := decodeSeg(parts[0])
		if err != nil {
			if !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("header segment: %v", err)
			}
			return
		}
		if _, _, err := readHeader(header); err != nil && !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("header: %v", err)
		}
	})
}
