package verify_test

import (
	"context"
	"errors"
	"testing"

	"github.com/transparency-dev/merkle/rfc6962"

	"pqtrail/internal/verify"
)

type noFiles struct{}

func (noFiles) Read(context.Context, string) ([]byte, error) { return nil, errors.New("no such file") }

func TestRevocationsOfChecksItsInput(t *testing.T) {
	empty := rfc6962.DefaultHasher.EmptyRoot()
	const digest = "sha256:00"
	if got, err := verify.RevocationsOf(t.Context(), noFiles{}, &verify.Checkpoint{Root: empty}, digest); err != nil || got != nil {
		t.Errorf("empty log: %v, %v", got, err)
	}
	for _, tc := range []struct {
		name string
		f    verify.Fetcher
		cp   *verify.Checkpoint
		want error
	}{
		{"no checkpoint", noFiles{}, nil, verify.ErrLogRead},
		{"no log", nil, &verify.Checkpoint{Root: empty}, verify.ErrLogRead},
		{"empty log with another root", noFiles{}, &verify.Checkpoint{Root: make([]byte, 32)}, verify.ErrLogEntryMismatch},
		{"unreadable log", noFiles{}, &verify.Checkpoint{Size: 1, Root: empty}, verify.ErrLogRead},
		{"log too large", noFiles{}, &verify.Checkpoint{Size: 1 << 40, Root: empty}, verify.ErrIndexOutOfRange},
	} {
		if _, err := verify.RevocationsOf(t.Context(), tc.f, tc.cp, digest); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}
