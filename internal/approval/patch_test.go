package approval

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"pqtrail/internal/evidence"
)

func patchAction(digest string) Action {
	return Action{Type: "apply-patch", ParametersDigest: digest, Target: "repo"}
}

func TestBindPatchIsSHA256OfBytes(t *testing.T) {
	patch := []byte("diff --git a/x b/x\n")
	got := BindPatch(patch)
	sum := sha256.Sum256(patch)
	want := "sha256:" + hex.EncodeToString(sum[:])
	if got != want {
		t.Fatalf("BindPatch %s want %s", got, want)
	}
	if got != evidence.DigestOf(patch) {
		t.Fatalf("BindPatch diverged from DigestOf: %s", got)
	}
	if BindPatch(nil) != BindPatch([]byte{}) {
		t.Fatal("nil and empty patch must hash the same empty byte string")
	}
	if BindPatch(patch) == BindPatch([]byte("diff --git a/x b/x\n ")) {
		t.Fatal("changed patch bytes must change the digest")
	}
}

func TestCheckPatchAcceptsMatchingDigest(t *testing.T) {
	patch := []byte("patch-v1")
	if err := CheckPatch(patchAction(BindPatch(patch)), patch); err != nil {
		t.Fatal(err)
	}
}

func TestCheckPatchRejectsChangedPatch(t *testing.T) {
	original := []byte("patch-v1")
	action := patchAction(BindPatch(original))
	err := CheckPatch(action, []byte("patch-v2"))
	if !errors.Is(err, ErrParameters) {
		t.Fatalf("changed patch: %v", err)
	}
}

func TestCheckPatchRejectsMalformedAction(t *testing.T) {
	patch := []byte("patch-v1")
	good := BindPatch(patch)
	cases := []struct {
		name   string
		action Action
	}{
		{"empty type", Action{ParametersDigest: good, Target: "repo"}},
		{"bad type", Action{Type: "Apply Patch", ParametersDigest: good, Target: "repo"}},
		{"empty digest", Action{Type: "apply-patch", Target: "repo"}},
		{"short digest", Action{Type: "apply-patch", ParametersDigest: "sha256:ab", Target: "repo"}},
		{"uppercase digest", Action{Type: "apply-patch", ParametersDigest: "sha256:" + strings.Repeat("AB", 32), Target: "repo"}},
		{"empty target", Action{Type: "apply-patch", ParametersDigest: good}},
		{"control in target", Action{Type: "apply-patch", ParametersDigest: good, Target: "repo\n"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckPatch(tc.action, patch); !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestApplyAllowedRequiresConsumedMatchingAction(t *testing.T) {
	patch := []byte("patch-v1")
	action := patchAction(BindPatch(patch))
	err := ApplyAllowed(StatusConsumed, action, patch)
	if !errors.Is(err, ErrNotConsumed) {
		t.Fatalf("caller-supplied consumed status authorized apply: %v", err)
	}
}

func TestApplyAllowedRejectsCallerConsumedStatus(t *testing.T) {
	patch := []byte("patch-v1")
	action := patchAction(BindPatch(patch))
	err := ApplyAllowed(StatusConsumed, action, patch)
	if !errors.Is(err, ErrNotConsumed) {
		t.Fatalf("caller-supplied consumed status authorized apply: %v", err)
	}
}

func TestApplyAllowedRejectsUnconsumedStatuses(t *testing.T) {
	patch := []byte("patch-v1")
	action := patchAction(BindPatch(patch))
	for _, status := range []Status{
		"",
		StatusAccepted,
		StatusExpired,
		StatusRevoked,
		StatusInsufficient,
		StatusNotYet,
		StatusNoTime,
		StatusUnmatched,
		Status("unknown"),
	} {
		t.Run(string(status), func(t *testing.T) {
			err := ApplyAllowed(status, action, patch)
			if !errors.Is(err, ErrNotConsumed) {
				t.Fatalf("status %q: %v", status, err)
			}
		})
	}
}

func TestApplyAllowedRejectsChangedPatchAfterConsume(t *testing.T) {
	action := patchAction(BindPatch([]byte("patch-v1")))
	err := ApplyAllowed(StatusConsumed, action, []byte("patch-v2"))
	if !errors.Is(err, ErrParameters) {
		t.Fatalf("changed patch after consume: %v", err)
	}
}

func TestApplyAllowedRejectsMalformedAction(t *testing.T) {
	err := ApplyAllowed(StatusConsumed, Action{}, []byte("patch-v1"))
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("malformed: %v", err)
	}
}
