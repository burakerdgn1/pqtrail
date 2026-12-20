package approval

import "testing"

func FuzzCheckPatch(f *testing.F) {
	f.Add("apply-patch", BindPatch([]byte("p")), "repo", []byte("p"))
	f.Add("", "", "", []byte{})
	f.Fuzz(func(t *testing.T, typ, digest, target string, patch []byte) {
		_ = CheckPatch(Action{Type: typ, ParametersDigest: digest, Target: target}, patch)
		_ = ApplyAllowed(StatusConsumed, Action{Type: typ, ParametersDigest: digest, Target: target}, patch)
		_ = BindPatch(patch)
	})
}
