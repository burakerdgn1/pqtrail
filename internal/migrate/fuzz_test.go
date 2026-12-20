package migrate

import "testing"

func FuzzApplyPatchPaths(f *testing.F) {
	f.Add([]byte("diff --git a/hash.js b/hash.js\n--- a/hash.js\n+++ b/hash.js\n@@ -1 +1 @@\n-a\n+b\n"))
	f.Add([]byte("diff --git a/../x b/../x\n"))
	f.Add([]byte("not a patch"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, patch []byte) {
		_, _ = ParsePatch(patch)
	})
}
