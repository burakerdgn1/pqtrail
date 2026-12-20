package evidence

import (
	"encoding/base64"
	"fmt"
)

// bundleOverhead is room for envelopes, proofs and the checkpoint: three
// statements of at most maxStatementBytes are far above what is ever written,
// so this only has to cover realistic ones. BuildBundle checks the exact size.
const bundleOverhead = 1 << 20

// CheckArtifactSize returns ErrTooLarge if a bundle carrying artifacts would
// exceed the size ParseBundle accepts. Call it before appending to the log:
// otherwise the log records evidence that nobody can verify (review-F2 A3).
func CheckArtifactSize(artifacts map[string][]byte) error {
	total := bundleOverhead
	for _, a := range artifacts {
		total += base64.StdEncoding.EncodedLen(len(a))
	}
	if total > maxBundleBytes {
		return fmt.Errorf("%w: the bundle would need about %d MiB, the limit is %d MiB; scan parts of the target separately or with fewer policies",
			ErrTooLarge, total>>20, maxBundleBytes>>20)
	}
	return nil
}
