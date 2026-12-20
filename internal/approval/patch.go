package approval

import (
	"fmt"

	"pqtrail/internal/evidence"
)

// BindPatch returns the parametersDigest that binds an action approval to patch.
// The digest is SHA-256 of the patch bytes, formatted as sha256:<hex>.
// A nil patch hashes the same empty byte string as a zero-length patch.
func BindPatch(patch []byte) string {
	return evidence.DigestOf(patch)
}

// CheckPatch reports whether action is bound to patch.
// A malformed action is ErrMalformed. A digest that is not BindPatch(patch)
// is ErrParameters. The patch bytes are untrusted input and are only hashed.
func CheckPatch(action Action, patch []byte) error {
	if err := validateAction(&action); err != nil {
		return err
	}
	if action.ParametersDigest != BindPatch(patch) {
		return fmt.Errorf("%w: patch", ErrParameters)
	}
	return nil
}

// ApplyAllowed reports whether a caller-supplied status authorizes applying
// patch. A caller-supplied StatusConsumed is not proof of consumption: the
// store gate is ApplyGate. The digest is still checked so a changed patch
// is refused. The function returns allow or deny; it does not write files.
func ApplyAllowed(status Status, action Action, patch []byte) error {
	if err := CheckPatch(action, patch); err != nil {
		return err
	}
	return fmt.Errorf("%w: caller-supplied status %s is not an apply grant", ErrNotConsumed, status)
}
