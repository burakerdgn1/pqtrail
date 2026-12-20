package migrate

import "pqtrail/internal/approval"

func approvalDigest(b []byte) string {
	return approval.BindPatch(b)
}
