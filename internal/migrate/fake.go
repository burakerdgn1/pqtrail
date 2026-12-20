package migrate

import "fmt"

type fakeClient struct{}

// NewFake returns a deterministic stand-in for the local model.
func NewFake() Client { return fakeClient{} }

func (fakeClient) Name() string { return ClientFake }

func (fakeClient) Propose(_ Context, req Request) (Proposal, error) {
	for _, f := range req.Files {
		if !f.Untrusted {
			return Proposal{}, fmt.Errorf("%w: file %s is not marked untrusted", ErrInvalid, f.Path)
		}
	}
	patch := "diff --git a/hash.js b/hash.js\n--- a/hash.js\n+++ b/hash.js\n@@ -1 +1 @@\n-createHash('md5')\n+createHash('sha256')\n"
	if req.Playbook.ID == "tls12-to-tls13" {
		patch = "diff --git a/tls.js b/tls.js\n--- a/tls.js\n+++ b/tls.js\n@@ -1 +1 @@\n-TLSv1.2\n+TLSv1.3\n"
	}
	if req.Playbook.ID == "rsa-signature-to-mldsa-or-hybrid" {
		patch = "diff --git a/sign.js b/sign.js\n--- a/sign.js\n+++ b/sign.js\n@@ -1 +1 @@\n-RSA-SHA256\n+ML-DSA-65\n"
	}
	return Proposal{
		Client:   ClientFake,
		Playbook: req.Playbook.ID,
		Patch:    patch,
		Notes:    "deterministic fake client",
	}, nil
}
