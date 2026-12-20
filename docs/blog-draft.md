# pqtrail: an auditable post-quantum migration trail

Draft. Not published. Early development; not for production.

pqtrail discovers cryptography in JS/TS source, certificate and key files, allowlisted TLS endpoints, local OCI images, and imported CBOMs. It writes a CycloneDX 1.7 CBOM, evaluates that inventory with OPA/Rego policy packs, and signs each step as an in-toto statement with hybrid Ed25519 + ML-DSA-65 signatures in a local transparency log. An auditor can verify the result offline.

The public source is https://github.com/burakerdgn1/pqtrail. The signed v0.8.0 artifacts are on the GitHub release. Verification uses a local cosign public key and `--insecure-ignore-tlog`. There is no Rekor transparency. Provenance is a local record, not SLSA Build L3.

## What the first measurement showed

The frozen external JS/TS measurement on 17.12.2026, 60 samples, is precision 0.933 and recall 0.833. The project target was 0.95 / 0.90. That target was not met. Internal corpus 1.0 is not overall accuracy.

The scanner reports `unresolved` when a value is not a single constant. Dynamic module names and `eval` can be missed. See `docs/threat-model.md`.

## What an auditor can check

1. Build or download the binary.
2. Scan a repository and keep the CBOM, evaluation, and signed bundle.
3. Run `pqtrail verify --reevaluate`.
4. Change one byte and confirm that verification fails.
5. For v0.8.0, check the release archives, signatures, provenance, and the project's own CBOM together. If one piece is missing, the release is not verifiable.

The own CBOM in `demo/own-cbom-2026-12-19/` is a JS/TS scan of this tree. It is not a Go inventory.

## What is still open

- F7 is not closed. CBOMkit PR https://github.com/cbomkit/cbomkit/pull/467 is open on base `2.x`. sonar-cryptography has a comment on issue #521 and no maintainer reply. There is no comparative benchmark write-up.
- NIS CG roadmap rules still rest on a secondary source.
- A documentation site, demo video, and published blog post are not in the repository. This draft is the blog text only.

Security reports: `SECURITY.md`. Do not open a public issue.
