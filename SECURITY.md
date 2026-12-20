# Security policy

pqtrail is in early development. It is not suitable for production use. GitHub source is private; not public. v0.8.0 signed artifacts are in the private repository.

## Reporting

No public security contact address exists. Send findings directly to the project owner. Do not open a public issue.

## Scope

- Bypass of `pqtrail verify` (a forged bundle that still passes)
- Code execution on the scanning machine through a scanned repository
- Leakage of key material into output, logs, or the CBOM
- Checksum, provenance, or signature of a release artifact

## Known limits

The remaining-risk items in `docs/threat-model.md` are known limits. A signed GitHub release, provenance, and CBOM must stand together. If one is missing, do not call it a verifiable release. The signature uses a local cosign key (`--tlog-upload=false`). Verification uses `--insecure-ignore-tlog`. There is no Rekor transparency. Provenance is a local record, not SLSA Build L3. The project's own CBOM is a JS/TS scan, not a Go inventory.
