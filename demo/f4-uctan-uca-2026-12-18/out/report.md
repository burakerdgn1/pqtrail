# pqtrail report: target

## Summary

| | |
|---|---|
| Target | target |
| Commit | not a git repository |
| Scanner | pqtrail-scanner-jsts 0.1.0, pqtrail-scanner-keyfiles 0.1.0 |
| CBOM digest | sha256:8e31d2d1c874d4a81f50a60c153bd5f6fb71ed95370c93e8769584b5a147e309 |
| Policy | tr-02102-1@2026-01 |
| Policy digest | sha256:b359804f7d726f438306f0d13b182043f6aa03b3b30747528d1771fe1c6257e4 |
| Engine | opa 1.23.2 |
| Evaluation date | 2026-12-15 \(set with --date; not the day of the scan\) |
| Context digest | sha256:308030f2d16d4e585ede4c76a5e9d86f95063d431c05d089c7d020ea42d36251 |
| Result digest | sha256:c1cffa25fa7b72317be93184a4b63527946ba504ee4e7e052665c3c855ab3f5c |
| Cryptographic assets | 4 resolved, 0 unresolved |
| Findings | critical 1, high 0, medium 1, low 4, info 0 |
| Uses marked as test code | 0, 0 of them treated as test code; see "Test code by path" |

## Evaluation context

No context file was given; these are pqtrail's defaults, not statements about this system.

| | |
|---|---|
| Assumed quantum threat year | 2030 |
| Default criticality | normal |
| Default data shelf life | 5 years |
| Default migration time | 3 years |
| Test code marks (testCode) | none |

### Rules

None.

### Criticality none

No asset has criticality none.

## Findings

Sorted by severity, then deadline. No deadline means that the source names no date: act now for medium and above, informational for low and info.

| Severity | Criticality | Deadline | Rule | Asset | Locations | Message | Source | Acceptance |
|---|---|---|---|---|---|---|---|---|
| critical | normal | — | TR02102-1-MD5 | MD5 | src/hash.js:2 | MD5 is not a recommended hash function: its 128-bit digest is below the 240 bits the TR calls for \("should be at least 240 bits for general applications"\) and it is not listed in Table 4.1. | BSI TR-02102-1 2026-01, §1.1, 4 \(Table 4.1\), p. 19, 47 | kabul edildi (bela, cem; until 2027-01-17) |
| medium | normal | — | TR02102-1-EC-CURVE-UNKNOWN | ECDSA-SHA-256 | server.crt:1 | The elliptic curve or its group order could not be determined; at least 250 bits are recommended \(q \>= 2^250\). Check by hand. | BSI TR-02102-1 2026-01, §2.3.6, 5.3.3, p. 37, 54 | — |
| low | normal | — | TR02102-1-EC-PARAMS | ECDSA-P-256 | server.crt:1 | EC system parameters nist/P-256 are not among the recommended parameters of Table B.3 \(brainpoolP256r1, brainpoolP320r1, brainpoolP384r1, brainpoolP512r1\). | BSI TR-02102-1 2026-01, §B.3 \(Table B.3\), p. 75 | — |
| low | normal | 2035-12-31 | TR02102-1-CLASSIC-SIG | X.509 ECDSA-SHA-256 | server.crt:1 | Classical \(not quantum-safe\) signature mechanisms are only recommended until the end of 2035; plan migration to \(hybrid\) quantum-safe signatures. | BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52 | — |
| low | normal | 2035-12-31 | TR02102-1-CLASSIC-SIG | ECDSA-P-256 | server.crt:1 | Classical \(not quantum-safe\) signature mechanisms are only recommended until the end of 2035; plan migration to \(hybrid\) quantum-safe signatures. | BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52 | — |
| low | normal | 2035-12-31 | TR02102-1-CLASSIC-SIG | ECDSA-SHA-256 | server.crt:1 | Classical \(not quantum-safe\) signature mechanisms are only recommended until the end of 2035; plan migration to \(hybrid\) quantum-safe signatures. | BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52 | — |

## Roadmap

| | |
|---|---|
| Evaluation date | 2026-12-15 |
| Policies | tr-02102-1@2026-01 |
| CBOM digest | sha256:8e31d2d1c874d4a81f50a60c153bd5f6fb71ed95370c93e8769584b5a147e309 |
| Context digest | sha256:308030f2d16d4e585ede4c76a5e9d86f95063d431c05d089c7d020ea42d36251 |
| Assets | 4 in the CBOM, 4 on the roadmap |
| Findings | 6 |
| Mosca: at risk | 2 |
| Mosca: unknown | 0 (unresolved assets that are or may be asymmetric; not counted as at risk) |

Every asset with a policy finding and every quantum-vulnerable asset is listed once, under the earliest deadline over all policies. Assets without a finding that are not quantum-vulnerable are not listed. "Act now" means that the deadline of a finding of severity low or higher has passed or that a finding of severity medium or higher has none. Findings of severity info never cause "Act now": they stay in the group of their year even after the deadline. Mosca: data shelf life + migration time compared with the years left until the assumed quantum threat; only for quantum-vulnerable assets ("—" for others, "unknown" if the algorithm is unresolved). "(test code)" marks locations whose path looks like test code; the context decides whether that has an effect.

### Act now (2)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| MD5 | — | critical | normal | — | src/hash.js:2 | TR02102-1-MD5: critical |
| ECDSA-SHA-256 | — | medium | normal | at risk: 5 + 3 &gt; 4 | server.crt:1 | TR02102-1-EC-CURVE-UNKNOWN: medium; TR02102-1-CLASSIC-SIG: low, 2035-12-31 |

### By 2027 (0)

None.

### By 2028 (0)

None.

### By 2029 (0)

None.

### By 2030 (0)

None.

### By 2031 (0)

None.

### By 2035 (2)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| ECDSA-P-256 | 2035-12-31 | low | normal | at risk: 5 + 3 &gt; 4 | server.crt:1 | TR02102-1-CLASSIC-SIG: low, 2035-12-31; TR02102-1-EC-PARAMS: low |
| X.509 ECDSA-SHA-256 | 2035-12-31 | low | normal | — | server.crt:1 | TR02102-1-CLASSIC-SIG: low, 2035-12-31 |

### No deadline (0)

None.

## Unresolved usages

The algorithm could not be determined statically. pqtrail does not guess; review these by hand.

None.

## Test code by path

No use is in a file whose path looks like test code.

## Inventory

| Asset | Primitive | Occurrences |
|---|---|---|
| ECDSA-P-256 | signature | server.crt:1 |
| ECDSA-SHA-256 | signature | server.crt:1 |
| MD5 | hash | src/hash.js:2 |
| X.509 ECDSA-SHA-256 | — | server.crt:1 |

## Scan coverage

- pqtrail-scanner-jsts: filesScanned: 2
- pqtrail-scanner-jsts: skipped.byteCap: 0
- pqtrail-scanner-jsts: skipped.excludedDirs: 0
- pqtrail-scanner-jsts: skipped.fileCap: 0
- pqtrail-scanner-jsts: skipped.symlink: 0
- pqtrail-scanner-jsts: skipped.tooLarge: 0
- pqtrail-scanner-jsts: skipped.unreadable: 0
- pqtrail-scanner-keyfiles: keyfile.files: 3
- pqtrail-scanner-keyfiles: keyfile.skipped.dirTooLarge: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.fileCap: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.gitDirs: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.limit: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.malformed: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.marker: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.outputCap: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.partial: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.special: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.symlink: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.tooDeep: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.tooLarge: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.unreadable: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.unrecognized: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.unsupported: 0

## Measurement limits

- Commit is the target's HEAD. pqtrail does not run git on the target, so uncommitted and untracked files in the scanned directory are included and not distinguished.
- JS/TS sources are analysed statically (TypeScript Compiler API). Values computed at run time (environment, parameters, user input) are reported as unresolved, never guessed.
- node_modules, dist, build, out, coverage, vendor, *.min.js and *.d.ts are skipped by default; third-party dependency code is not analysed.
- Calls through wrappers or dynamic dispatch the scanner does not model may be missed (false negatives). Corpus precision/recall: see docs/notes/f1-rapor.md.
- Key and certificate files: no password is tried, so the content of encrypted containers is unknown; JWK and base64-wrapped PEM are not recognised.
- Not scanned in this run: container, network or TLS.
- Each policy bundle covers part of its source document; points the source does not state explicitly are listed in the bundle's UNVERIFIED.md.
- No context file was given: criticality, data shelf life and migration time are defaults, not statements about this system. Exception: the criticality none of uses treated as test code was derived from their path, see "Test code by path".
