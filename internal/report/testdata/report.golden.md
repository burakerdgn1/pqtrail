# pqtrail report: demo

## Summary

| | |
|---|---|
| Target | demo |
| Commit | abc123 |
| Scanner | pqtrail-scanner-jsts 0.1.0 |
| CBOM digest | sha256:aa |
| Policy | tr-02102-1@2026-01 |
| Policy digest | sha256:bb |
| Engine | opa 1.23.2 |
| Evaluation date | 2026-12-15 |
| Context digest | sha256:dd |
| Result digest | sha256:cc |
| Cryptographic assets | 2 resolved, 1 unresolved |
| Findings | critical 1, high 0, medium 2, low 0, info 0 |
| Uses marked as test code | — |

## Evaluation context

Not reported.

## Findings

Sorted by severity, then deadline. No deadline means that the source names no date: act now for medium and above, informational for low and info.

| Severity | Criticality | Deadline | Rule | Asset | Locations | Message | Source |
|---|---|---|---|---|---|---|---|
| critical | high | — | R-MD5 | MD5 | a.js:3 | MD5 broken | — |
| medium | — | 2031-12-31 | R-KA | X25519 | — | — | — |
| medium | — | 2035-12-31 | R-SIG | Ed25519 | — | classic \| signature | — |

## Unresolved usages

The algorithm could not be determined statically. pqtrail does not guess; review these by hand.

| Location | API | Primitive |
|---|---|---|
| b.js:7 | node:crypto.createHash | hash |

## Test code by path

Not reported.

## Inventory

| Asset | Primitive | Occurrences |
|---|---|---|
| MD5 | hash | a.js:3 |
| Ed25519 | signature | c.js:1 |

## Scan coverage

- Not reported by the scanner.

## Measurement limits

- Static analysis only.
