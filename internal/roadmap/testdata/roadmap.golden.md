# pqtrail roadmap

| | |
|---|---|
| Evaluation date | 2026-12-16 |
| Policies | bafin-am-11-2026@v1, tr-02102-1@v1 |
| CBOM digest | sha256:9288cdb5a58ac3e6978cb036d87371a145cf02a867a5b7d4b00bf2904e812931 |
| Context digest | sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc |
| Assets | 8 in the CBOM, 8 on the roadmap |
| Findings | 9 |
| Mosca: at risk | 1 |
| Mosca: unknown | 0 (unresolved assets that are or may be asymmetric; not counted as at risk) |

Every asset with a policy finding and every quantum-vulnerable asset is listed once, under the earliest deadline over all policies. Assets without a finding that are not quantum-vulnerable are not listed. "Act now" means that the deadline of a finding of severity low or higher has passed or that a finding of severity medium or higher has none. Findings of severity info never cause "Act now": they stay in the group of their year even after the deadline. Mosca: data shelf life + migration time compared with the years left until the assumed quantum threat; only for quantum-vulnerable assets ("—" for others, "unknown" if the algorithm is unresolved). "(test code)" marks locations whose path looks like test code; the context decides whether that has an effect.

## Act now (1)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| MD5 | — | critical | normal | — | src/a.ts:1 | TR-MD5: critical |

## By 2027 (0)

None.

## By 2028 (0)

None.

## By 2029 (1)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| crypto:not-in-bom | 2029-12-31 | high | — | — | — | TR-GHOST: high, 2029-12-31 |

## By 2030 (1)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| RSA-2048 | 2030-12-31 | high | critical | at risk: 15 + 3 &gt; 8 | src/b.ts:2, src/c.ts:3, src/d.ts:4, src/e.ts:5, src/f.ts:6, +2 more | AM-PRIORITY: high, 2030-12-31; TR-KA: medium, 2031-12-31 |

## By 2031 (1)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| X25519 | 2031-12-31 | medium | none | ok: 5 + 3 ≤ 8 | test/x.test.ts:1 | TR-KA: medium, 2031-12-31 |

## By 2032 (1)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| \<img src=x\>\|\`\[a\]\(javascript:x\) \# h\\u202e | 2032-06-30 | medium | normal | — | src/\[x\]\(http\://evil.example\)\|.ts:1 | TR-ODD: medium, 2032-06-30 |

## By 2035 (1)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| ECDSA-P-256 | 2035-12-31 | medium | normal | ok: 5 + 3 ≤ 8 | src/s.ts:1 | AM-MIGRATION: medium, 2035-12-31; TR-SIG: low, 2035-12-31 |

## No deadline (2)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| AES-256-GCM | — | info | normal | — | src/a.ts:1 | TR-AES: info |
| RSA1\_5 | — | — | normal | ok: 5 + 3 ≤ 8 | src/j.ts:1 | no policy finding |

## Organisational milestones

Expectations towards the organisation, not derived from the CBOM; pqtrail does not check whether they are met.

| Date | Milestone | Source |
|---|---|---|
| 2027-06-30 | First PQC roadmap approved by the management body \(priorities, responsibilities, verifiable milestones\) | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.1, Abs. 2 |
| 2027-12-31 | Governance in place: regular board attention to quantum risks, PQC migration strategy part of the DOR strategy and the ICT risk management framework, functions involved, coordination assigned | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.1, Abs. 2 |
| 2028-12-31 | Complete cryptographic inventory | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.3, Abs. 2 |
| 2028-12-31 | Reliable PQC migration plans obtained from ICT third-party providers supporting critical or important functions; timely migration secured by contract | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.7, Abs. 2 |
| 2029-12-31 | Complete documented assessment of the relevant quantum risks | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.2, Abs. 2 |
| 2029-12-31 | Detailed, risk-prioritised migration plan for all relevant systems and data | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.4 \(Migrationsplanung und Kontinuität\), Abs. 2 |
