# pqtrail roadmap

| | |
|---|---|
| Evaluation date | 2026-12-17 |
| Policies | bafin-am-11-2026@2026-12-07, nis-cg-roadmap@2025-06, tr-02102-1@2026-01 |
| CBOM digest | sha256:4501b8d7b93c00e1efdea9189807d86bae4a53767509acc00d53fc8fa36ab069 |
| Context digest | sha256:56ab0fff7f2308ad1c2bb7aebe3ad226bde0abb649ff8bcbbe9b210c1aacc4e2 |
| Assets | 21 in the CBOM, 21 on the roadmap |
| Findings | 64 |
| Mosca: at risk | 6 |
| Mosca: unknown | 1 (unresolved assets that are or may be asymmetric; not counted as at risk) |

Every asset with a policy finding and every quantum-vulnerable asset is listed once, under the earliest deadline over all policies. Assets without a finding that are not quantum-vulnerable are not listed. "Act now" means that the deadline of a finding of severity low or higher has passed or that a finding of severity medium or higher has none. Findings of severity info never cause "Act now": they stay in the group of their year even after the deadline. Mosca: data shelf life + migration time compared with the years left until the assumed quantum threat; only for quantum-vulnerable assets ("—" for others, "unknown" if the algorithm is unresolved). "(test code)" marks locations whose path looks like test code; the context decides whether that has an effect.

## Act now (8)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| ECDSA-SHA-384 | — | high | critical | at risk: 15 + 3 &gt; 4 | certs/ca.crt:1, certs/server.crt:1 | TR02102-1-EC-CURVE-UNKNOWN: medium; BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31 |
| RSA-2048 | — | high | critical | at risk: 15 + 3 &gt; 4 | certs/server.crt:1, certs/server.key:1 | TR02102-1-RSA-KEYLEN: high; BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-KA: medium, 2031-12-31 |
| private-key RSA-2048 | — | high | critical | — | certs/server.key:1 | TR02102-1-RSA-KEYLEN: high; BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-KA: medium, 2031-12-31; TR02102-1-PRIVATE-KEY-STORAGE: low |
| RSA-OAEP | — | high | high | at risk: 10 + 3 &gt; 4 | jose/dist/webapi/lib/key\_management.js:110, jose/dist/webapi/lib/key\_management.js:171 | TR02102-1-KEYLEN-UNKNOWN: medium; BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-KA: medium, 2031-12-31; TR02102-1-RSA-OAEP: info |
| RSA | — | high | normal | at risk: 5 + 3 &gt; 4 | node-forge/lib/rsa.js:998, node-forge/lib/rsa.js:1078 | TR02102-1-KEYLEN-UNKNOWN: medium; BAFIN-AM-PRIORITY: high, 2030-12-31; TR02102-1-CLASSIC-KA: medium, 2031-12-31; NIS-CG-MEDIUM-RISK: medium, 2035-12-31 |
| UNRESOLVED | — | medium | high | unknown (unresolved) | jose/dist/webapi/key/generate\_key\_pair.js:28, jose/dist/webapi/key/generate\_secret.js:32, jose/dist/webapi/key/import.js:20, jose/dist/webapi/lib/asn1.js:102, jose/dist/webapi/lib/jws\_sign.js:34, +5 more | NIS-CG-NOT-ASSESSED: medium; TR02102-1-UNRESOLVED: medium; BAFIN-AM-INVENTORY: medium, 2028-12-31 |
| UNRESOLVED | — | medium | high | — | jose/dist/webapi/lib/buffer\_utils.js:61 | NIS-CG-NOT-ASSESSED: medium; TR02102-1-UNRESOLVED: medium; BAFIN-AM-INVENTORY: medium, 2028-12-31 |
| UNRESOLVED | — | medium | normal | — | node-forge/lib/pbkdf2.js:58, node-forge/lib/pbkdf2.js:60, node-forge/lib/pbkdf2.js:63, node-forge/lib/pbkdf2.js:70 | NIS-CG-NOT-ASSESSED: medium; TR02102-1-UNRESOLVED: medium; BAFIN-AM-INVENTORY: medium, 2028-12-31 |

## By 2027 (0)

None.

## By 2028 (0)

None.

## By 2029 (0)

None.

## By 2030 (6)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| ECDSA-P-384 | 2030-12-31 | high | critical | at risk: 15 + 3 &gt; 4 | certs/ca.crt:1, certs/ca.key:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; TR02102-1-EC-PARAMS: low |
| Ed25519 | 2030-12-31 | high | critical | at risk: 15 + 3 &gt; 4 | certs/signing.key:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; TR02102-1-EC-PARAMS: low; TR02102-1-EDDSA-NOT-LISTED: low |
| X.509 ECDSA-SHA-384 | 2030-12-31 | high | critical | — | certs/server.crt:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; BAFIN-AM-CERT-SIGNATURE-RISK: info |
| X.509 ECDSA-SHA-384 | 2030-12-31 | high | critical | — | certs/ca.crt:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; BAFIN-AM-CERT-SIGNATURE-RISK: info |
| private-key ECDSA-P-384 | 2030-12-31 | high | critical | — | certs/ca.key:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; TR02102-1-EC-PARAMS: low |
| private-key Ed25519 | 2030-12-31 | high | critical | — | certs/signing.key:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; TR02102-1-EC-PARAMS: low; TR02102-1-EDDSA-NOT-LISTED: low |

## By 2031 (0)

None.

## By 2035 (0)

None.

## No deadline (7)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| CSPRNG | — | low | high | — | jose/dist/webapi/key/generate\_secret.js:15, jose/dist/webapi/lib/content\_encryption.js:4, jose/dist/webapi/lib/content\_encryption.js:10, jose/dist/webapi/lib/key\_management.js:175, jose/dist/webapi/lib/key\_management.js:180, +2 more | TR02102-1-RNG-UNSPECIFIED: low |
| HMAC | — | low | high | — | jose/dist/webapi/lib/content\_encryption.js:18, jose/dist/webapi/lib/content\_encryption.js:25, jose/dist/webapi/lib/content\_encryption.js:35, jose/dist/webapi/lib/content\_encryption.js:36 | TR02102-1-HMAC-HASH-UNKNOWN: low |
| PBKDF2 | — | low | high | — | jose/dist/webapi/lib/key\_management.js:35 | TR02102-1-PBKDF: low |
| AES-CBC | — | info | high | — | jose/dist/webapi/lib/content\_encryption.js:18, jose/dist/webapi/lib/content\_encryption.js:28, jose/dist/webapi/lib/content\_encryption.js:42 | TR02102-1-AES: info |
| AES-GCM | — | info | high | — | jose/dist/webapi/lib/content\_encryption.js:52, jose/dist/webapi/lib/content\_encryption.js:73 | TR02102-1-AES: info |
| AES-KW | — | info | high | — | jose/dist/webapi/lib/key\_management.js:15, jose/dist/webapi/lib/key\_management.js:18 | TR02102-1-KEYWRAP: info |
| HMAC-SHA-256 | — | info | high | — | jose/dist/webapi/lib/content\_encryption.js:35, jose/dist/webapi/lib/key\_management.js:14, jose/dist/webapi/lib/key\_management.js:18 | TR02102-1-MAC: info |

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
