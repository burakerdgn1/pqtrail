# pqtrail report: migrate-app

## Summary

| | |
|---|---|
| Target | migrate-app |
| Commit | not a git repository |
| Scanner | pqtrail-scanner-jsts 0.1.0 |
| CBOM digest | sha256:0167e6dbb01e7430393868fcd7fb20c9505511ffc2ded2f8c1f2fdf93d25e701 |
| Profile | de-finance@2026-12 |
| Profile digest | sha256:ec3c8c618e6a93c263ac715334d6e532c038e51d924260c8625730d52443ab6a |
| Policy | bafin-am-11-2026@2026-12-07 |
| Policy digest | sha256:7849995247478140cf99b3f880d49c4a516fd48a608540f4c229b2c8a09616e0 |
| Policy | ietf-tls-baseline@2022-11 |
| Policy digest | sha256:b37a1dc0c4408565d110532828a7131330fcbaefc42d7d0c9408639f38a2b892 |
| Policy | nis-cg-roadmap@2025-06 |
| Policy digest | sha256:1b7e5b76658a91fe160c3219bc2aa526a73b6b1830048362951ad908ea6f509b |
| Policy | tr-02102-1@2026-01 |
| Policy digest | sha256:b359804f7d726f438306f0d13b182043f6aa03b3b30747528d1771fe1c6257e4 |
| Policy | tr-02102-2@2026-01 |
| Policy digest | sha256:4ee7eedac18625f27f2bb0b07b2b40ca6e4cb85a0c6d85c65eda5503d3c613df |
| Engine | opa 1.23.2 |
| Evaluation date | 2026-12-19 |
| Context digest | sha256:308030f2d16d4e585ede4c76a5e9d86f95063d431c05d089c7d020ea42d36251 |
| Result digest | sha256:e49092d8013e78a09922861ae2ba57a9c9efb4f9e3940c0eb08a50a7061a9118 |
| Cryptographic assets | 5 resolved, 1 unresolved |
| Findings | critical 1, high 4, medium 12, low 4, info 1 |
| Uses marked as test code | 1, 1 of them treated as test code; see "Test code by path" |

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

| Severity | Criticality | Deadline | Rule | Asset | Locations | Message | Source |
|---|---|---|---|---|---|---|---|
| critical | normal | — | TR02102-1-MD5 | MD5 | hash.js:7 | MD5 is not a recommended hash function: its 128-bit digest is below the 240 bits the TR calls for \("should be at least 240 bits for general applications"\) and it is not listed in Table 4.1. | BSI TR-02102-1 2026-01, §1.1, 4 \(Table 4.1\), p. 19, 47 |
| high | normal | — | TR02102-1-RSA-KEYLEN | RSA-2048 | sign.js:11, tls-server.js:16 | RSA modulus of 2048 bits is below the recommended minimum of 3000 bits \(the transitional conformance of \>= 2000-bit RSA keys ended in 2023, see version history 2020-01\). | BSI TR-02102-1 2026-01, §2.3.2, p. 33 |
| high | normal | 2030-12-31 | BAFIN-AM-PRIORITY | RSA-2048 | sign.js:11, tls-server.js:16 | RSA-2048 is quantum-vulnerable and pqtrail maps it to the priority group \(data shelf life plus migration time exceed the quantum threat horizon \(Mosca\)\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2; 3.2, Abs. 2 |
| high | normal | 2030-12-31 | BAFIN-AM-PRIORITY | ECDH-P-256 | tls-server.js:21 | ECDH-P-256 is quantum-vulnerable and pqtrail maps it to the priority group \(data shelf life plus migration time exceed the quantum threat horizon \(Mosca\)\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2; 3.2, Abs. 2 |
| high | normal | 2030-12-31 | BAFIN-AM-PRIORITY | RSASSA-PKCS1-SHA-256 | selfsigned.js:112 | RSASSA-PKCS1-SHA-256 is quantum-vulnerable and pqtrail maps it to the priority group \(data shelf life plus migration time exceed the quantum threat horizon \(Mosca\)\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2; 3.2, Abs. 2 |
| medium | normal | — | NIS-CG-NOT-ASSESSED | UNRESOLVED | sign.js:19, sign.js:23 | Not assessed: the algorithm could not be determined statically. Manual review required. | pqtrail policy nis-cg-roadmap 2025-06, §assets that cannot be assessed |
| medium | normal | — | NIS-CG-NOT-ASSESSED | TLS 1.2 | app.test.js:28 (test code), tls-server.js:21 | Not assessed: TLS 1.2 is a protocol, whose algorithms were not evaluated. Manual review required. | pqtrail policy nis-cg-roadmap 2025-06, §assets that cannot be assessed |
| medium | normal | — | TR02102-1-KEYLEN-UNKNOWN | RSASSA-PKCS1-SHA-256 | selfsigned.js:112 | Key length \(modulus / prime p\) could not be determined statically; TR-02102-1 recommends at least 3000 bits. Check by hand. | BSI TR-02102-1 2026-01, §2.3.2, 2.3.5, 5.3.1, 5.3.2, p. 33, 36, 52, 53 |
| medium | normal | — | TR02102-1-RSA-PKCS1V15 | RSASSA-PKCS1-SHA-256 | selfsigned.js:112 | RSA with PKCS\#1 v1.5 padding is a legacy mechanism and not recommended for new systems; use RSA-OAEP \(encryption\) or RSA-PSS \(signatures\). | BSI TR-02102-1 2026-01, §1.5, 2.3.2 \(Table 2.4\), 5.3.1 \(Table 5.4\), p. 22, 33, 52 |
| medium | normal | — | TR02102-1-UNRESOLVED | UNRESOLVED | sign.js:19, sign.js:23 | Cannot be evaluated: algorithm not statically determined. Manual review required. | pqtrail policy tr-02102-1 2026-01, §unresolved assets \(S1\) |
| medium | normal | 2028-12-31 | BAFIN-AM-INVENTORY | UNRESOLVED | sign.js:19, sign.js:23 | Inventory incomplete: the algorithm could not be determined statically. BaFin expects a complete cryptographic inventory, with unresolved items marked, by the end of 2028. Manual review required. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.3, Abs. 2 |
| medium | normal | 2028-12-31 | BAFIN-AM-INVENTORY | TLS 1.2 | app.test.js:28 (test code), tls-server.js:21 | Inventory incomplete: TLS 1.2 is a protocol, whose algorithms were not evaluated. BaFin expects a complete cryptographic inventory, with unresolved items marked, by the end of 2028. Manual review required. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.3, Abs. 2 |
| medium | normal | 2031-12-31 | TR02102-1-CLASSIC-KA | RSA-2048 | sign.js:11, tls-server.js:16 | RSA key whose use \(key transport or signature\) could not be determined. pqtrail applies the earlier date as a precaution: the sole use of classical key agreement / key transport is only recommended until the end of 2031. That restriction applies only to key exchange; RSA signatures are expected to be recommended until 2035 \(Section 5.3.1, p. 52\). Check the use by hand. | BSI TR-02102-1 2026-01, §2.1, 2.3 \(Table 2.2\), 5.3.1, p. 28, 30, 52 |
| medium | normal | 2031-12-31 | TR02102-1-CLASSIC-KA | ECDH-P-256 | tls-server.js:21 | Sole use of a classical key agreement / key transport mechanism is only recommended until the end of 2031; afterwards only in combination with a quantum-safe KEM \(hybrid\). | BSI TR-02102-1 2026-01, §2.1, 2.3 \(Table 2.2\), p. 28, 30 |
| medium | normal | 2035-12-31 | NIS-CG-MEDIUM-RISK | RSA-2048 | sign.js:11, tls-server.js:16 | RSA-2048 is quantum-vulnerable and pqtrail maps its criticality "normal" to a medium-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating medium-risk use cases by the end of 2035. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| medium | normal | 2035-12-31 | NIS-CG-MEDIUM-RISK | ECDH-P-256 | tls-server.js:21 | ECDH-P-256 is quantum-vulnerable and pqtrail maps its criticality "normal" to a medium-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating medium-risk use cases by the end of 2035. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| medium | normal | 2035-12-31 | NIS-CG-MEDIUM-RISK | RSASSA-PKCS1-SHA-256 | selfsigned.js:112 | RSASSA-PKCS1-SHA-256 is quantum-vulnerable and pqtrail maps its criticality "normal" to a medium-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating medium-risk use cases by the end of 2035. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| low | normal | — | TR02102-1-EC-PARAMS | ECDH-P-256 | tls-server.js:21 | EC system parameters nist/P-256 are not among the recommended parameters of Table B.3 \(brainpoolP256r1, brainpoolP320r1, brainpoolP384r1, brainpoolP512r1\). | BSI TR-02102-1 2026-01, §B.3 \(Table B.3\), p. 75 |
| low | normal | 2031-12-31 | TR02102-2-GROUP | ECDH-P-256 | tls-server.js:21 | ECDH-P-256 is a recommended group; the sole use of classical key agreement is only recommended until the end of 2031. | BSI TR-02102-2 2026-01, §3.3.2, 3.4.2 \(Tables 6, 10\), p. 9, 12 |
| low | normal | 2031-12-31 | TR02102-2-TLS12 | TLS 1.2 | app.test.js:28 (test code), tls-server.js:21 | TLS 1.2 is only recommended until the end of 2031. | BSI TR-02102-2 2026-01, §3.2 \(Table 2\), p. 6 |
| low | normal | 2035-12-31 | TR02102-1-CLASSIC-SIG | RSASSA-PKCS1-SHA-256 | selfsigned.js:112 | Classical \(not quantum-safe\) signature mechanisms are only recommended until the end of 2035; plan migration to \(hybrid\) quantum-safe signatures. | BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52 |
| info | normal | — | TR02102-1-TLS-SCOPE | TLS 1.2 | app.test.js:28 (test code), tls-server.js:21 | TLS 1.2: protocol versions, cipher suites and groups of TLS are the subject of BSI TR-02102-2 \(policy tr-02102-2\\u00402026-01\); run it for this asset. This policy assesses the algorithms listed as separate assets. | BSI TR-02102-1 2026-01, §1, p. 18 |

## Roadmap

| | |
|---|---|
| Evaluation date | 2026-12-19 |
| Policies | bafin-am-11-2026@2026-12-07, ietf-tls-baseline@2022-11, nis-cg-roadmap@2025-06, tr-02102-1@2026-01, tr-02102-2@2026-01 |
| CBOM digest | sha256:0167e6dbb01e7430393868fcd7fb20c9505511ffc2ded2f8c1f2fdf93d25e701 |
| Context digest | sha256:308030f2d16d4e585ede4c76a5e9d86f95063d431c05d089c7d020ea42d36251 |
| Assets | 6 in the CBOM, 6 on the roadmap |
| Findings | 22 |
| Mosca: at risk | 3 |
| Mosca: unknown | 1 (unresolved assets that are or may be asymmetric; not counted as at risk) |

Every asset with a policy finding and every quantum-vulnerable asset is listed once, under the earliest deadline over all policies. Assets without a finding that are not quantum-vulnerable are not listed. "Act now" means that the deadline of a finding of severity low or higher has passed or that a finding of severity medium or higher has none. Findings of severity info never cause "Act now": they stay in the group of their year even after the deadline. Mosca: data shelf life + migration time compared with the years left until the assumed quantum threat; only for quantum-vulnerable assets ("—" for others, "unknown" if the algorithm is unresolved). "(test code)" marks locations whose path looks like test code; the context decides whether that has an effect.

### Act now (5)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| MD5 | — | critical | normal | — | hash.js:7 | TR02102-1-MD5: critical |
| RSA-2048 | — | high | normal | at risk: 5 + 3 &gt; 4 | sign.js:11, tls-server.js:16 | TR02102-1-RSA-KEYLEN: high; BAFIN-AM-PRIORITY: high, 2030-12-31; TR02102-1-CLASSIC-KA: medium, 2031-12-31; NIS-CG-MEDIUM-RISK: medium, 2035-12-31 |
| RSASSA-PKCS1-SHA-256 | — | high | normal | at risk: 5 + 3 &gt; 4 | selfsigned.js:112 | TR02102-1-KEYLEN-UNKNOWN: medium; TR02102-1-RSA-PKCS1V15: medium; BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-MEDIUM-RISK: medium, 2035-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31 |
| TLS 1.2 | — | medium | normal | — | app.test.js:28 (test code), tls-server.js:21 | NIS-CG-NOT-ASSESSED: medium; BAFIN-AM-INVENTORY: medium, 2028-12-31; TR02102-2-TLS12: low, 2031-12-31; TR02102-1-TLS-SCOPE: info |
| UNRESOLVED | — | medium | normal | unknown (unresolved) | sign.js:19, sign.js:23 | NIS-CG-NOT-ASSESSED: medium; TR02102-1-UNRESOLVED: medium; BAFIN-AM-INVENTORY: medium, 2028-12-31 |

### By 2027 (0)

None.

### By 2028 (0)

None.

### By 2029 (0)

None.

### By 2030 (1)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| ECDH-P-256 | 2030-12-31 | high | normal | at risk: 5 + 3 &gt; 4 | tls-server.js:21 | BAFIN-AM-PRIORITY: high, 2030-12-31; TR02102-1-CLASSIC-KA: medium, 2031-12-31; TR02102-2-GROUP: low, 2031-12-31; NIS-CG-MEDIUM-RISK: medium, 2035-12-31; TR02102-1-EC-PARAMS: low |

### By 2031 (0)

None.

### By 2035 (0)

None.

### No deadline (0)

None.

### Organisational milestones

Expectations towards the organisation, not derived from the CBOM; pqtrail does not check whether they are met.

| Date | Milestone | Source |
|---|---|---|
| 2027-06-30 | First PQC roadmap approved by the management body \(priorities, responsibilities, verifiable milestones\) | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.1, Abs. 2 |
| 2027-12-31 | Governance in place: regular board attention to quantum risks, PQC migration strategy part of the DOR strategy and the ICT risk management framework, functions involved, coordination assigned | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.1, Abs. 2 |
| 2028-12-31 | Complete cryptographic inventory | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.3, Abs. 2 |
| 2028-12-31 | Reliable PQC migration plans obtained from ICT third-party providers supporting critical or important functions; timely migration secured by contract | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.7, Abs. 2 |
| 2029-12-31 | Complete documented assessment of the relevant quantum risks | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.2, Abs. 2 |
| 2029-12-31 | Detailed, risk-prioritised migration plan for all relevant systems and data | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, 3.4 \(Migrationsplanung und Kontinuität\), Abs. 2 |

## Unresolved usages

The algorithm could not be determined statically. pqtrail does not guess; review these by hand.

| Location | API | Primitive |
|---|---|---|
| sign.js:19 | node:crypto.sign | signature |
| sign.js:23 | node:crypto.verify | signature |

## Test code by path

1 use of cryptography: the folder or file name looks like test or example code (for example a folder fixtures or .spec. in the file name). The scanned repository chooses these names, so they prove nothing. Such locations carry the mark "(test code)" in all tables.

- 1 treated as test code because of the path alone: criticality none, and left out where the same asset also has uses with a higher criticality. This criticality was derived from the path; it is neither a default nor a statement by the operator about these uses. No context file was given; with one, this happens only if it sets "testCode": "none".

| Location | Asset | Treated as |
|---|---|---|
| app.test.js:28 | TLS 1.2 | test code, criticality none |

## Inventory

| Asset | Primitive | Occurrences |
|---|---|---|
| ECDH-P-256 | key-agree | tls-server.js:21 |
| MD5 | hash | hash.js:7 |
| RSA-2048 | pke | sign.js:11, tls-server.js:16 |
| RSASSA-PKCS1-SHA-256 | signature | selfsigned.js:112 |
| TLS 1.2 | — | app.test.js:28 (test code), tls-server.js:21 |

## Scan coverage

- filesScanned: 5
- skipped.byteCap: 0
- skipped.excludedDirs: 0
- skipped.fileCap: 0
- skipped.symlink: 0
- skipped.tooLarge: 0
- skipped.unreadable: 0

## Measurement limits

- Commit is the target's HEAD. pqtrail does not run git on the target, so uncommitted and untracked files in the scanned directory are included and not distinguished.
- JS/TS sources are analysed statically (TypeScript Compiler API). Values computed at run time (environment, parameters, user input) are reported as unresolved, never guessed.
- node_modules, dist, build, out, coverage, vendor, *.min.js and *.d.ts are skipped by default; third-party dependency code is not analysed.
- Calls through wrappers or dynamic dispatch the scanner does not model may be missed (false negatives). Corpus precision/recall: see docs/notes/f1-rapor.md.
- Not scanned in this run: key-file, container, network or TLS.
- Each policy bundle covers part of its source document; points the source does not state explicitly are listed in the bundle's UNVERIFIED.md.
- No context file was given: criticality, data shelf life and migration time are defaults, not statements about this system. Exception: the criticality none of uses treated as test code was derived from their path, see "Test code by path".
