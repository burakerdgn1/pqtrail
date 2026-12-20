# pqtrail report: npm-packages

## Summary

| | |
|---|---|
| Target | npm-packages |
| Commit | not a git repository |
| Scanner | pqtrail-scanner-jsts 0.1.0, pqtrail-scanner-keyfiles 0.1.0 |
| CBOM digest | sha256:4501b8d7b93c00e1efdea9189807d86bae4a53767509acc00d53fc8fa36ab069 |
| Policy | bafin-am-11-2026@2026-12-07 |
| Policy digest | sha256:7849995247478140cf99b3f880d49c4a516fd48a608540f4c229b2c8a09616e0 |
| Policy | nis-cg-roadmap@2025-06 |
| Policy digest | sha256:1b7e5b76658a91fe160c3219bc2aa526a73b6b1830048362951ad908ea6f509b |
| Policy | tr-02102-1@2026-01 |
| Policy digest | sha256:3330642f62af73ea4163ff211183bb1838371c76489dc98f423640941f94990b |
| Engine | opa 1.23.2 |
| Evaluation date | 2026-12-17 \(set with --date; not the day of the scan\) |
| Context digest | sha256:56ab0fff7f2308ad1c2bb7aebe3ad226bde0abb649ff8bcbbe9b210c1aacc4e2 |
| Result digest | sha256:358e008a23f62688b928b2c176e99824877d77285dde65ba192ea85747034823 |
| Cryptographic assets | 18 resolved, 3 unresolved |
| Findings | critical 0, high 23, medium 17, low 17, info 7 |
| Uses marked as test code | 0, 0 of them treated as test code; see "Test code by path" |

## Evaluation context

Supplied by the operator in a context file, which is not part of the scanned repository. Values the file leaves out are pqtrail's defaults. pqtrail does not check whether they suit this system.

| | |
|---|---|
| Assumed quantum threat year | 2030 |
| Default criticality | normal |
| Default data shelf life | 5 years |
| Default migration time | 3 years |
| Test code marks (testCode) | none |

### Rules

Applied in this order; a later rule overrides what it sets.

| # | Glob | Criticality | Data shelf life (years) | Migration (years) | Uses matched |
|---|---|---|---|---|---|
| 1 | certs/\*\* | critical | 15 | — | 12 |
| 2 | jose/\*\* | high | 10 | — | 33 |

### Criticality none

No asset has criticality none.

## Findings

Sorted by severity, then deadline. No deadline means that the source names no date: act now for medium and above, informational for low and info.

| Severity | Criticality | Deadline | Rule | Asset | Locations | Message | Source |
|---|---|---|---|---|---|---|---|
| high | critical | — | TR02102-1-RSA-KEYLEN | RSA-2048 | certs/server.crt:1, certs/server.key:1 | RSA modulus of 2048 bits is below the recommended minimum of 3000 bits \(the transitional conformance of \>= 2000-bit RSA keys ended in 2023, see version history 2020-01\). | BSI TR-02102-1 2026-01, §2.3.2, p. 33 |
| high | critical | — | TR02102-1-RSA-KEYLEN | private-key RSA-2048 | certs/server.key:1 | RSA modulus of 2048 bits is below the recommended minimum of 3000 bits \(the transitional conformance of \>= 2000-bit RSA keys ended in 2023, see version history 2020-01\). | BSI TR-02102-1 2026-01, §2.3.2, p. 33 |
| high | critical | 2030-12-31 | BAFIN-AM-PRIORITY | private-key ECDSA-P-384 | certs/ca.key:1 | private-key ECDSA-P-384 is quantum-vulnerable and pqtrail maps it to the priority group \(criticality "critical"\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2 |
| high | critical | 2030-12-31 | BAFIN-AM-PRIORITY | ECDSA-SHA-384 | certs/ca.crt:1, certs/server.crt:1 | ECDSA-SHA-384 is quantum-vulnerable and pqtrail maps it to the priority group \(criticality "critical"\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2 |
| high | critical | 2030-12-31 | BAFIN-AM-PRIORITY | RSA-2048 | certs/server.crt:1, certs/server.key:1 | RSA-2048 is quantum-vulnerable and pqtrail maps it to the priority group \(criticality "critical"\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2 |
| high | high | 2030-12-31 | BAFIN-AM-PRIORITY | RSA-OAEP | jose/dist/webapi/lib/key\_management.js:110, jose/dist/webapi/lib/key\_management.js:171 | RSA-OAEP is quantum-vulnerable and pqtrail maps it to the priority group \(criticality "high"\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2 |
| high | critical | 2030-12-31 | BAFIN-AM-PRIORITY | private-key Ed25519 | certs/signing.key:1 | private-key Ed25519 is quantum-vulnerable and pqtrail maps it to the priority group \(criticality "critical"\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2 |
| high | critical | 2030-12-31 | BAFIN-AM-PRIORITY | private-key RSA-2048 | certs/server.key:1 | private-key RSA-2048 is quantum-vulnerable and pqtrail maps it to the priority group \(criticality "critical"\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2 |
| high | critical | 2030-12-31 | BAFIN-AM-PRIORITY | X.509 ECDSA-SHA-384 | certs/server.crt:1 | X.509 ECDSA-SHA-384 is quantum-vulnerable and pqtrail maps it to the priority group \(criticality "critical"\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2 |
| high | critical | 2030-12-31 | BAFIN-AM-PRIORITY | X.509 ECDSA-SHA-384 | certs/ca.crt:1 | X.509 ECDSA-SHA-384 is quantum-vulnerable and pqtrail maps it to the priority group \(criticality "critical"\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2 |
| high | critical | 2030-12-31 | BAFIN-AM-PRIORITY | Ed25519 | certs/signing.key:1 | Ed25519 is quantum-vulnerable and pqtrail maps it to the priority group \(criticality "critical"\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2 |
| high | normal | 2030-12-31 | BAFIN-AM-PRIORITY | RSA | node-forge/lib/rsa.js:998, node-forge/lib/rsa.js:1078 | RSA is quantum-vulnerable and pqtrail maps it to the priority group \(data shelf life plus migration time exceed the quantum threat horizon \(Mosca\)\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2; 3.2, Abs. 2 |
| high | critical | 2030-12-31 | BAFIN-AM-PRIORITY | ECDSA-P-384 | certs/ca.crt:1, certs/ca.key:1 | ECDSA-P-384 is quantum-vulnerable and pqtrail maps it to the priority group \(criticality "critical"\). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.4 \(Priorisierung\), Abs. 2 |
| high | critical | 2030-12-31 | NIS-CG-HIGH-RISK | private-key ECDSA-P-384 | certs/ca.key:1 | private-key ECDSA-P-384 is quantum-vulnerable and pqtrail maps its criticality "critical" to a high-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating high-risk use cases by the end of 2030. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| high | critical | 2030-12-31 | NIS-CG-HIGH-RISK | ECDSA-SHA-384 | certs/ca.crt:1, certs/server.crt:1 | ECDSA-SHA-384 is quantum-vulnerable and pqtrail maps its criticality "critical" to a high-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating high-risk use cases by the end of 2030. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| high | critical | 2030-12-31 | NIS-CG-HIGH-RISK | RSA-2048 | certs/server.crt:1, certs/server.key:1 | RSA-2048 is quantum-vulnerable and pqtrail maps its criticality "critical" to a high-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating high-risk use cases by the end of 2030. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| high | high | 2030-12-31 | NIS-CG-HIGH-RISK | RSA-OAEP | jose/dist/webapi/lib/key\_management.js:110, jose/dist/webapi/lib/key\_management.js:171 | RSA-OAEP is quantum-vulnerable and pqtrail maps its criticality "high" to a high-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating high-risk use cases by the end of 2030. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| high | critical | 2030-12-31 | NIS-CG-HIGH-RISK | private-key Ed25519 | certs/signing.key:1 | private-key Ed25519 is quantum-vulnerable and pqtrail maps its criticality "critical" to a high-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating high-risk use cases by the end of 2030. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| high | critical | 2030-12-31 | NIS-CG-HIGH-RISK | private-key RSA-2048 | certs/server.key:1 | private-key RSA-2048 is quantum-vulnerable and pqtrail maps its criticality "critical" to a high-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating high-risk use cases by the end of 2030. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| high | critical | 2030-12-31 | NIS-CG-HIGH-RISK | X.509 ECDSA-SHA-384 | certs/server.crt:1 | X.509 ECDSA-SHA-384 is quantum-vulnerable and pqtrail maps its criticality "critical" to a high-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating high-risk use cases by the end of 2030. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| high | critical | 2030-12-31 | NIS-CG-HIGH-RISK | X.509 ECDSA-SHA-384 | certs/ca.crt:1 | X.509 ECDSA-SHA-384 is quantum-vulnerable and pqtrail maps its criticality "critical" to a high-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating high-risk use cases by the end of 2030. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| high | critical | 2030-12-31 | NIS-CG-HIGH-RISK | Ed25519 | certs/signing.key:1 | Ed25519 is quantum-vulnerable and pqtrail maps its criticality "critical" to a high-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating high-risk use cases by the end of 2030. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| high | critical | 2030-12-31 | NIS-CG-HIGH-RISK | ECDSA-P-384 | certs/ca.crt:1, certs/ca.key:1 | ECDSA-P-384 is quantum-vulnerable and pqtrail maps its criticality "critical" to a high-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating high-risk use cases by the end of 2030. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| medium | high | — | NIS-CG-NOT-ASSESSED | UNRESOLVED | jose/dist/webapi/key/generate\_key\_pair.js:28, jose/dist/webapi/key/generate\_secret.js:32, jose/dist/webapi/key/import.js:20, jose/dist/webapi/lib/asn1.js:102, jose/dist/webapi/lib/jws\_sign.js:34, +5 more | Not assessed: the algorithm could not be determined statically. Manual review required. | pqtrail policy nis-cg-roadmap 2025-06, §assets that cannot be assessed |
| medium | normal | — | NIS-CG-NOT-ASSESSED | UNRESOLVED | node-forge/lib/pbkdf2.js:58, node-forge/lib/pbkdf2.js:60, node-forge/lib/pbkdf2.js:63, node-forge/lib/pbkdf2.js:70 | Not assessed: the algorithm could not be determined statically. Manual review required. | pqtrail policy nis-cg-roadmap 2025-06, §assets that cannot be assessed |
| medium | high | — | NIS-CG-NOT-ASSESSED | UNRESOLVED | jose/dist/webapi/lib/buffer\_utils.js:61 | Not assessed: the algorithm could not be determined statically. Manual review required. | pqtrail policy nis-cg-roadmap 2025-06, §assets that cannot be assessed |
| medium | critical | — | TR02102-1-EC-CURVE-UNKNOWN | ECDSA-SHA-384 | certs/ca.crt:1, certs/server.crt:1 | The elliptic curve or its group order could not be determined; at least 250 bits are recommended \(q \>= 2^250\). Check by hand. | BSI TR-02102-1 2026-01, §2.3.6, 5.3.3, p. 37, 54 |
| medium | high | — | TR02102-1-KEYLEN-UNKNOWN | RSA-OAEP | jose/dist/webapi/lib/key\_management.js:110, jose/dist/webapi/lib/key\_management.js:171 | Key length \(modulus / prime p\) could not be determined statically; TR-02102-1 recommends at least 3000 bits. Check by hand. | BSI TR-02102-1 2026-01, §2.3.2, 2.3.5, 5.3.1, 5.3.2, p. 33, 36, 52, 53 |
| medium | normal | — | TR02102-1-KEYLEN-UNKNOWN | RSA | node-forge/lib/rsa.js:998, node-forge/lib/rsa.js:1078 | Key length \(modulus / prime p\) could not be determined statically; TR-02102-1 recommends at least 3000 bits. Check by hand. | BSI TR-02102-1 2026-01, §2.3.2, 2.3.5, 5.3.1, 5.3.2, p. 33, 36, 52, 53 |
| medium | high | — | TR02102-1-UNRESOLVED | UNRESOLVED | jose/dist/webapi/key/generate\_key\_pair.js:28, jose/dist/webapi/key/generate\_secret.js:32, jose/dist/webapi/key/import.js:20, jose/dist/webapi/lib/asn1.js:102, jose/dist/webapi/lib/jws\_sign.js:34, +5 more | Cannot be evaluated: algorithm not statically determined. Manual review required. | pqtrail policy tr-02102-1 2026-01, §unresolved assets \(S1\) |
| medium | normal | — | TR02102-1-UNRESOLVED | UNRESOLVED | node-forge/lib/pbkdf2.js:58, node-forge/lib/pbkdf2.js:60, node-forge/lib/pbkdf2.js:63, node-forge/lib/pbkdf2.js:70 | Cannot be evaluated: algorithm not statically determined. Manual review required. | pqtrail policy tr-02102-1 2026-01, §unresolved assets \(S1\) |
| medium | high | — | TR02102-1-UNRESOLVED | UNRESOLVED | jose/dist/webapi/lib/buffer\_utils.js:61 | Cannot be evaluated: algorithm not statically determined. Manual review required. | pqtrail policy tr-02102-1 2026-01, §unresolved assets \(S1\) |
| medium | high | 2028-12-31 | BAFIN-AM-INVENTORY | UNRESOLVED | jose/dist/webapi/key/generate\_key\_pair.js:28, jose/dist/webapi/key/generate\_secret.js:32, jose/dist/webapi/key/import.js:20, jose/dist/webapi/lib/asn1.js:102, jose/dist/webapi/lib/jws\_sign.js:34, +5 more | Inventory incomplete: the algorithm could not be determined statically. BaFin expects a complete cryptographic inventory, with unresolved items marked, by the end of 2028. Manual review required. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.3, Abs. 2 |
| medium | normal | 2028-12-31 | BAFIN-AM-INVENTORY | UNRESOLVED | node-forge/lib/pbkdf2.js:58, node-forge/lib/pbkdf2.js:60, node-forge/lib/pbkdf2.js:63, node-forge/lib/pbkdf2.js:70 | Inventory incomplete: the algorithm could not be determined statically. BaFin expects a complete cryptographic inventory, with unresolved items marked, by the end of 2028. Manual review required. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.3, Abs. 2 |
| medium | high | 2028-12-31 | BAFIN-AM-INVENTORY | UNRESOLVED | jose/dist/webapi/lib/buffer\_utils.js:61 | Inventory incomplete: the algorithm could not be determined statically. BaFin expects a complete cryptographic inventory, with unresolved items marked, by the end of 2028. Manual review required. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.3, Abs. 2 |
| medium | critical | 2031-12-31 | TR02102-1-CLASSIC-KA | RSA-2048 | certs/server.crt:1, certs/server.key:1 | RSA key whose use \(key transport or signature\) could not be determined. pqtrail applies the earlier date as a precaution: the sole use of classical key agreement / key transport is only recommended until the end of 2031. That restriction applies only to key exchange; RSA signatures are expected to be recommended until 2035 \(Section 5.3.1, p. 52\). Check the use by hand. | BSI TR-02102-1 2026-01, §2.1, 2.3 \(Table 2.2\), 5.3.1, p. 28, 30, 52 |
| medium | high | 2031-12-31 | TR02102-1-CLASSIC-KA | RSA-OAEP | jose/dist/webapi/lib/key\_management.js:110, jose/dist/webapi/lib/key\_management.js:171 | Sole use of a classical key agreement / key transport mechanism is only recommended until the end of 2031; afterwards only in combination with a quantum-safe KEM \(hybrid\). | BSI TR-02102-1 2026-01, §2.1, 2.3 \(Table 2.2\), p. 28, 30 |
| medium | critical | 2031-12-31 | TR02102-1-CLASSIC-KA | private-key RSA-2048 | certs/server.key:1 | RSA key whose use \(key transport or signature\) could not be determined. pqtrail applies the earlier date as a precaution: the sole use of classical key agreement / key transport is only recommended until the end of 2031. That restriction applies only to key exchange; RSA signatures are expected to be recommended until 2035 \(Section 5.3.1, p. 52\). Check the use by hand. | BSI TR-02102-1 2026-01, §2.1, 2.3 \(Table 2.2\), 5.3.1, p. 28, 30, 52 |
| medium | normal | 2031-12-31 | TR02102-1-CLASSIC-KA | RSA | node-forge/lib/rsa.js:998, node-forge/lib/rsa.js:1078 | RSA key whose use \(key transport or signature\) could not be determined. pqtrail applies the earlier date as a precaution: the sole use of classical key agreement / key transport is only recommended until the end of 2031. That restriction applies only to key exchange; RSA signatures are expected to be recommended until 2035 \(Section 5.3.1, p. 52\). Check the use by hand. | BSI TR-02102-1 2026-01, §2.1, 2.3 \(Table 2.2\), 5.3.1, p. 28, 30, 52 |
| medium | normal | 2035-12-31 | NIS-CG-MEDIUM-RISK | RSA | node-forge/lib/rsa.js:998, node-forge/lib/rsa.js:1078 | RSA is quantum-vulnerable and pqtrail maps its criticality "normal" to a medium-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating medium-risk use cases by the end of 2035. | NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography \(as summarised in BaFin AM 11/2026 §2\) 2025-06, §via BaFin AM 11/2026 §2, Abs. 2 |
| low | critical | — | TR02102-1-EC-PARAMS | private-key ECDSA-P-384 | certs/ca.key:1 | EC system parameters P-384 are not among the recommended parameters of Table B.3 \(brainpoolP256r1, brainpoolP320r1, brainpoolP384r1, brainpoolP512r1\). | BSI TR-02102-1 2026-01, §B.3 \(Table B.3\), p. 75 |
| low | critical | — | TR02102-1-EC-PARAMS | private-key Ed25519 | certs/signing.key:1 | EC system parameters Ed25519 are not among the recommended parameters of Table B.3 \(brainpoolP256r1, brainpoolP320r1, brainpoolP384r1, brainpoolP512r1\). | BSI TR-02102-1 2026-01, §B.3 \(Table B.3\), p. 75 |
| low | critical | — | TR02102-1-EC-PARAMS | Ed25519 | certs/signing.key:1 | EC system parameters other/Ed25519 are not among the recommended parameters of Table B.3 \(brainpoolP256r1, brainpoolP320r1, brainpoolP384r1, brainpoolP512r1\). | BSI TR-02102-1 2026-01, §B.3 \(Table B.3\), p. 75 |
| low | critical | — | TR02102-1-EC-PARAMS | ECDSA-P-384 | certs/ca.crt:1, certs/ca.key:1 | EC system parameters nist/P-384 are not among the recommended parameters of Table B.3 \(brainpoolP256r1, brainpoolP320r1, brainpoolP384r1, brainpoolP512r1\). | BSI TR-02102-1 2026-01, §B.3 \(Table B.3\), p. 75 |
| low | critical | — | TR02102-1-EDDSA-NOT-LISTED | private-key Ed25519 | certs/signing.key:1 | EdDSA is not among the recommended signature algorithms of Table 5.3 \(RSA, DSA, ECDSA, ECKDSA/ECKCDSA, ECGDSA\). | BSI TR-02102-1 2026-01, §5.3 \(Table 5.3\), p. 51 |
| low | critical | — | TR02102-1-EDDSA-NOT-LISTED | Ed25519 | certs/signing.key:1 | EdDSA is not among the recommended signature algorithms of Table 5.3 \(RSA, DSA, ECDSA, ECKDSA/ECKCDSA, ECGDSA\). | BSI TR-02102-1 2026-01, §5.3 \(Table 5.3\), p. 51 |
| low | high | — | TR02102-1-HMAC-HASH-UNKNOWN | HMAC | jose/dist/webapi/lib/content\_encryption.js:18, jose/dist/webapi/lib/content\_encryption.js:25, jose/dist/webapi/lib/content\_encryption.js:35, jose/dist/webapi/lib/content\_encryption.js:36 | The hash function used by HMAC / HKDF could not be determined statically; HMAC is recommended only with a hash function of Table 4.1. Check by hand. | BSI TR-02102-1 2026-01, §5.2 \(Table 5.1\), 4 \(Table 4.1\), p. 49, 50, 47 |
| low | high | — | TR02102-1-PBKDF | PBKDF2 | jose/dist/webapi/lib/key\_management.js:35 | Password-based key derivation other than a hardware-backed MAC or Argon2id is not recommended. | BSI TR-02102-1 2026-01, §B.1.2, p. 74 |
| low | critical | — | TR02102-1-PRIVATE-KEY-STORAGE | private-key RSA-2048 | certs/server.key:1 | The RSA private key is stored in a file without encryption. The TR recommends storing it on a protected storage medium and/or encrypted; whether the medium is protected cannot be seen by a scan. Check by hand. | BSI TR-02102-1 2026-01, §2.3.2, p. 32 |
| low | high | — | TR02102-1-RNG-UNSPECIFIED | CSPRNG | jose/dist/webapi/key/generate\_secret.js:15, jose/dist/webapi/lib/content\_encryption.js:4, jose/dist/webapi/lib/content\_encryption.js:10, jose/dist/webapi/lib/key\_management.js:175, jose/dist/webapi/lib/key\_management.js:180, +2 more | The functionality class of the random number generator cannot be determined statically. Recommended are PTG.3, DRG.3, DRG.4 and DRT.1, seeded from a suitable source; the Linux /dev/random is assessed as generally suitable if the DRG.3 or NTG.1 requirements are met. | BSI TR-02102-1 2026-01, §8, 8.2, 8.5.1 \(Remark 8.1\), p. 63, 64, 66, 68 |
| low | critical | 2035-12-31 | TR02102-1-CLASSIC-SIG | private-key ECDSA-P-384 | certs/ca.key:1 | Classical \(not quantum-safe\) signature mechanisms are only recommended until the end of 2035; plan migration to \(hybrid\) quantum-safe signatures. | BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52 |
| low | critical | 2035-12-31 | TR02102-1-CLASSIC-SIG | ECDSA-SHA-384 | certs/ca.crt:1, certs/server.crt:1 | Classical \(not quantum-safe\) signature mechanisms are only recommended until the end of 2035; plan migration to \(hybrid\) quantum-safe signatures. | BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52 |
| low | critical | 2035-12-31 | TR02102-1-CLASSIC-SIG | private-key Ed25519 | certs/signing.key:1 | Classical \(not quantum-safe\) signature mechanisms are only recommended until the end of 2035; plan migration to \(hybrid\) quantum-safe signatures. | BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52 |
| low | critical | 2035-12-31 | TR02102-1-CLASSIC-SIG | X.509 ECDSA-SHA-384 | certs/server.crt:1 | Classical \(not quantum-safe\) signature mechanisms are only recommended until the end of 2035; plan migration to \(hybrid\) quantum-safe signatures. | BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52 |
| low | critical | 2035-12-31 | TR02102-1-CLASSIC-SIG | X.509 ECDSA-SHA-384 | certs/ca.crt:1 | Classical \(not quantum-safe\) signature mechanisms are only recommended until the end of 2035; plan migration to \(hybrid\) quantum-safe signatures. | BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52 |
| low | critical | 2035-12-31 | TR02102-1-CLASSIC-SIG | Ed25519 | certs/signing.key:1 | Classical \(not quantum-safe\) signature mechanisms are only recommended until the end of 2035; plan migration to \(hybrid\) quantum-safe signatures. | BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52 |
| low | critical | 2035-12-31 | TR02102-1-CLASSIC-SIG | ECDSA-P-384 | certs/ca.crt:1, certs/ca.key:1 | Classical \(not quantum-safe\) signature mechanisms are only recommended until the end of 2035; plan migration to \(hybrid\) quantum-safe signatures. | BSI TR-02102-1 2026-01, §2.1, 5.3, p. 28, 52 |
| info | critical | — | BAFIN-AM-CERT-SIGNATURE-RISK | X.509 ECDSA-SHA-384 | certs/server.crt:1 | X.509 ECDSA-SHA-384 is a certificate with a quantum-vulnerable signature. BaFin expects the quantum risk assessment \(complete by the end of 2029\) to treat forged signatures on long-lived trust anchors and certificate infrastructures as a risk distinct from "harvest now, decrypt later". The scan does not determine whether this is such a trust anchor. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.2, Abs. 2 |
| info | critical | — | BAFIN-AM-CERT-SIGNATURE-RISK | X.509 ECDSA-SHA-384 | certs/ca.crt:1 | X.509 ECDSA-SHA-384 is a certificate with a quantum-vulnerable signature. BaFin expects the quantum risk assessment \(complete by the end of 2029\) to treat forged signatures on long-lived trust anchors and certificate infrastructures as a risk distinct from "harvest now, decrypt later". The scan does not determine whether this is such a trust anchor. | BaFin Aufsichtsmitteilung 11/2026 \(BA\) 2026-12-07, §3.2, Abs. 2 |
| info | high | — | TR02102-1-AES | AES-CBC | jose/dist/webapi/lib/content\_encryption.js:18, jose/dist/webapi/lib/content\_encryption.js:28, jose/dist/webapi/lib/content\_encryption.js:42 | AES \(AES-128/192/256\) is a recommended block cipher; for long-term protection a 256-bit key is advisable. | BSI TR-02102-1 2026-01, §3, 3.1 \(Table 3.1\), p. 40 |
| info | high | — | TR02102-1-AES | AES-GCM | jose/dist/webapi/lib/content\_encryption.js:52, jose/dist/webapi/lib/content\_encryption.js:73 | AES \(AES-128/192/256\) is a recommended block cipher; for long-term protection a 256-bit key is advisable. | BSI TR-02102-1 2026-01, §3, 3.1 \(Table 3.1\), p. 40 |
| info | high | — | TR02102-1-KEYWRAP | AES-KW | jose/dist/webapi/lib/key\_management.js:15, jose/dist/webapi/lib/key\_management.js:18 | AES key wrapping \(KW / KWP\) is recommended for particularly high security requirements and key material longer than one block. | BSI TR-02102-1 2026-01, §3.3, p. 45 |
| info | high | — | TR02102-1-MAC | HMAC-SHA-256 | jose/dist/webapi/lib/content\_encryption.js:35, jose/dist/webapi/lib/key\_management.js:14, jose/dist/webapi/lib/key\_management.js:18 | Recommended MAC scheme \(Table 5.1\); observe key length \>= 128 bits and tag length requirements \(Table 5.2\). | BSI TR-02102-1 2026-01, §5.2 \(Tables 5.1, 5.2\), p. 50 |
| info | high | — | TR02102-1-RSA-OAEP | RSA-OAEP | jose/dist/webapi/lib/key\_management.js:110, jose/dist/webapi/lib/key\_management.js:171 | RSA-OAEP \(EME-OAEP\) is the recommended padding for RSA encryption; migration deadline and key length are assessed separately. | BSI TR-02102-1 2026-01, §2.3.2 \(Table 2.4\), p. 33 |

## Roadmap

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

### Act now (8)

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

### By 2027 (0)

None.

### By 2028 (0)

None.

### By 2029 (0)

None.

### By 2030 (6)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| ECDSA-P-384 | 2030-12-31 | high | critical | at risk: 15 + 3 &gt; 4 | certs/ca.crt:1, certs/ca.key:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; TR02102-1-EC-PARAMS: low |
| Ed25519 | 2030-12-31 | high | critical | at risk: 15 + 3 &gt; 4 | certs/signing.key:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; TR02102-1-EC-PARAMS: low; TR02102-1-EDDSA-NOT-LISTED: low |
| X.509 ECDSA-SHA-384 | 2030-12-31 | high | critical | — | certs/server.crt:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; BAFIN-AM-CERT-SIGNATURE-RISK: info |
| X.509 ECDSA-SHA-384 | 2030-12-31 | high | critical | — | certs/ca.crt:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; BAFIN-AM-CERT-SIGNATURE-RISK: info |
| private-key ECDSA-P-384 | 2030-12-31 | high | critical | — | certs/ca.key:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; TR02102-1-EC-PARAMS: low |
| private-key Ed25519 | 2030-12-31 | high | critical | — | certs/signing.key:1 | BAFIN-AM-PRIORITY: high, 2030-12-31; NIS-CG-HIGH-RISK: high, 2030-12-31; TR02102-1-CLASSIC-SIG: low, 2035-12-31; TR02102-1-EC-PARAMS: low; TR02102-1-EDDSA-NOT-LISTED: low |

### By 2031 (0)

None.

### By 2035 (0)

None.

### No deadline (7)

| Asset | Deadline | Severity | Criticality | Mosca | Locations | Findings |
|---|---|---|---|---|---|---|
| CSPRNG | — | low | high | — | jose/dist/webapi/key/generate\_secret.js:15, jose/dist/webapi/lib/content\_encryption.js:4, jose/dist/webapi/lib/content\_encryption.js:10, jose/dist/webapi/lib/key\_management.js:175, jose/dist/webapi/lib/key\_management.js:180, +2 more | TR02102-1-RNG-UNSPECIFIED: low |
| HMAC | — | low | high | — | jose/dist/webapi/lib/content\_encryption.js:18, jose/dist/webapi/lib/content\_encryption.js:25, jose/dist/webapi/lib/content\_encryption.js:35, jose/dist/webapi/lib/content\_encryption.js:36 | TR02102-1-HMAC-HASH-UNKNOWN: low |
| PBKDF2 | — | low | high | — | jose/dist/webapi/lib/key\_management.js:35 | TR02102-1-PBKDF: low |
| AES-CBC | — | info | high | — | jose/dist/webapi/lib/content\_encryption.js:18, jose/dist/webapi/lib/content\_encryption.js:28, jose/dist/webapi/lib/content\_encryption.js:42 | TR02102-1-AES: info |
| AES-GCM | — | info | high | — | jose/dist/webapi/lib/content\_encryption.js:52, jose/dist/webapi/lib/content\_encryption.js:73 | TR02102-1-AES: info |
| AES-KW | — | info | high | — | jose/dist/webapi/lib/key\_management.js:15, jose/dist/webapi/lib/key\_management.js:18 | TR02102-1-KEYWRAP: info |
| HMAC-SHA-256 | — | info | high | — | jose/dist/webapi/lib/content\_encryption.js:35, jose/dist/webapi/lib/key\_management.js:14, jose/dist/webapi/lib/key\_management.js:18 | TR02102-1-MAC: info |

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
| jose/dist/webapi/key/generate\_key\_pair.js:28 | webcrypto.subtle.generateKey | unknown |
| jose/dist/webapi/key/generate\_secret.js:32 | webcrypto.subtle.generateKey | unknown |
| jose/dist/webapi/key/import.js:20 | webcrypto.subtle.importKey | unknown |
| jose/dist/webapi/lib/asn1.js:102 | webcrypto.subtle.importKey | unknown |
| jose/dist/webapi/lib/jws\_sign.js:34 | webcrypto.subtle.sign | unknown |
| jose/dist/webapi/lib/jws\_verify.js:65 | webcrypto.subtle.verify | unknown |
| jose/dist/webapi/lib/key.js:137 | webcrypto.subtle.importKey | unknown |
| jose/dist/webapi/lib/key.js:140 | webcrypto.subtle.importKey | unknown |
| jose/dist/webapi/lib/key\_management.js:50 | webcrypto.subtle.deriveBits | unknown |
| jose/dist/webapi/lib/key\_management.js:156 | webcrypto.subtle.generateKey | unknown |
| node-forge/lib/pbkdf2.js:58 | node:crypto.pbkdf2Sync | kdf |
| node-forge/lib/pbkdf2.js:60 | node:crypto.pbkdf2Sync | kdf |
| node-forge/lib/pbkdf2.js:63 | node:crypto.pbkdf2 | kdf |
| node-forge/lib/pbkdf2.js:70 | node:crypto.pbkdf2 | kdf |
| jose/dist/webapi/lib/buffer\_utils.js:61 | webcrypto.subtle.digest | hash |

## Test code by path

No use is in a file whose path looks like test code.

## Inventory

| Asset | Primitive | Occurrences |
|---|---|---|
| AES-CBC | block-cipher | jose/dist/webapi/lib/content\_encryption.js:18, jose/dist/webapi/lib/content\_encryption.js:28, jose/dist/webapi/lib/content\_encryption.js:42 |
| AES-GCM | ae | jose/dist/webapi/lib/content\_encryption.js:52, jose/dist/webapi/lib/content\_encryption.js:73 |
| AES-KW | key-wrap | jose/dist/webapi/lib/key\_management.js:15, jose/dist/webapi/lib/key\_management.js:18 |
| CSPRNG | drbg | jose/dist/webapi/key/generate\_secret.js:15, jose/dist/webapi/lib/content\_encryption.js:4, jose/dist/webapi/lib/content\_encryption.js:10, +4 more |
| ECDSA-P-384 | signature | certs/ca.crt:1, certs/ca.key:1 |
| ECDSA-SHA-384 | signature | certs/ca.crt:1, certs/server.crt:1 |
| Ed25519 | signature | certs/signing.key:1 |
| HMAC | mac | jose/dist/webapi/lib/content\_encryption.js:18, jose/dist/webapi/lib/content\_encryption.js:25, jose/dist/webapi/lib/content\_encryption.js:35, +1 more |
| HMAC-SHA-256 | mac | jose/dist/webapi/lib/content\_encryption.js:35, jose/dist/webapi/lib/key\_management.js:14, jose/dist/webapi/lib/key\_management.js:18 |
| PBKDF2 | kdf | jose/dist/webapi/lib/key\_management.js:35 |
| RSA | pke | node-forge/lib/rsa.js:998, node-forge/lib/rsa.js:1078 |
| RSA-2048 | pke | certs/server.crt:1, certs/server.key:1 |
| RSA-OAEP | pke | jose/dist/webapi/lib/key\_management.js:110, jose/dist/webapi/lib/key\_management.js:171 |
| X.509 ECDSA-SHA-384 | — | certs/server.crt:1 |
| X.509 ECDSA-SHA-384 | — | certs/ca.crt:1 |
| private-key ECDSA-P-384 | — | certs/ca.key:1 |
| private-key Ed25519 | — | certs/signing.key:1 |
| private-key RSA-2048 | — | certs/server.key:1 |

## Scan coverage

- pqtrail-scanner-jsts: filesScanned: 95
- pqtrail-scanner-jsts: skipped.byteCap: 0
- pqtrail-scanner-jsts: skipped.excludedDirs: 0
- pqtrail-scanner-jsts: skipped.fileCap: 0
- pqtrail-scanner-jsts: skipped.symlink: 0
- pqtrail-scanner-jsts: skipped.tooLarge: 0
- pqtrail-scanner-jsts: skipped.unreadable: 0
- pqtrail-scanner-keyfiles: keyfile.files: 138
- pqtrail-scanner-keyfiles: keyfile.skipped.dirTooLarge: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.fileCap: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.gitDirs: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.limit: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.malformed: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.marker: 1
- pqtrail-scanner-keyfiles: keyfile.skipped.outputCap: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.partial: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.special: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.symlink: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.tooDeep: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.tooLarge: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.unreadable: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.unrecognized: 0
- pqtrail-scanner-keyfiles: keyfile.skipped.unsupported: 0
- pqtrail-scanner-keyfiles: skipped \(first 1\): jose/dist/webapi/key/import.js

## Measurement limits

- Commit is the target's HEAD. pqtrail does not run git on the target, so uncommitted and untracked files in the scanned directory are included and not distinguished.
- JS/TS sources are analysed statically (TypeScript Compiler API). Values computed at run time (environment, parameters, user input) are reported as unresolved, never guessed.
- node_modules, dist, build, out, coverage, vendor, *.min.js and *.d.ts are skipped by default; third-party dependency code is not analysed.
- Calls through wrappers or dynamic dispatch the scanner does not model may be missed (false negatives). Corpus precision/recall: see docs/notes/f1-rapor.md.
- Key and certificate files: no password is tried, so the content of encrypted containers is unknown; JWK and base64-wrapped PEM are not recognised.
- Not scanned in this run: container, network or TLS.
- Each policy bundle covers part of its source document; points the source does not state explicitly are listed in the bundle's UNVERIFIED.md.
