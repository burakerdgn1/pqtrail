# 032-hybrid-pqc-handshake

Category: noble. Hybrid X25519 + ML-KEM-768 key exchange and ML-DSA-65 release signing. The string `X25519MLKEM768` is only an HKDF label.

Contract gap: `@noble/post-quantum` is not in the CONVENTIONS library list. Names and `nistQuantumSecurityLevel: 3` come from F1.md; primitive `kem` for ML-KEM is the schema value and not stated in CONVENTIONS.
