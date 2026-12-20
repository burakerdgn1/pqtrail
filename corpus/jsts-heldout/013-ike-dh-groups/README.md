# 013-ike-dh-groups

Category: node-crypto. Named MODP groups (RFC 3526: group 14 is 2048 bit, group 16 is 4096 bit) and a prime supplied by the peer (UNRESOLVED per CONVENTIONS section 5).

Contract gap: `getDiffieHellman` is not in the CONVENTIONS table. It creates the same object as `createDiffieHellman`, and the group name fixes the size, so `DH-2048` / `DH-4096`.
