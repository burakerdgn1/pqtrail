// Package keyfiles finds X.509 certificates, certificate requests, keys and
// key containers in files and describes them as CycloneDX 1.7 components.
//
// # What is read
//
// PEM (several blocks per file, also quoted or indented inside other text),
// DER, PKCS#8, PKCS#1, SEC1, encrypted PKCS#8, RFC 1423 encrypted PEM, OpenSSH
// private keys and public key lines, PKCS#12 (DER and BER), JKS, JCEKS, CSR and
// SubjectPublicKeyInfo. No password is ever tried: for encrypted content the
// container and its encryption, KDF and MAC algorithms are reported and the
// content is marked unresolved.
//
// # Secrets
//
// Private key bytes are read from the file but never leave the package. The
// only value computed from a private key is its public key, and of that only the
// SHA-256 of the SubjectPublicKeyInfo DER is reported. Errors consist of the
// location and a fixed reason word; errors of the standard library are never
// wrapped, because they may quote input.
//
// # Hostile input
//
// Every parser works on a bounded byte slice with bounded nesting and element
// counts, and all work is (near) linear in the input size.
package keyfiles
