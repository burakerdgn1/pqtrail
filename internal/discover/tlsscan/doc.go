// Package tlsscan reports which TLS versions, cipher suites, key exchange
// groups and certificates a server accepts, as CycloneDX 1.7 components.
//
// # Authorisation
//
// Only the targets of an Allowlist are contacted: exact host and port pairs for
// which the operator recorded who gave the permission. There are no wildcards,
// networks or ranges. Each name is resolved once and only the recorded address
// is connected to. Nothing a server sends leads to another connection: there
// are no redirects and no AIA, OCSP or CRL requests.
//
// # What is sent
//
// Plain crypto/tls handshakes, one at a time, with a delay between them and a
// limit per target. No application data, no client certificate. Trust is not
// judged: a certificate that does not verify is reported like any other.
//
// # What is seen
//
// Only what crypto/tls can offer (see limitations, which is also written to the
// CBOM). An option is "refused" only if the server said so, with a TLS alert
// made for that purpose or by answering with another version. Timeouts, resets,
// other alerts and everything else are "undetermined" and are listed in
// metadata.properties; they are never reported as absence.
//
// # Hybrid verification
//
// VerifyHybrid offers X25519MLKEM768 and the classical group X25519, each on
// its own handshake, and records the negotiated group and the certificate
// signature as separate fields. Scan writes the same observation to
// metadata.properties (pqtrail:tls.hybrid). If the hybrid group is absent or
// undetermined, the hybrid finding stays open. The result cites BSI
// TR-02102-1 Section 2.1 and TR-02102-2 Sections 3.1.3 and 3.4.2; it is not a
// statement that the endpoint has finished migrating.
//
// # Hostile servers
//
// Time, bytes read, handshakes, chain length and certificates are bounded. Text
// from the server reaches the output only through keyfiles (certificate names);
// errors are reduced to fixed words.
package tlsscan
