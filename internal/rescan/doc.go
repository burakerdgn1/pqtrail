// Package rescan compares two scans by finding fingerprint and builds a
// deterministic in-toto statement of the new, resolved, unchanged and
// unverified findings. Signing and log append take already-built bytes;
// this package does not hold keys or talk to the log.
package rescan
