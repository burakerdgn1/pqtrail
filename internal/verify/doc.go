// Package verify is the portable half of evidence verification.
// It does not import the Tessera POSIX log driver, so GOOS=js GOARCH=wasm can build it.
// Log bytes arrive through Fetcher. The log writer stays in package evidence.
package verify
