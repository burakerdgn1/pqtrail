// Package httpapi is the F4-6 HTTP skeleton.
//
// Handlers that are not implemented yet answer 501 after the caller is
// authenticated and authorized. Health and readiness do not require a token.
// The CLI serves this package with an empty directory until F4-7 reads
// bindings from Postgres.
package httpapi
