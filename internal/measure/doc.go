// Package measure builds the ground-truth examples of corpus/keyfiles,
// corpus/tls and corpus/image at run time and measures scanners against them.
//
// The package never imports a scanner: the caller passes a ScanFunc. Keys,
// certificates, key stores, images and TLS servers are generated from the
// declarative recipes, so that no private key is ever stored in the
// repository. The meaning of the expected items is fixed in the
// CONVENTIONS.md of each corpus folder.
package measure
