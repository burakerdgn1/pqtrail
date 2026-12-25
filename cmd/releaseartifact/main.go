// Command releaseartifact writes or checks checksums and local provenance, and
// writes the third-party license file of the archives.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"pqtrail/internal/release"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "releaseartifact: %s\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: checksums|verify-checksums|provenance|verify-provenance|licenses")
	}
	switch args[0] {
	case "checksums":
		if len(args) < 3 {
			return fmt.Errorf("usage: checksums DIR NAME")
		}
		dir := args[1]
		return release.WriteChecksums(dir, filepath.Join(dir, "checksums.txt"), args[2:])
	case "verify-checksums":
		if len(args) != 3 {
			return fmt.Errorf("usage: verify-checksums DIR SUMFILE")
		}
		return release.VerifyChecksums(args[1], args[2])
	case "provenance":
		if len(args) < 5 {
			return fmt.Errorf("usage: provenance DEST COMMIT BUILDER ARTIFACT")
		}
		return release.WriteProvenance(args[1], release.ProvenanceInput{
			Commit: args[2], Builder: args[3], Artifacts: args[4:],
		})
	case "verify-provenance":
		if len(args) != 4 {
			return fmt.Errorf("usage: verify-provenance PROV COMMIT DIR")
		}
		return release.VerifyProvenance(args[1], args[2], args[3])
	case "licenses":
		if len(args) != 2 {
			return fmt.Errorf("usage: licenses DEST")
		}
		text, err := thirdPartyLicenses()
		if err != nil {
			return err
		}
		return os.WriteFile(args[1], text, 0o644) //nolint:gosec // G306: a public file of the archive
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
