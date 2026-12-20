package release

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// WriteChecksums writes a SHA-256 file in sha256sum format for names in dir.
func WriteChecksums(dir, dest string, names []string) error {
	var b strings.Builder
	for _, name := range names {
		sum, err := fileSHA256(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s  %s\n", sum, name)
	}
	return os.WriteFile(dest, []byte(b.String()), 0o644) //nolint:gosec // G306: public checksum file
}

// VerifyChecksums checks every listed file against the digest file.
func VerifyChecksums(dir, sumFile string) error {
	f, err := os.Open(sumFile) //nolint:gosec // G304: operator-supplied checksum file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sum, name, ok := strings.Cut(line, "  ")
		if !ok {
			sum, name, ok = strings.Cut(line, " ")
			name = strings.TrimSpace(name)
		}
		if !ok || len(sum) != 64 || name == "" || strings.Contains(name, "..") || filepath.IsAbs(name) {
			return fmt.Errorf("release: bad checksum line %q", line)
		}
		got, err := fileSHA256(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("release: %s: %w", name, err)
		}
		if got != strings.ToLower(sum) {
			return fmt.Errorf("release: checksum mismatch for %s", name)
		}
		n++
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("release: no checksums in %s", sumFile)
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: path is a name listed in the checksum file
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
