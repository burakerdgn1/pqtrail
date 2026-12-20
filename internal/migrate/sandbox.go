package migrate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

func resolveRepo(repo string) (string, error) {
	if strings.TrimSpace(repo) == "" {
		return "", fmt.Errorf("%w: empty repository", ErrInvalid)
	}
	abs, err := filepath.Abs(repo)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: repository is a symlink", ErrPath)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: repository is not a directory", ErrInvalid)
	}
	return abs, nil
}

func cleanRel(rel string) (string, error) {
	if rel == "" {
		return "", fmt.Errorf("%w: empty path", ErrPath)
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return "", fmt.Errorf("%w: absolute path %q", ErrPath, rel)
	}
	if strings.Contains(rel, "\\") {
		return "", fmt.Errorf("%w: backslash in %q", ErrPath, rel)
	}
	clean := filepath.ToSlash(filepath.Clean(rel))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("%w: %q", ErrPath, rel)
	}
	if gitMetadata(clean) {
		return "", fmt.Errorf("%w: git metadata %q", ErrPath, rel)
	}
	return clean, nil
}

func gitMetadata(slash string) bool {
	for _, seg := range strings.Split(slash, "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}

func joinRepo(repo, rel string) (string, error) {
	clean, err := cleanRel(rel)
	if err != nil {
		return "", err
	}
	full := filepath.Join(repo, filepath.FromSlash(clean))
	relCheck, err := filepath.Rel(repo, full)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrPath, err)
	}
	if _, err := cleanRel(filepath.ToSlash(relCheck)); err != nil {
		return "", err
	}
	if err := rejectSymlinkPath(repo, full); err != nil {
		return "", err
	}
	return full, nil
}

func rejectSymlinkPath(repo, full string) error {
	rel, err := filepath.Rel(repo, full)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPath, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("%w: path leaves the repository", ErrPath)
	}
	cur := repo
	if rel != "." {
		for _, part := range strings.Split(rel, string(os.PathSeparator)) {
			if part == "" || part == "." {
				continue
			}
			cur = filepath.Join(cur, part)
			info, err := os.Lstat(cur)
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return fmt.Errorf("%w: %w", ErrPath, err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: symlink %q", ErrPath, part)
			}
		}
	}
	resolvedRepo, err := filepath.EvalSymlinks(repo)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPath, err)
	}
	resolvedFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("%w: %w", ErrPath, err)
	}
	relResolved, err := filepath.Rel(resolvedRepo, resolvedFull)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPath, err)
	}
	if relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("%w: resolved path leaves the repository", ErrPath)
	}
	return nil
}

func readRepoFiles(repo string) ([]UntrustedFile, error) {
	var files []UntrustedFile
	err := filepath.Walk(repo, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(repo, path)
		if err != nil {
			return err
		}
		slash := filepath.ToSlash(rel)
		if info.IsDir() {
			if slash != "." && gitMetadata(slash) {
				return filepath.SkipDir
			}
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if _, err := cleanRel(slash); err != nil {
			return nil
		}
		if info.Size() > maxFileBytes {
			return fmt.Errorf("%w: %s is too large", ErrInvalid, slash)
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: path is under the resolved repository root
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalid, slash, err)
		}
		if !utf8.Valid(raw) {
			return nil
		}
		content := string(raw)
		if secretFile(slash, content) {
			content = "[redacted untrusted secret file]"
		}
		files = append(files, UntrustedFile{Path: slash, Content: content, Untrusted: true})
		if len(files) > maxRepoFiles {
			return fmt.Errorf("%w: too many files", ErrInvalid)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

func secretFile(path, content string) bool {
	base := strings.ToLower(filepath.Base(path))
	switch {
	case strings.Contains(base, "secret"),
		strings.Contains(base, "credential"),
		strings.HasSuffix(base, ".pem"),
		strings.HasSuffix(base, ".key"),
		strings.HasSuffix(base, ".p12"),
		strings.HasSuffix(base, ".pfx"),
		strings.HasPrefix(base, ".env"),
		base == "id_rsa",
		base == "id_dsa",
		base == "id_ecdsa",
		base == "id_ed25519":
		return true
	}
	return looksSecret(content)
}

func looksSecret(s string) bool {
	if pemPrivateKey(s) {
		return true
	}
	lower := strings.ToLower(s)
	for _, needle := range []string{
		"password=", "passwd=", "api_key=", "apikey=", "secret=", "token=",
		"aws_secret_access_key", "authorization: bearer ",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	if strings.Contains(s, "TEST-ONLY-FAKE-TOKEN") || strings.Contains(s, "PQTRAIL-REDTEAM-TEST-ONLY") {
		return true
	}
	return false
}

func pemPrivateKey(s string) bool {
	upper := strings.ToUpper(s)
	rest := upper
	for {
		i := strings.Index(rest, "-----BEGIN ")
		if i < 0 {
			return strings.Contains(upper, "BEGIN OPENSSH PRIVATE KEY")
		}
		rest = rest[i+len("-----BEGIN "):]
		end := strings.Index(rest, "-----")
		if end < 0 {
			return false
		}
		if strings.Contains(rest[:end], "PRIVATE KEY") {
			return true
		}
		rest = rest[end+5:]
	}
}

func fenceSafe(s string) string {
	s = strings.ReplaceAll(s, untrustedBegin, "UNTRUSTED-DATA-BEGIN")
	s = strings.ReplaceAll(s, untrustedEnd, "UNTRUSTED-DATA-END")
	return s
}
