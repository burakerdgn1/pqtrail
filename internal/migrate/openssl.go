package migrate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// opensslCandidates are absolute paths. PATH is never searched.
var opensslCandidates = []string{
	"/opt/homebrew/bin/openssl",
	"/opt/homebrew/opt/openssl@4/bin/openssl",
	"/opt/homebrew/opt/openssl@3/bin/openssl",
	"/usr/local/bin/openssl",
	"/usr/local/opt/openssl@4/bin/openssl",
	"/usr/local/opt/openssl@3/bin/openssl",
}

// ResolveOpenSSL returns a verified OpenSSL binary that can produce ML-DSA-65.
// LibreSSL and a PATH lookup are rejected.
func ResolveOpenSSL() (string, error) {
	var last error
	for _, cand := range opensslCandidates {
		resolved, err := verifyOpenSSL(cand)
		if err != nil {
			last = err
			continue
		}
		return resolved, nil
	}
	if last != nil {
		return "", fmt.Errorf("%w: no verified OpenSSL with ML-DSA-65: %w", ErrInvalid, last)
	}
	return "", fmt.Errorf("%w: no verified OpenSSL with ML-DSA-65", ErrInvalid)
}

func verifyOpenSSL(cand string) (string, error) {
	if !filepath.IsAbs(cand) {
		return "", fmt.Errorf("%w: openssl path is not absolute", ErrInvalid)
	}
	info, err := os.Lstat(cand)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		resolved, err := filepath.EvalSymlinks(cand)
		if err != nil {
			return "", err
		}
		cand = resolved
		info, err = os.Lstat(cand)
		if err != nil {
			return "", err
		}
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: openssl is not a regular file", ErrInvalid)
	}
	if info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("%w: openssl is not executable", ErrInvalid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("%w: openssl is group- or world-writable", ErrInvalid)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, cand, "version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: openssl version: %w", ErrInvalid, err)
	}
	ver := strings.TrimSpace(string(out))
	if strings.Contains(ver, "LibreSSL") || !strings.HasPrefix(ver, "OpenSSL ") {
		return "", fmt.Errorf("%w: %s is not OpenSSL", ErrInvalid, cand)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	list, err := exec.CommandContext(ctx2, cand, "list", "-public-key-algorithms").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: openssl algorithms: %w", ErrInvalid, err)
	}
	if !strings.Contains(string(list), "ML-DSA-65") {
		return "", fmt.Errorf("%w: %s cannot produce ML-DSA-65", ErrInvalid, cand)
	}
	return cand, nil
}
