//go:build unix

package migrate

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// openRepoFile walks repo component by component with O_NOFOLLOW and returns
// an opened regular file. Hard links (nlink != 1) are rejected.
func openRepoFile(repo, rel string, flags int, perm uint32) (*os.File, error) {
	clean, err := cleanRel(rel)
	if err != nil {
		return nil, err
	}
	dirfd, err := unix.Open(repo, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPath, err)
	}
	defer func() { _ = unix.Close(dirfd) }()
	parts := strings.Split(clean, "/")
	for i, part := range parts {
		last := i == len(parts)-1
		nextFlags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
		var mode uint32
		if last {
			nextFlags = flags | unix.O_CLOEXEC | unix.O_NOFOLLOW
			mode = perm
		}
		fd, err := unix.Openat(dirfd, part, nextFlags, mode)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrPath, clean, err)
		}
		if !last {
			_ = unix.Close(dirfd)
			dirfd = fd
			continue
		}
		f := os.NewFile(uintptr(fd), filepath.Join(repo, filepath.FromSlash(clean)))
		if f == nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("%w: open %s", ErrPath, clean)
		}
		if flags&unix.O_CREAT == 0 {
			if err := rejectHardLink(f); err != nil {
				_ = f.Close()
				return nil, err
			}
		}
		return f, nil
	}
	return nil, fmt.Errorf("%w: empty path", ErrPath)
}

func rejectHardLink(f *os.File) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return fmt.Errorf("%w: %w", ErrPath, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: not a regular file", ErrPath)
	}
	if st.Nlink != 1 {
		return fmt.Errorf("%w: hard link", ErrPath)
	}
	return nil
}

func readRepoFile(repo, rel string) ([]byte, error) {
	f, err := openRepoFile(repo, rel, unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readLimitedFile(f, maxFileBytes)
}

func readLimitedFile(f *os.File, max int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("%w: file too large", ErrInvalid)
	}
	return raw, nil
}

func writeRepoFileAtomic(repo, rel string, data []byte, create bool) error {
	clean, err := cleanRel(rel)
	if err != nil {
		return err
	}
	dirRel := filepath.ToSlash(filepath.Dir(filepath.FromSlash(clean)))
	if err := mkdirRepo(repo, dirRel); err != nil {
		return err
	}
	dirfd, err := openRepoDir(repo, dirRel)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dirfd) }()
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	tmpName := ".pqtrail-apply-" + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat(dirfd, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	tmp := os.NewFile(uintptr(fd), tmpName)
	if tmp == nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(dirfd, tmpName, 0)
		return fmt.Errorf("%w: temp file", ErrInvalid)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = unix.Unlinkat(dirfd, tmpName, 0)
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := tmp.Close(); err != nil {
		_ = unix.Unlinkat(dirfd, tmpName, 0)
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	base := filepath.Base(filepath.FromSlash(clean))
	if create {
		if err := unix.Linkat(dirfd, tmpName, dirfd, base, 0); err != nil {
			_ = unix.Unlinkat(dirfd, tmpName, 0)
			return fmt.Errorf("%w: %s: %w", ErrInvalid, clean, err)
		}
		_ = unix.Unlinkat(dirfd, tmpName, 0)
		return nil
	}
	if err := unix.Renameat(dirfd, tmpName, dirfd, base); err != nil {
		_ = unix.Unlinkat(dirfd, tmpName, 0)
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

func openRepoDir(repo, rel string) (int, error) {
	dirfd, err := unix.Open(repo, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, fmt.Errorf("%w: %w", ErrPath, err)
	}
	if rel == "." || rel == "" {
		return dirfd, nil
	}
	if _, err := cleanRel(rel); err != nil {
		_ = unix.Close(dirfd)
		return -1, err
	}
	for _, part := range strings.Split(rel, "/") {
		next, err := unix.Openat(dirfd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(dirfd)
		if err != nil {
			return -1, fmt.Errorf("%w: %s: %w", ErrPath, rel, err)
		}
		dirfd = next
	}
	return dirfd, nil
}

func mkdirRepo(repo, rel string) error {
	if rel == "." || rel == "" {
		return nil
	}
	if _, err := cleanRel(rel); err != nil {
		return err
	}
	dirfd, err := unix.Open(repo, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPath, err)
	}
	defer func() { _ = unix.Close(dirfd) }()
	for _, part := range strings.Split(rel, "/") {
		next, err := unix.Openat(dirfd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			if err := unix.Mkdirat(dirfd, part, 0o750); err != nil && err != unix.EEXIST {
				return fmt.Errorf("%w: %w", ErrInvalid, err)
			}
			next, err = unix.Openat(dirfd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				return fmt.Errorf("%w: %s: %w", ErrPath, rel, err)
			}
		}
		_ = unix.Close(dirfd)
		dirfd = next
	}
	return nil
}
