//go:build linux

package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"mydocker/internal/strictjson"
)

const metadataLimit = 64 << 10

// openAbsoluteDirectory retains a clean absolute directory through no-follow components; the caller owns its descriptor.
func openAbsoluteDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("workspace root must be a clean non-root absolute directory")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		closeErr := unix.Close(fd)
		if joined := errors.Join(openErr, closeErr); joined != nil {
			if openErr == nil {
				joined = errors.Join(joined, unix.Close(next))
			}
			return nil, joined
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

// openChildDirectory rejects path syntax and symlinks before returning one descriptor-relative child.
func openChildDirectory(parent *os.File, name string) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") {
		return nil, errors.New("workspace child must be one fixed path component")
	}
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// checkContext keeps cancellation distinct from missing or corrupt storage evidence.
func checkContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("workspace context is required")
	}
	return ctx.Err()
}

// recordChecksum binds deterministic metadata bytes while callers explicitly clear their checksum field.
func recordChecksum(value any) (string, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// readRecord reads one private single-link regular metadata file and rejects unknown fields, duplicate keys and identity drift.
func readRecord(parent *os.File, name string, value any) error {
	return readRecordWithSync(parent, name, value, nil)
}

// readRecordWithSync optionally synchronizes the same verified descriptor and containing directory before the final pathname identity check.
func readRecordWithSync(parent *os.File, name string, value any, syncFile func(*os.File) error) (resultErr error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			resultErr = fmt.Errorf("%w: opened metadata verification failed: %v", ErrUnknown, resultErr)
		}
	}()
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return err
	}
	if before.Mode != unix.S_IFREG|0o600 || before.Uid != uint32(os.Geteuid()) || before.Nlink != 1 || before.Size <= 0 || before.Size > metadataLimit {
		return errors.New("workspace metadata lacks private bounded regular identity")
	}
	payload, err := io.ReadAll(io.LimitReader(file, metadataLimit+1))
	if err != nil {
		return err
	}
	if int64(len(payload)) != before.Size {
		return errors.New("workspace metadata size changed")
	}
	if err := strictjson.Decode(payload, value); err != nil {
		return err
	}
	if syncFile != nil {
		if err := syncFile(file); err != nil {
			return err
		}
		if err := syncFile(parent); err != nil {
			return err
		}
	}
	var after, named unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil {
		return err
	}
	if err := unix.Fstatat(int(parent.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameRecordStat(before, after) || !sameRecordStat(before, named) {
		return errors.New("workspace metadata identity or bytes changed")
	}
	return nil
}

// sameRecordStat excludes access time, which a legitimate read can advance, while retaining identity and mutation-sensitive metadata.
func sameRecordStat(left, right unix.Stat_t) bool {
	return left.Dev == right.Dev && left.Ino == right.Ino && left.Mode == right.Mode && left.Uid == right.Uid && left.Gid == right.Gid && left.Nlink == right.Nlink && left.Size == right.Size && left.Mtim == right.Mtim && left.Ctim == right.Ctim
}

// writeRecord exclusively writes and syncs a bounded owner record; any incomplete existing record remains an explicit recovery error.
func writeRecord(parent *os.File, name string, value any, syncFile func(*os.File) error) (resultErr error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(payload)+1 > metadataLimit {
		return errors.New("workspace metadata exceeds bound")
	}
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if _, err := file.Write(append(payload, '\n')); err != nil {
		return err
	}
	if err := syncFile(file); err != nil {
		return err
	}
	return syncFile(parent)
}

// syncRecord revalidates an already committed record's private descriptor before explicitly retrying its durability barrier.
func syncRecord(parent *os.File, name string, syncFile func(*os.File) error) (resultErr error) {
	var value json.RawMessage
	return readRecordWithSync(parent, name, &value, syncFile)
}

// listNames checks emptiness with one entry without allocating for an untrusted
// wide data directory; control layouts use their own explicit enumeration bound.
func listNames(directory *os.File) ([]string, error) {
	return listNamesBounded(directory, 1)
}

// listNamesBounded opens an independent offset and reads at most the caller's
// fixed bound; temporary descriptor Close errors remain part of the result.
func listNamesBounded(directory *os.File, limit int) (names []string, resultErr error) {
	if limit <= 0 {
		return nil, errors.New("workspace directory enumeration requires a positive bound")
	}
	fd, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), directory.Name())
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	names, err = file.Readdirnames(limit)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return names, err
}

// requireLayout reads one beyond the allowed vocabulary, rejecting additional
// control entries even when all permitted names precede the unknown entry.
func requireLayout(directory *os.File, allowed ...string) error {
	names, err := listNamesBounded(directory, len(allowed)+1)
	if err != nil {
		return err
	}
	for _, name := range names {
		found := false
		for _, candidate := range allowed {
			found = found || name == candidate
		}
		if !found {
			return fmt.Errorf("workspace control directory contains undeclared entry %q", name)
		}
	}
	return nil
}
