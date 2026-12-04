//go:build linux && amd64

package snapshot

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// quotaAliasWalkOps exposes only syscall seams for ordinary ancestry/close
// counterexamples; production uses the original borrowed session root descriptor.
type quotaAliasWalkOps struct {
	dup   func(int) (int, error)
	stat  func(int, *unix.Stat_t) error
	open  func(int, string, int, uint32) (int, error)
	close func(int) error
}

// openQuotaNamespaceAlias resolves only the Snapshot-derived absolute path in
// the borrowed root, without magic links, symlinks or workload-writable ancestors.
func openQuotaNamespaceAlias(root int, path string) (*os.File, error) {
	fd, err := walkQuotaNamespaceAlias(root, path, quotaAliasWalkOps{
		dup:  func(fd int) (int, error) { return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0) },
		stat: unix.Fstat, open: unix.Openat, close: unix.Close,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// walkQuotaNamespaceAlias owns only its duplicates, consumes each before Close,
// and never returns a descriptor after any uncertain ancestor observation/close.
func walkQuotaNamespaceAlias(root int, path string, ops quotaAliasWalkOps) (result int, resultErr error) {
	if root < 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsAny(path, "\x00\n\r\t") || ops.dup == nil || ops.stat == nil || ops.open == nil || ops.close == nil {
		return -1, ErrConflict
	}
	fd, err := ops.dup(root)
	if err != nil {
		return -1, err
	}
	defer func() {
		if fd >= 0 {
			owned := fd
			fd = -1
			resultErr = errors.Join(resultErr, ops.close(owned))
		}
	}()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i := 0; ; i++ {
		var st unix.Stat_t
		if err := ops.stat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Gid != 0 || st.Mode&0022 != 0 {
			return -1, errors.Join(fmt.Errorf("unsafe borrowed source ancestor at component %d", i), err)
		}
		if i == len(parts) {
			result = fd
			fd = -1
			return result, nil
		}
		next, openErr := ops.open(fd, parts[i], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		owned := fd
		fd = -1
		closeErr := ops.close(owned)
		if openErr != nil || closeErr != nil {
			if openErr == nil {
				closeErr = errors.Join(closeErr, ops.close(next))
			}
			return -1, errors.Join(fmt.Errorf("reopen borrowed source component %d", i), openErr, closeErr)
		}
		fd = next
	}
}
