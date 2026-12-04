//go:build linux && amd64

package security

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"

	"golang.org/x/sys/unix"
)

const executorAppArmorRevisionPath = "/sys/kernel/security/apparmor/policy/revision"
const executorAppArmorFSMagic = 0x5a3c69f0

// executorRevisionOps keeps the notification-file syscall contract testable
// without opening AppArmor or installing any policy during ordinary tests.
type executorRevisionOps struct {
	open   func(string, int, uint32) (int, error)
	statfs func(int, *unix.Statfs_t) error
	stat   func(int, *unix.Stat_t) error
	read   func(int, []byte) (int, error)
	close  func(int) error
}

// ReadExecutorAppArmorRevision observes one current namespace revision through
// the real AAFS notification file. Trusted verifiers use fresh calls around their
// full policy inventory and compare the returned canonical lines. The caller
// must independently establish namespace ownership; a revision is not authority.
// This opens and closes one nonblocking FD and never waits for a policy change.
func ReadExecutorAppArmorRevision() ([]byte, error) {
	return readExecutorAppArmorRevision(executorRevisionOps{
		open: unix.Open, statfs: unix.Fstatfs, stat: unix.Fstat, read: unix.Read, close: unix.Close,
	})
}

// readExecutorAppArmorRevision performs exactly one raw read, bypassing Go's
// poller. Linux ns_revision_read has no ordinary EOF: a second read waits for a
// revision change. Empty/EAGAIN, interrupted, truncated and malformed observations
// fail closed; close errors invalidate even an otherwise complete observation.
func readExecutorAppArmorRevision(ops executorRevisionOps) (raw []byte, resultErr error) {
	if ops.open == nil || ops.statfs == nil || ops.stat == nil || ops.read == nil || ops.close == nil {
		return nil, errors.New("incomplete AppArmor revision observer")
	}
	fd, err := ops.open(executorAppArmorRevisionPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open AppArmor revision: %w", err)
	}
	defer func() {
		resultErr = errors.Join(resultErr, ops.close(fd))
		if resultErr != nil {
			raw = nil
		}
	}()
	var fs unix.Statfs_t
	if err := ops.statfs(fd, &fs); err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := ops.stat(fd, &st); err != nil {
		return nil, err
	}
	if fs.Type != executorAppArmorFSMagic || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.New("AppArmor revision is not a real AAFS regular file")
	}
	var buffer [32]byte // The kernel formats one signed long plus newline in 32 bytes.
	n, err := ops.read(fd, buffer[:])
	if err != nil {
		return nil, fmt.Errorf("read current AppArmor revision without waiting: %w", err)
	}
	if n <= 0 || n >= len(buffer) || buffer[n-1] != '\n' {
		return nil, errors.New("AppArmor revision observation is empty or incomplete")
	}
	value, err := strconv.ParseUint(string(buffer[:n-1]), 10, 63)
	if err != nil || !bytes.Equal(buffer[:n], []byte(strconv.FormatUint(value, 10)+"\n")) {
		return nil, errors.New("AppArmor revision is not one canonical nonnegative signed-long line")
	}
	return append([]byte(nil), buffer[:n]...), nil
}
