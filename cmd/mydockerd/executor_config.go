package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	executorpkg "mydocker/internal/executor"
)

const maxExecutorConfigBytes int64 = 1 << 20

// executorConfigPath retains every component of one administrator-selected path
// until decoding finishes. No descriptor or path is passed to a workload.
type executorConfigPath struct {
	files    []*os.File
	names    []string
	original []unix.Stat_t
	owner    uint32
	closed   bool
	closeErr error
	payload  []byte
}

// loadExecutorCatalog reads a bounded owner-controlled catalog before startup
// discovery. The production rootful daemon requires its effective UID's file.
func loadExecutorCatalog(path string) (*executorpkg.Catalog, error) {
	return loadExecutorCatalogForOwner(path, uint32(os.Geteuid()))
}

// loadExecutorCatalogForOwner keeps permission tests unprivileged and propagates
// all late verification/Close failures without publishing a usable catalog.
func loadExecutorCatalogForOwner(path string, owner uint32) (catalog *executorpkg.Catalog, resultErr error) {
	held, err := openExecutorConfigPath(path, owner)
	if err != nil {
		return nil, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, held.Close())
		if resultErr != nil {
			catalog = nil
		}
	}()
	if err := held.Verify(); err != nil {
		return nil, err
	}
	return executorpkg.Decode(held.payload)
}

// openExecutorConfigPath walks absolute components without symlinks, holds the
// originals and rejects untrusted writable ancestry before reading any bytes.
func openExecutorConfigPath(path string, owner uint32) (held *executorConfigPath, resultErr error) {
	if err := validateConfiguredPath("executor-config", path); err != nil {
		return nil, err
	}
	held = &executorConfigPath{owner: owner}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, held.Close())
			held = nil
		}
	}()
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return held, err
	}
	held.files = append(held.files, os.NewFile(uintptr(fd), "/"))
	held.names = append(held.names, "/")
	if err := held.capture(false); err != nil {
		return held, err
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) > 256 {
		return held, errors.New("executor-config ancestry exceeds 256 components")
	}
	for i, name := range parts {
		final := i == len(parts)-1
		flags := unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
		if final {
			flags = unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOFOLLOW
		}
		fd, err := unix.Openat(int(held.files[len(held.files)-1].Fd()), name, flags, 0)
		if err != nil {
			return held, fmt.Errorf("open executor-config component: %w", err)
		}
		held.files = append(held.files, os.NewFile(uintptr(fd), name))
		held.names = append(held.names, name)
		if err := held.capture(final); err != nil {
			return held, err
		}
	}
	held.payload, err = readExecutorConfigOriginal(held.files[len(held.files)-1])
	if err != nil {
		return held, err
	}
	if int64(len(held.payload)) != held.original[len(held.original)-1].Size {
		return held, errors.New("executor-config changed size during original read")
	}
	return held, nil
}

// capture validates one newly retained component before it can supply the next
// path step; only the final owner-controlled, single-link regular file is read.
func (held *executorConfigPath) capture(final bool) error {
	var value unix.Stat_t
	if err := unix.Fstat(int(held.files[len(held.files)-1].Fd()), &value); err != nil {
		return err
	}
	if err := validateExecutorConfigStat(value, held.owner, final); err != nil {
		return err
	}
	held.original = append(held.original, value)
	return nil
}

// validateExecutorConfigStat excludes writable or foreign directories and
// special files without relying on process umask, pathname suffix or readable ACLs.
func validateExecutorConfigStat(value unix.Stat_t, owner uint32, final bool) error {
	if value.Mode&0o022 != 0 || value.Mode&0o7000 != 0 {
		return errors.New("executor-config path must not be group/world writable or carry special mode bits")
	}
	if final {
		if value.Mode&unix.S_IFMT != unix.S_IFREG || value.Uid != owner || value.Nlink != 1 || value.Size < 1 || value.Size > maxExecutorConfigBytes {
			return errors.New("executor-config requires a bounded single-link regular file owned by the daemon")
		}
	} else if value.Mode&unix.S_IFMT != unix.S_IFDIR || (value.Uid != 0 && value.Uid != owner) {
		return errors.New("executor-config ancestry must be controlled by root or the daemon")
	}
	return nil
}

// sameExecutorConfigStat compares the original object and protection, adding
// size and write timestamps for the file while ignoring unrelated directory churn.
func sameExecutorConfigStat(a, b unix.Stat_t, final bool) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && (!final || (a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim))
}

// Verify rechecks held originals and each current name under the original
// parent after comparing bounded original bytes. File timestamps can be coarse;
// they are not a substitute for content equality. Transient FDs close once.
func (held *executorConfigPath) Verify() error {
	if held == nil || held.closed || len(held.files) != len(held.original) {
		return errors.New("executor-config originals are unavailable")
	}
	payload, err := readExecutorConfigOriginal(held.files[len(held.files)-1])
	if err != nil {
		return err
	}
	if !bytes.Equal(payload, held.payload) {
		return errors.New("executor-config original bytes changed during read")
	}
	for i, file := range held.files {
		final := i == len(held.files)-1
		var actual unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &actual); err != nil {
			return err
		}
		if err := validateExecutorConfigStat(actual, held.owner, final); err != nil {
			return err
		}
		if !sameExecutorConfigStat(held.original[i], actual, final) {
			return errors.New("executor-config original changed during read")
		}
		if i == 0 {
			continue
		}
		flags := unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW
		if !final {
			flags |= unix.O_DIRECTORY
		}
		fd, err := unix.Openat(int(held.files[i-1].Fd()), held.names[i], flags, 0)
		if err != nil {
			return err
		}
		statErr := unix.Fstat(fd, &actual)
		closeErr := unix.Close(fd)
		if err := errors.Join(statErr, closeErr); err != nil {
			return err
		}
		if !sameExecutorConfigStat(held.original[i], actual, final) {
			return errors.New("executor-config pathname no longer names its original")
		}
	}
	return nil
}

// Close consumes held path descriptors in reverse order exactly once and keeps
// any failure sticky; an unknown close result cannot become a successful retry.
func (held *executorConfigPath) Close() error {
	if held == nil {
		return nil
	}
	if held.closed {
		return held.closeErr
	}
	held.closed = true
	for i := len(held.files) - 1; i >= 0; i-- {
		file := held.files[i]
		held.files[i] = nil
		held.closeErr = errors.Join(held.closeErr, file.Close())
	}
	return held.closeErr
}

// validateExecutorConfig requires the OCI storage needed to resolve exact
// approved launch input and an explicit operator-file pin for actor reconnect.
func validateExecutorConfig(config daemonConfig) error {
	if config.executorActorConfigPath != "" || config.executorActorConfigSHA256 != "" {
		if config.executorConfigPath == "" || config.executorActorConfigPath == "" {
			return errors.New("executor-actor-config and its checksum require a dedicated Executor catalog")
		}
		if err := validateConfiguredPath("executor-actor-config", config.executorActorConfigPath); err != nil {
			return err
		}
		sum, err := hex.DecodeString(config.executorActorConfigSHA256)
		if err != nil || len(sum) != 32 || hex.EncodeToString(sum) != config.executorActorConfigSHA256 {
			return errors.New("executor-actor-config-sha256 must be a lowercase SHA-256")
		}
	}
	if config.executorConfigPath == "" {
		return nil
	}
	if err := validateConfiguredPath("executor-config", config.executorConfigPath); err != nil {
		return err
	}
	if config.imageRoot == "" {
		return errors.New("executor-config requires image-root")
	}
	if len(config.preparedRootFS) != 0 {
		return errors.New("executor-dedicated-node-v1 forbids prepared-rootfs mappings")
	}
	return nil
}

// readExecutorConfigOriginal reads at most one MiB plus the overflow byte from
// the same protected regular-file FD, without changing its shared OFD offset.
// It detects same-size content replacement even when timestamps do not advance.
func readExecutorConfigOriginal(file *os.File) ([]byte, error) {
	buffer := make([]byte, int(maxExecutorConfigBytes)+1)
	total := 0
	for total < len(buffer) {
		n, err := unix.Pread(int(file.Fd()), buffer[total:], int64(total))
		total += n
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read executor-config original: %w", err)
		}
		if n == 0 {
			break
		}
	}
	if total == 0 || int64(total) > maxExecutorConfigBytes {
		return nil, errors.New("executor-config must contain 1 byte to 1 MiB")
	}
	return buffer[:total], nil
}
