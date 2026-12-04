//go:build linux && amd64

package cgroupv2

import (
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
)

// IOControlIdentity binds the original cgroup inode and both mount IDs. An
// existing directory at the same name is never an equivalent authority.
type IOControlIdentity struct {
	Device, Inode, MountID, UniqueMountID uint64
	Mode, UID, GID                        uint32
}

// GatedIO holds one original cgroup plus the trusted owner's synchronous gate
// verifier. Only ApplyOnce writes; every restored intent uses Inspect instead.
// The owner must retain process/source/namespace mutation locks until Close.
type GatedIO struct {
	mu        sync.Mutex
	manager   *Manager
	sandbox   domain.SandboxID
	attempt   domain.AttemptID
	directory DirectoryHandle
	identity  IOControlIdentity
	process   ProcessReference
	gate      func(context.Context) error
	readOnly  bool
	consumed  bool
	closed    bool
	closeErr  error
	testOps   *gatedIOTestOps
}

// gatedIOTestOps is a package-private ordinary fault seam; no production API
// accepts it and every production open uses the actual original descriptor.
type gatedIOTestOps struct {
	verify func(context.Context) error
	read   func(string) ([]byte, error)
	write  func(string, string) error
}

// PrepareIOControllers enables actual IO delegation only on the already-owned
// process-free parent hierarchy. It belongs to initial cgroup acquisition;
// this does not configure or repair an existing Attempt's IO controls.
func (m *Manager) PrepareIOControllers(ctx context.Context, sandbox domain.SandboxID) error {
	if err := m.Preflight(ctx); err != nil {
		return err
	}
	parent, err := m.SandboxPath(sandbox)
	if err != nil {
		return err
	}
	for _, path := range []string{m.config.Root, parent} {
		if err := m.enableIOControllers(ctx, path); err != nil {
			return err
		}
	}
	return nil
}

// OpenGatedIO retains and verifies the exact newly-created Attempt containing
// only its original trusted init. The gate callback must authenticate a live
// prepared wrapper; persisted PID or gate-descriptor strings are insufficient.
func (m *Manager) OpenGatedIO(ctx context.Context, sandbox domain.SandboxID, attempt domain.AttemptID, process ProcessReference, gate func(context.Context) error) (_ *GatedIO, resultErr error) {
	if ctx == nil || process == nil || gate == nil {
		return nil, errors.New("I/O admission requires original process and live gate verifier")
	}
	return m.openIO(ctx, sandbox, attempt, process, gate, false)
}

// OpenBoundIO reads an already admitted live cgroup without requiring that its
// workload be absent. It never grants ApplyOnce or changes controller values.
func (m *Manager) OpenBoundIO(ctx context.Context, sandbox domain.SandboxID, attempt domain.AttemptID, process ProcessReference, verify func(context.Context) error) (*GatedIO, error) {
	return m.openIO(ctx, sandbox, attempt, process, verify, true)
}

// openIO shares original-FD verification while keeping restored sessions read-only.
func (m *Manager) openIO(ctx context.Context, sandbox domain.SandboxID, attempt domain.AttemptID, process ProcessReference, gate func(context.Context) error, readOnly bool) (_ *GatedIO, resultErr error) {
	if ctx == nil || process == nil || gate == nil {
		return nil, errors.New("I/O original owner absent")
	}
	directory, err := m.OpenAttempt(ctx, sandbox, attempt)
	if err != nil {
		return nil, err
	}
	session := &GatedIO{manager: m, sandbox: sandbox, attempt: attempt, directory: directory, process: process, gate: gate, readOnly: readOnly}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, session.Close())
		}
	}()
	session.identity, err = readIOControlIdentity(int(directory.Fd()))
	if err != nil {
		return nil, err
	}
	if err := session.verify(ctx); err != nil {
		return nil, err
	}
	return session, nil
}

// Identity returns the originally observed cgroup identity, not a freshly
// substituted object. The returned value carries no effect authority.
func (session *GatedIO) Identity() IOControlIdentity {
	session.mu.Lock()
	defer session.mu.Unlock()
	return session.identity
}

// ApplyOnce performs a fresh durable-intent owner's sole write attempt. It
// requires an empty IO inventory and zero existing swap before setting swap0
// and every device axis. Cancellation or any write/read/close error is sticky;
// callers may only inspect the original result or clean up the original cgroup.
func (session *GatedIO) ApplyOnce(ctx context.Context, plan []IODeviceLimit) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.consumed || session.readOnly {
		return errors.New("I/O controller write was already attempted")
	}
	expected, err := canonicalIOPlan(plan)
	if err != nil {
		return err
	}
	if err := session.verify(ctx); err != nil {
		return err
	}
	initial, err := session.read("io.max")
	if err != nil {
		return err
	}
	rows, err := parseIOMax(initial)
	if err != nil || len(rows) != 0 {
		return errors.Join(errors.New("fresh gated cgroup has prior I/O rows"), err)
	}
	if err := session.requireZeroSwap(); err != nil {
		return err
	}
	session.consumed = true
	if err := session.write(ctx, "memory.swap.max", "0\n"); err != nil {
		return err
	}
	for _, row := range expected {
		if err := session.write(ctx, "io.max", formatIOMax(row)); err != nil {
			return err
		}
	}
	return session.inspect(ctx, expected)
}

// Inspect performs only complete original-object readback, including swap0.
// It never supplies missing rows or silently rewrites an unexpected control.
func (session *GatedIO) Inspect(ctx context.Context, plan []IODeviceLimit) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	expected, err := canonicalIOPlan(plan)
	if err != nil {
		return err
	}
	return session.inspect(ctx, expected)
}

// inspect requires the exact four-axis inventory and original prepared owner
// before and after all reads; extra rows cannot hide behind expected-row lookup.
func (session *GatedIO) inspect(ctx context.Context, expected []IODeviceLimit) error {
	if err := session.verify(ctx); err != nil {
		return err
	}
	raw, err := session.read("io.max")
	if err != nil {
		return err
	}
	actual, err := parseIOMax(raw)
	if err != nil || !reflect.DeepEqual(actual, expected) {
		return errors.Join(ErrEffectiveMismatch, err)
	}
	swap, err := session.read("memory.swap.max")
	if err != nil || strings.TrimSpace(string(swap)) != "0" {
		return errors.Join(errors.New("I/O profile requires actual swap.max=0"), err)
	}
	if err := session.requireZeroSwap(); err != nil {
		return err
	}
	return session.verify(ctx)
}

// verify keeps the retained FD, deterministic original name, complete process
// membership and live unused gate in the same observation interval.
func (session *GatedIO) verify(ctx context.Context) (resultErr error) {
	if session.testOps != nil {
		if session.closed {
			return errors.New("I/O closed")
		}
		return session.testOps.verify(ctx)
	}
	if session.closed || session.directory == nil || ctx == nil {
		return errors.New("gated I/O session is closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	actual, err := readIOControlIdentity(int(session.directory.Fd()))
	if err != nil || actual != session.identity {
		return errors.Join(errors.New("original I/O cgroup FD changed"), err)
	}
	named, err := session.manager.OpenAttempt(ctx, session.sandbox, session.attempt)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, named.Close()) }()
	identity, err := readIOControlIdentity(int(named.Fd()))
	if err != nil || identity != session.identity {
		return errors.Join(errors.New("I/O cgroup name no longer names original FD"), err)
	}
	pid, err := session.process.VerifiedPID(ctx)
	if err != nil || pid <= 0 {
		return errors.Join(errors.New("I/O init identity is unavailable"), err)
	}
	members, err := session.read("cgroup.procs")
	if err != nil {
		return err
	}
	memberPID := strconv.Itoa(pid)
	found := false
	for _, value := range strings.Fields(string(members)) {
		parsed, e := strconv.Atoi(value)
		if e != nil || parsed <= 0 || strconv.Itoa(parsed) != value {
			return errors.New("I/O cgroup membership malformed")
		}
		if value == memberPID {
			found = true
		}
	}
	if !found || !session.readOnly && strings.TrimSpace(string(members)) != memberPID {
		return errors.New("I/O cgroup does not contain the required original init membership")
	}
	typeRaw, err := session.read("cgroup.type")
	if err != nil || strings.TrimSpace(string(typeRaw)) != "domain" {
		return errors.Join(errors.New("I/O requires a domain cgroup"), err)
	}
	duplicate, err := unix.Openat(int(session.directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(duplicate), "io-cgroup-inventory")
	entries, readErr := file.ReadDir(1025)
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if len(entries) > 1024 {
		readErr = errors.Join(readErr, errors.New("I/O cgroup inventory exceeds fixed bound"))
	}
	if err := errors.Join(readErr, file.Close()); err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return errors.New("I/O cgroup contains a child cgroup")
		}
	}
	return session.gate(ctx)
}

// requireZeroSwap refuses preexisting swapped pages rather than attempting a
// reclaim or converting an observed nonzero value into a fresh assumption.
func (session *GatedIO) requireZeroSwap() error {
	raw, err := session.read("memory.swap.current")
	if err != nil || strings.TrimSpace(string(raw)) != "0" {
		return errors.Join(errors.New("I/O source profile requires zero charged swap"), err)
	}
	return nil
}

// read consumes one bounded controller file through the original directory.
func (session *GatedIO) read(name string) (_ []byte, resultErr error) {
	if session.testOps != nil {
		return session.testOps.read(name)
	}
	fd, err := unix.Openat2(int(session.directory.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "io-control-"+name)
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	raw, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 1<<20 {
		return nil, errors.New("I/O controller inventory exceeds its bound")
	}
	return raw, nil
}

// write issues one fixed controller command and preserves close/short-write
// failures as uncertain effects; it never loops or repairs a partial write.
func (session *GatedIO) write(ctx context.Context, name, value string) (resultErr error) {
	if session.testOps != nil {
		if err := session.verify(ctx); err != nil {
			return err
		}
		return session.testOps.write(name, value)
	}
	if err := session.verify(ctx); err != nil {
		return err
	}
	fd, err := unix.Openat2(int(session.directory.Fd()), name, &unix.OpenHow{Flags: unix.O_WRONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "io-control-"+name)
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	n, err := file.Write([]byte(value))
	if err != nil {
		return err
	}
	if n != len(value) {
		return io.ErrShortWrite
	}
	return ctx.Err()
}

// Close consumes the one owned directory handle exactly once and never removes
// the cgroup or weakens its IO controls, even after an unknown effect.
func (session *GatedIO) Close() error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed {
		return session.closeErr
	}
	session.closed = true
	if session.directory == nil {
		return nil
	}
	file := session.directory
	session.directory = nil
	session.closeErr = file.Close()
	return session.closeErr
}

// readIOControlIdentity requires actual cgroup2, root ownership, both statx
// mount identifiers and stable inode metadata across the two native queries.
func readIOControlIdentity(fd int) (IOControlIdentity, error) {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return IOControlIdentity{}, err
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return IOControlIdentity{}, errors.New("I/O descriptor is not cgroup2")
	}
	var ordinary, unique, last unix.Statx_t
	mask := unix.STATX_INO | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_MNT_ID
	for index, out := range []*unix.Statx_t{&ordinary, &unique, &last} {
		wanted := mask
		if index == 1 {
			wanted |= unix.STATX_MNT_ID_UNIQUE
		}
		if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, wanted, out); err != nil {
			return IOControlIdentity{}, err
		}
		common := uint32(mask &^ unix.STATX_MNT_ID)
		if out.Mask&common != common {
			return IOControlIdentity{}, errors.New("I/O cgroup statx omitted identity fields")
		}
	}
	convert := func(s unix.Statx_t) IOControlIdentity {
		return IOControlIdentity{Device: unix.Mkdev(s.Dev_major, s.Dev_minor), Inode: s.Ino, Mode: uint32(s.Mode), UID: s.Uid, GID: s.Gid}
	}
	result := convert(ordinary)
	if result != convert(unique) || result != convert(last) || ordinary.Mnt_id != last.Mnt_id || ordinary.Mask&unix.STATX_MNT_ID == 0 || last.Mask&unix.STATX_MNT_ID == 0 || unique.Mask&unix.STATX_MNT_ID_UNIQUE == 0 || ordinary.Mnt_id == 0 || unique.Mnt_id == 0 || result.Inode == 0 || result.UID != 0 || result.Mode&unix.S_IFMT != unix.S_IFDIR {
		return IOControlIdentity{}, errors.New("original I/O cgroup identity is incomplete or changed")
	}
	result.MountID, result.UniqueMountID = ordinary.Mnt_id, unique.Mnt_id
	return result, nil
}
