//go:build linux

package shim

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// NewRuntimeWallTimeController captures the actual PID1 clock domain before
// pivot and retains the existing owner directory. Nil policy does no kernel
// work; explicit policy cannot fall back to a Go monotonic timer.
func NewRuntimeWallTimeController(config RuntimeConfig, ownerDirectory *os.File) (*WallTimeController, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if config.EffectiveWallTime == nil {
		return nil, nil
	}
	if os.Getpid() != 1 || os.Geteuid() != 0 {
		return nil, errors.New("Attempt wall-time supervisor requires root PID1")
	}
	clock, err := newSystemWallTimeClock()
	if err != nil {
		return nil, err
	}
	binding, err := RuntimeWallTimeAnchorBinding(config, clock.identity)
	if err != nil {
		return nil, errors.Join(err, clock.Close())
	}
	store, err := NewFileWallTimeAnchorStore(ownerDirectory, *binding)
	if err != nil {
		return nil, errors.Join(err, clock.Close())
	}
	empty := func() error { return reapDescendants(systemDescendantWaiter{}) }
	if config.Executor != nil {
		empty = externalNoChildren
	}
	c, err := newWallTimeController(*binding, store, clock, func(deadline int64) (wallTimeTimer, error) { return newSystemWallTimeTimer(deadline, clock) }, signalNamespaceDescendants, empty)
	if err != nil {
		return nil, errors.Join(err, store.Close(), clock.Close())
	}
	return c, nil
}

// systemWallTimeClock retains original nsfs and boot descriptors; each read
// compares the current PID1 time namespace on both sides of CLOCK_BOOTTIME.
type systemWallTimeClock struct {
	mu        sync.Mutex
	identity  WallTimeClockIdentity
	namespace wallTimeIdentityFile
	boot      wallTimeIdentityFile
	ops       wallTimeClockOps
	closed    bool
	closeErr  error
}

// newSystemWallTimeClock observes kernel identities rather than copying an
// expected namespace inode or BootID out of persisted configuration.
func newSystemWallTimeClock() (*systemWallTimeClock, error) {
	return newWallTimeClock(systemWallTimeClockOps())
}

// newWallTimeClock retains and validates the actual namespace through explicit
// syscall seams, keeping every ordinary test independent of host process state.
func newWallTimeClock(ops wallTimeClockOps) (*systemWallTimeClock, error) {
	ns, err := ops.open("/proc/self/ns/time")
	if err != nil {
		return nil, err
	}
	boot, err := ops.open("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, errors.Join(err, ns.Close())
	}
	c := &systemWallTimeClock{namespace: ns, boot: boot, ops: ops}
	identity, err := readWallTimeClockIdentityWithOps(ns, boot, ops)
	if err != nil {
		return nil, errors.Join(err, c.Close())
	}
	c.identity = identity
	if _, err = c.Now(); err != nil {
		return nil, errors.Join(err, c.Close())
	}
	return c, nil
}

// readWallTimeClockIdentity validates a real time nsfs FD and bounded raw boot
// bytes; no ordinary pathname or retained numeric PID can substitute for it.
func readWallTimeClockIdentity(namespace, boot wallTimeIdentityFile) (WallTimeClockIdentity, error) {
	return readWallTimeClockIdentityWithOps(namespace, boot, systemWallTimeClockOps())
}

// readWallTimeClockIdentityWithOps validates real descriptor type and boot bytes;
// supplied operations model error paths without substituting expected identities.
func readWallTimeClockIdentityWithOps(namespace, boot wallTimeIdentityFile, ops wallTimeClockOps) (WallTimeClockIdentity, error) {
	var st unix.Stat_t
	var fs unix.Statfs_t
	if namespace == nil || boot == nil {
		return WallTimeClockIdentity{}, errors.New("missing clock identity descriptors")
	}
	if err := ops.stat(int(namespace.Fd()), &st); err != nil {
		return WallTimeClockIdentity{}, err
	}
	if err := ops.statfs(int(namespace.Fd()), &fs); err != nil {
		return WallTimeClockIdentity{}, err
	}
	kind, err := ops.namespaceType(int(namespace.Fd()), unix.NS_GET_NSTYPE)
	if err != nil || fs.Type != unix.NSFS_MAGIC || kind != unix.CLONE_NEWTIME {
		return WallTimeClockIdentity{}, errors.Join(errors.New("clock descriptor is not a time namespace"), err)
	}
	raw := make([]byte, 128)
	n, err := boot.ReadAt(raw, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return WallTimeClockIdentity{}, err
	}
	if n == len(raw) || n == 0 {
		return WallTimeClockIdentity{}, errors.New("clock boot identity is incomplete or oversized")
	}
	id := WallTimeClockIdentity{BootID: strings.TrimSuffix(string(raw[:n]), "\n"), TimeNamespaceDevice: uint64(st.Dev), TimeNamespaceInode: st.Ino}
	return id, id.Validate()
}

// Now uses the explicit Linux clock and checks time namespace identity before
// and after it. A close or process/domain mismatch invalidates the whole read.
func (c *systemWallTimeClock) Now() (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ops.pid() != 1 {
		return 0, errors.New("wall-time clock is closed or outside PID1")
	}
	read := func() error {
		current, err := c.ops.open("/proc/self/ns/time")
		if err != nil {
			return err
		}
		actual, readErr := readWallTimeClockIdentityWithOps(current, c.boot, c.ops)
		retained, retainedErr := readWallTimeClockIdentityWithOps(c.namespace, c.boot, c.ops)
		if actual != c.identity || retained != c.identity {
			readErr = errors.Join(readErr, errors.New("Attempt clock domain changed"))
		}
		return errors.Join(readErr, retainedErr, current.Close())
	}
	if err := read(); err != nil {
		return 0, err
	}
	var ts unix.Timespec
	if err := c.ops.gettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	if ts.Sec < 0 || ts.Nsec < 0 || ts.Nsec >= 1e9 || ts.Sec > (math.MaxInt64-ts.Nsec)/1e9 {
		return 0, errors.New("invalid BOOTTIME timespec")
	}
	if err := read(); err != nil {
		return 0, err
	}
	return ts.Sec*1e9 + ts.Nsec, nil
}

// Close retains all descriptor failures and is safe after final execution
// evidence has captured the same error; it never silently drops a close fault.
func (c *systemWallTimeClock) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		c.closeErr = errors.Join(c.namespace.Close(), c.boot.Close())
	}
	return c.closeErr
}

// systemWallTimeTimer owns a BOOTTIME timerfd and a separate eventfd so stopping
// supervision never depends on a writer lock or a Go timer's clock semantics.
type systemWallTimeTimer struct {
	ops      wallTimeTimerOps
	mu       sync.Mutex
	timer    int
	wake     int
	closed   bool
	closeErr error
}

// newSystemWallTimeTimer arms one absolute nonperiodic Linux timer. All handles
// are CLOEXEC and nonblocking and partial setup failures close every descriptor.
func newSystemWallTimeTimer(deadline int64, clock wallTimeClock) (wallTimeTimer, error) {
	return newWallTimeTimer(deadline, systemWallTimeTimerOps{clock: clock})
}

// newWallTimeTimer keeps syscall arguments and every partial-close path injectable
// without permitting ordinary tests to create a host timer or namespace.
func newWallTimeTimer(deadline int64, ops wallTimeTimerOps) (wallTimeTimer, error) {
	if deadline <= 0 {
		return nil, errors.New("absolute wall-time deadline must be positive")
	}
	fd, err := ops.TimerfdCreate(unix.CLOCK_BOOTTIME, unix.TFD_CLOEXEC|unix.TFD_NONBLOCK)
	if err != nil {
		return nil, err
	}
	wake, err := ops.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		return nil, errors.Join(err, ops.Close(fd))
	}
	t := &systemWallTimeTimer{timer: fd, wake: wake, ops: ops}
	value := unix.ItimerSpec{Value: unix.NsecToTimespec(deadline)}
	if err := ops.TimerfdSettime(fd, unix.TFD_TIMER_ABSTIME, &value, nil); err != nil {
		return nil, errors.Join(err, t.Close())
	}
	if err := verifyWallTimeTimerReadback(ops, fd, deadline); err != nil {
		return nil, errors.Join(err, t.Close())
	}
	for _, handle := range []int{fd, wake} {
		flags, e1 := ops.FcntlInt(uintptr(handle), unix.F_GETFD, 0)
		status, e2 := ops.FcntlInt(uintptr(handle), unix.F_GETFL, 0)
		if e1 != nil || e2 != nil || flags&unix.FD_CLOEXEC == 0 || status&unix.O_NONBLOCK == 0 {
			return nil, errors.Join(errors.New("wall-time descriptors lack isolation flags"), e1, e2, t.Close())
		}
	}
	return t, nil
}

// Wait blocks only on the two owned descriptors. A short read, unexpected poll
// event or unreadable expiry is a supervision failure, never natural expiry.
func (t *systemWallTimeTimer) Wait(stop <-chan struct{}) error {
	for {
		select {
		case <-stop:
			return errWallTimeTimerWake
		default:
		}
		fds := []unix.PollFd{{Fd: int32(t.timer), Events: unix.POLLIN}, {Fd: int32(t.wake), Events: unix.POLLIN}}
		_, err := t.ops.Poll(fds, 100)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		for _, fd := range fds {
			if fd.Revents & ^int16(unix.POLLIN) != 0 {
				return errors.New("wall-time poll descriptor failed")
			}
		}
		if fds[0].Revents&unix.POLLIN != 0 {
			var raw [8]byte
			n, err := t.ops.Read(t.timer, raw[:])
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			if err != nil || n != 8 || binary.NativeEndian.Uint64(raw[:]) == 0 {
				return errors.Join(errors.New("wall-time timer expiry read incomplete"), err)
			}
			return nil
		}
		if fds[1].Revents&unix.POLLIN != 0 {
			return errWallTimeTimerWake
		}
	}
}

// Wake is serialized with close to prevent writing a reused descriptor; an
// already-full eventfd is already readable and needs no additional wake token.
func (t *systemWallTimeTimer) Wake() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errors.New("wall-time timer already closed")
	}
	var raw [8]byte
	binary.NativeEndian.PutUint64(raw[:], 1)
	for {
		n, err := t.ops.Write(t.wake, raw[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			return nil
		}
		if err != nil {
			return err
		}
		if n != 8 {
			return io.ErrShortWrite
		}
		return nil
	}
}

// Close runs only after the monitoring goroutine has joined, or before Wait
// starts during failed construction. It preserves both close errors.
func (t *systemWallTimeTimer) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.closed {
		t.closed = true
		t.closeErr = errors.Join(t.ops.Close(t.timer), t.ops.Close(t.wake))
	}
	if t.closeErr != nil {
		return fmt.Errorf("close Attempt wall-time descriptors: %w", t.closeErr)
	}
	return nil
}

// externalNoChildren does not consume unknown children. Only actual ECHILD
// after the original waits qualifies the namespace terminal boundary.
func externalNoChildren() error {
	if unix.Getpid() != 1 {
		return errors.New("external final wait requires original PID1")
	}
	var info unix.Siginfo
	err := unix.Waitid(unix.P_ALL, 0, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT|unix.WALL, nil)
	if err == unix.ECHILD {
		return nil
	}
	return errors.Join(errors.New("external namespace retains an unconsumed child"), err)
}
