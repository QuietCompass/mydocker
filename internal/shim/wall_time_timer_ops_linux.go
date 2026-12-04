//go:build linux

package shim

import "golang.org/x/sys/unix"

// wallTimeTimerOps exposes only timerfd, eventfd and descriptor operations so
// the exact Linux clock/absolute-arm contract can be tested without kernel effects.
type wallTimeTimerOps interface {
	BoottimeNow() (int64, error)
	ReadFDInfo(int) ([]byte, error)
	TimerfdCreate(int, int) (int, error)
	Eventfd(uint, int) (int, error)
	TimerfdSettime(int, int, *unix.ItimerSpec, *unix.ItimerSpec) error
	TimerfdGettime(int, *unix.ItimerSpec) error
	FcntlInt(uintptr, int, int) (int, error)
	Poll([]unix.PollFd, int) (int, error)
	Read(int, []byte) (int, error)
	Write(int, []byte) (int, error)
	Close(int) error
}

// systemWallTimeTimerOps is used only by the explicit PID1 timed constructor.
type systemWallTimeTimerOps struct{ clock wallTimeClock }

// TimerfdCreate passes the selected clock and isolation flags directly to Linux.
func (systemWallTimeTimerOps) TimerfdCreate(clock, flags int) (int, error) {
	return unix.TimerfdCreate(clock, flags)
}

// Eventfd creates the independent nonblocking monitor wake descriptor.
func (systemWallTimeTimerOps) Eventfd(initial uint, flags int) (int, error) {
	return unix.Eventfd(initial, flags)
}

// TimerfdSettime arms the original absolute deadline without resetting the anchor.
func (systemWallTimeTimerOps) TimerfdSettime(fd, flags int, value, old *unix.ItimerSpec) error {
	return unix.TimerfdSettime(fd, flags, value, old)
}

// TimerfdGettime independently verifies the kernel did not retain a periodic interval.
func (systemWallTimeTimerOps) TimerfdGettime(fd int, value *unix.ItimerSpec) error {
	return unix.TimerfdGettime(fd, value)
}

// FcntlInt reads actual descriptor and open-description isolation flags.
func (systemWallTimeTimerOps) FcntlInt(fd uintptr, command, value int) (int, error) {
	return unix.FcntlInt(fd, command, value)
}

// Poll observes only the two owned descriptors; its timeout is a join fallback, not a deadline clock.
func (systemWallTimeTimerOps) Poll(fds []unix.PollFd, timeout int) (int, error) {
	return unix.Poll(fds, timeout)
}

// Read consumes one complete kernel expiration counter.
func (systemWallTimeTimerOps) Read(fd int, raw []byte) (int, error) { return unix.Read(fd, raw) }

// Write requests monitor wake independently of output or lifecycle locks.
func (systemWallTimeTimerOps) Write(fd int, raw []byte) (int, error) { return unix.Write(fd, raw) }

// Close releases an owned descriptor exactly once and preserves failure for the outcome.
func (systemWallTimeTimerOps) Close(fd int) error { return unix.Close(fd) }

// BoottimeNow brackets kernel readback in the original retained time namespace.
func (o systemWallTimeTimerOps) BoottimeNow() (int64, error) { return o.clock.Now() }

// ReadFDInfo checks the timer descriptor through the current trusted PID1 procfs.
func (systemWallTimeTimerOps) ReadFDInfo(fd int) ([]byte, error) { return readWallTimeTimerFDInfo(fd) }
