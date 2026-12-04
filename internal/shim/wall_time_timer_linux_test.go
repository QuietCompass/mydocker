//go:build linux

package shim

import (
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// wallTimeTimerKernel scripts Linux return values while capturing all syscall arguments.
type wallTimeTimerKernel struct {
	t                          *testing.T
	fail                       string
	closed                     []int
	deadline                   int64
	polls, reads, writes       int
	readN                      int
	counter                    uint64
	pollEvent                  int16
	pollErr, readErr, writeErr error
	writeN                     int
	repeat                     bool
}

// TimerfdCreate rejects any implementation that substitutes CLOCK_MONOTONIC or leaks a timer FD across exec.
func (k *wallTimeTimerKernel) TimerfdCreate(clock, flags int) (int, error) {
	if clock != unix.CLOCK_BOOTTIME || flags != unix.TFD_CLOEXEC|unix.TFD_NONBLOCK {
		k.t.Fatalf("timer args %d %d", clock, flags)
	}
	if k.fail == "create" {
		return -1, unix.EIO
	}
	return 41, nil
}

// Eventfd checks that wake is independent, initially zero, nonblocking and close-on-exec.
func (k *wallTimeTimerKernel) Eventfd(initial uint, flags int) (int, error) {
	if initial != 0 || flags != unix.EFD_CLOEXEC|unix.EFD_NONBLOCK {
		k.t.Fatal("wake args")
	}
	if k.fail == "event" {
		return -1, unix.EIO
	}
	return 42, nil
}

// TimerfdSettime verifies exact absolute deadline and a zero interval rather than relative rearming.
func (k *wallTimeTimerKernel) TimerfdSettime(fd, flags int, value, old *unix.ItimerSpec) error {
	if fd != 41 || flags != unix.TFD_TIMER_ABSTIME || old != nil || value.Interval != (unix.Timespec{}) {
		k.t.Fatal("arm arguments")
	}
	k.deadline = value.Value.Sec*1e9 + value.Value.Nsec
	if k.fail == "set" {
		return unix.EIO
	}
	return nil
}

// TimerfdGettime can independently expose a periodic or unreadable kernel timer.
func (k *wallTimeTimerKernel) TimerfdGettime(fd int, value *unix.ItimerSpec) error {
	if fd != 41 {
		k.t.Fatal("get timer fd")
	}
	value.Value = unix.NsecToTimespec(k.deadline)
	if k.repeat {
		value.Interval.Nsec = 1
	}
	if k.fail == "get" {
		return unix.EIO
	}
	return nil
}

// FcntlInt exposes missing flags and readback errors independently of creation requests.
func (k *wallTimeTimerKernel) FcntlInt(fd uintptr, command, value int) (int, error) {
	if fd != 41 && fd != 42 || value != 0 {
		k.t.Fatal("fcntl args")
	}
	if k.fail == "fcntl" {
		return 0, unix.EIO
	}
	if k.fail == "flags" {
		return 0, nil
	}
	if command == unix.F_GETFD {
		return unix.FD_CLOEXEC, nil
	}
	if command == unix.F_GETFL {
		return unix.O_NONBLOCK, nil
	}
	k.t.Fatal("fcntl command")
	return 0, unix.EINVAL
}

// Poll returns only scripted descriptor events; the bounded timeout is never used as budget evidence.
func (k *wallTimeTimerKernel) Poll(fds []unix.PollFd, timeout int) (int, error) {
	if len(fds) != 2 || fds[0].Fd != 41 || fds[1].Fd != 42 || fds[0].Events != unix.POLLIN || fds[1].Events != unix.POLLIN || timeout != 100 {
		k.t.Fatal("poll args")
	}
	k.polls++
	if k.pollErr != nil {
		e := k.pollErr
		k.pollErr = nil
		return 0, e
	}
	if k.fail == "wake-event" {
		fds[1].Revents = unix.POLLIN
	} else {
		fds[0].Revents = k.pollEvent
	}
	return 1, nil
}

// Read scripts full, short, interrupted and empty expiration counters without host descriptors.
func (k *wallTimeTimerKernel) Read(fd int, raw []byte) (int, error) {
	if fd != 41 || len(raw) != 8 {
		k.t.Fatal("read args")
	}
	k.reads++
	if k.readErr != nil {
		e := k.readErr
		k.readErr = nil
		return 0, e
	}
	binary.NativeEndian.PutUint64(raw, k.counter)
	return k.readN, nil
}

// Write checks the native eight-byte wake increment and injects short/EAGAIN/error cases.
func (k *wallTimeTimerKernel) Write(fd int, raw []byte) (int, error) {
	if fd != 42 || len(raw) != 8 || binary.NativeEndian.Uint64(raw) != 1 {
		k.t.Fatal("write args")
	}
	k.writes++
	if k.writeErr != nil {
		e := k.writeErr
		k.writeErr = nil
		return 0, e
	}
	return k.writeN, nil
}

// Close tracks both ownership releases, including errors that must not disappear on retry.
func (k *wallTimeTimerKernel) Close(fd int) error {
	k.closed = append(k.closed, fd)
	if k.fail == "close" {
		return unix.EIO
	}
	return nil
}

// timerKernelFixture sets one valid nonperiodic absolute timer response with no operating-system calls.
func timerKernelFixture(t *testing.T) *wallTimeTimerKernel {
	t.Helper()
	return &wallTimeTimerKernel{t: t, readN: 8, writeN: 8, counter: 1, pollEvent: unix.POLLIN}
}

// TestWallTimeTimerExactLinuxContract validates absolute BOOTTIME arguments, complete reads and one close per owned FD.
func TestWallTimeTimerExactLinuxContract(t *testing.T) {
	k := timerKernelFixture(t)
	timer, err := newWallTimeTimer(8_123_456_789, k)
	if err != nil || k.deadline != 8_123_456_789 {
		t.Fatalf("arm: %v %d", err, k.deadline)
	}
	if err := timer.Wait(make(chan struct{})); err != nil {
		t.Fatal(err)
	}
	if err := timer.Wake(); err != nil {
		t.Fatal(err)
	}
	if timer.Close() != nil || timer.Close() != nil || !reflect.DeepEqual(k.closed, []int{41, 42}) {
		t.Fatalf("close %v", k.closed)
	}
}

// TestWallTimeTimerConstructionFaults closes every successfully created FD and never returns a usable partial timer.
func TestWallTimeTimerConstructionFaults(t *testing.T) {
	for _, name := range []string{"create", "event", "set", "get", "clock", "fdinfo", "fcntl", "flags", "repeat"} {
		t.Run(name, func(t *testing.T) {
			k := timerKernelFixture(t)
			k.fail = name
			k.repeat = name == "repeat"
			timer, err := newWallTimeTimer(100, k)
			if err == nil || timer != nil {
				t.Fatal("partial timer accepted")
			}
			want := []int{41, 42}
			if name == "create" {
				want = nil
			} else if name == "event" {
				want = []int{41}
			}
			if !reflect.DeepEqual(k.closed, want) {
				t.Fatalf("closed %v want %v", k.closed, want)
			}
		})
	}
}

// TestWallTimeTimerReadAndWakeFaults rejects unexpected poll/counter states and distinguishes wake from expiry.
func TestWallTimeTimerReadAndWakeFaults(t *testing.T) {
	for _, name := range []string{"poll-error", "poll-hup", "short", "zero", "read-error", "wake-event", "poll-interrupted", "read-interrupted", "read-again"} {
		t.Run(name, func(t *testing.T) {
			k := timerKernelFixture(t)
			switch name {
			case "poll-error":
				k.pollErr = unix.EIO
			case "poll-hup":
				k.pollEvent = unix.POLLIN | unix.POLLHUP
			case "short":
				k.readN = 7
			case "zero":
				k.counter = 0
			case "read-error":
				k.readErr = unix.EIO
			case "wake-event":
				k.fail = name
			case "poll-interrupted":
				k.pollErr = unix.EINTR
			case "read-interrupted":
				k.readErr = unix.EINTR
			case "read-again":
				k.readErr = unix.EAGAIN
			}
			timer, e := newWallTimeTimer(100, k)
			if e != nil {
				t.Fatal(e)
			}
			e = timer.Wait(make(chan struct{}))
			wantOK := name == "poll-interrupted" || name == "read-interrupted" || name == "read-again"
			if (e == nil) != wantOK {
				t.Fatalf("wait=%v", e)
			}
			if name == "wake-event" && !errors.Is(e, errWallTimeTimerWake) {
				t.Fatal("wake confused with expiry")
			}
			if e := timer.Close(); e != nil {
				t.Fatal(e)
			}
		})
	}
}

// TestWallTimeTimerWakeAndCloseFailures keeps close errors stable and never treats eventfd failure as successful expiry.
func TestWallTimeTimerWakeAndCloseFailures(t *testing.T) {
	for _, name := range []string{"short", "error", "interrupted", "already-readable", "close"} {
		t.Run(name, func(t *testing.T) {
			k := timerKernelFixture(t)
			timer, e := newWallTimeTimer(100, k)
			if e != nil {
				t.Fatal(e)
			}
			switch name {
			case "short":
				k.writeN = 7
			case "error":
				k.writeErr = unix.EIO
			case "interrupted":
				k.writeErr = unix.EINTR
			case "already-readable":
				k.writeErr = unix.EAGAIN
			case "close":
				k.fail = "close"
			}
			e = timer.Wake()
			wantErr := name == "short" || name == "error"
			if (e != nil) != wantErr {
				t.Fatalf("wake=%v", e)
			}
			first, second := timer.Close(), timer.Close()
			if (first != nil) != (name == "close") || (second != nil) != (name == "close") || !reflect.DeepEqual(k.closed, []int{41, 42}) {
				t.Fatalf("close %v %v %v", first, second, k.closed)
			}
			if timer.Wake() == nil {
				t.Fatal("wrote closed/reused descriptor")
			}
		})
	}
}

// BoottimeNow supplies the same synthetic zero-based time domain used for remaining-duration readback.
func (k *wallTimeTimerKernel) BoottimeNow() (int64, error) {
	if k.fail == "clock" {
		return 0, unix.EIO
	}
	return 0, nil
}

// ReadFDInfo supplies the complete Linux wire shape rather than inventing an absolute it_value field.
func (k *wallTimeTimerKernel) ReadFDInfo(fd int) ([]byte, error) {
	if fd != 41 {
		k.t.Fatal("fdinfo descriptor")
	}
	if k.fail == "fdinfo" {
		return nil, unix.EIO
	}
	return []byte(fmt.Sprintf("pos:\t0\nflags:\t02004002\nmnt_id:\t18\nino:\t1066\nclockid: 7\nticks: 0\nsettime flags: 01\nit_value: (%d, %d)\nit_interval: (0, 0)\n", k.deadline/1e9, k.deadline%1e9)), nil
}
