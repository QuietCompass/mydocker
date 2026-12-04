//go:build linux

package shim

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// readWallTimeTimerFDInfo uses a bounded, no-follow procfs file while the timer
// FD is still exclusively owned. Read, type, and Close failures revoke evidence.
func readWallTimeTimerFDInfo(fd int) (raw []byte, err error) {
	if os.Getpid() != 1 || os.Geteuid() != 0 {
		return nil, errors.New("timer readback requires root PID1")
	}
	f, err := os.OpenFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, f.Close())
		if err != nil {
			raw = nil
		}
	}()
	var stat unix.Stat_t
	var fs unix.Statfs_t
	if err = unix.Fstat(int(f.Fd()), &stat); err != nil {
		return nil, err
	}
	if err = unix.Fstatfs(int(f.Fd()), &fs); err != nil {
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, errors.New("timer fdinfo is not trusted root procfs")
	}
	raw, err = io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > 4096 {
		return nil, errors.New("timer fdinfo exceeds bounded record")
	}
	return raw, nil
}

// wallTimeRemaining validates canonical nonnegative timespecs before converting
// them to nanoseconds, rejecting both overflow and normalized-looking aliases.
func wallTimeRemaining(ts unix.Timespec) (int64, error) {
	if ts.Sec < 0 || ts.Nsec < 0 || ts.Nsec >= 1e9 || ts.Sec > (math.MaxInt64-ts.Nsec)/1e9 {
		return 0, errors.New("invalid timer remaining timespec")
	}
	return ts.Sec*1e9 + ts.Nsec, nil
}

// validateWallTimeBracket proves that the observed remaining duration belongs
// to the original absolute deadline. Zero after the deadline is expiry, not a
// malformed timer: Begin's mandatory clock check then revokes fork authority.
func validateWallTimeBracket(before, after, remaining, deadline int64) error {
	if before < 0 || after < before || remaining < 0 || deadline <= 0 {
		return errors.New("invalid timer readback clock bracket")
	}
	if remaining == 0 {
		if after < deadline {
			return errors.New("timer disarmed before original deadline")
		}
		return nil
	}
	if before > deadline || remaining > deadline-before || (after < deadline && remaining < deadline-after) {
		return errors.New("timer remaining duration differs from original absolute deadline")
	}
	return nil
}

// parseWallTimeTimerInfo accepts the exact Linux timerfd fdinfo vocabulary,
// including complete clock, absolute-arm flags and nonperiodic interval facts.
func parseWallTimeTimerInfo(raw []byte) (int64, error) {
	if len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' {
		return 0, errors.New("incomplete timer fdinfo")
	}
	values := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" {
			return 0, errors.New("malformed timer fdinfo field")
		}
		if _, exists := values[key]; exists {
			return 0, errors.New("duplicate timer fdinfo field")
		}
		switch key {
		case "pos", "flags", "mnt_id", "ino", "clockid", "ticks", "settime flags", "it_value", "it_interval":
		default:
			return 0, errors.New("unknown timer fdinfo field")
		}
		values[key] = strings.TrimSpace(value)
	}
	if len(values) != 9 {
		return 0, errors.New("incomplete timer fdinfo vocabulary")
	}
	for _, key := range []string{"pos", "mnt_id", "ino", "clockid", "ticks"} {
		if _, err := wallTimeUnsigned(values[key], 10); err != nil {
			return 0, err
		}
	}
	for _, key := range []string{"flags", "settime flags"} {
		if _, err := wallTimeUnsigned(values[key], 8); err != nil {
			return 0, err
		}
	}
	clock, _ := wallTimeUnsigned(values["clockid"], 10)
	flags, _ := wallTimeUnsigned(values["settime flags"], 8)
	if clock != unix.CLOCK_BOOTTIME || flags != unix.TFD_TIMER_ABSTIME {
		return 0, errors.New("timer kernel clock or absolute flags mismatch")
	}
	interval, err := parseWallTimeTimerDuration(values["it_interval"])
	if err != nil || interval != 0 {
		return 0, errors.Join(errors.New("timer interval is not zero"), err)
	}
	return parseWallTimeTimerDuration(values["it_value"])
}

// wallTimeUnsigned rejects signs, whitespace and invalid digits in procfs scalar fields.
func wallTimeUnsigned(raw string, base int) (uint64, error) {
	if raw == "" {
		return 0, errors.New("empty timer fdinfo number")
	}
	for _, r := range raw {
		if r < '0' || r >= rune('0'+base) {
			return 0, errors.New("invalid timer fdinfo number")
		}
	}
	return strconv.ParseUint(raw, base, 64)
}

// parseWallTimeTimerDuration checks the kernel's tuple grammar and timespec bounds.
func parseWallTimeTimerDuration(raw string) (int64, error) {
	if !strings.HasPrefix(raw, "(") || !strings.HasSuffix(raw, ")") {
		return 0, errors.New("invalid timer fdinfo duration")
	}
	fields := strings.Split(raw[1:len(raw)-1], ", ")
	if len(fields) != 2 {
		return 0, errors.New("invalid timer fdinfo tuple")
	}
	sec, e1 := wallTimeUnsigned(fields[0], 10)
	ns, e2 := wallTimeUnsigned(fields[1], 10)
	if e1 != nil || e2 != nil || sec > math.MaxInt64 || ns > math.MaxInt64 {
		return 0, errors.Join(errors.New("invalid timer fdinfo timespec"), e1, e2)
	}
	return wallTimeRemaining(unix.Timespec{Sec: int64(sec), Nsec: int64(ns)})
}

// verifyWallTimeTimerReadback independently brackets gettime and complete
// fdinfo while the same timer FD stays open. No relative deadline is invented.
func verifyWallTimeTimerReadback(ops wallTimeTimerOps, fd int, deadline int64) error {
	before, err := ops.BoottimeNow()
	if err != nil {
		return err
	}
	var actual unix.ItimerSpec
	if err = ops.TimerfdGettime(fd, &actual); err != nil {
		return err
	}
	after, err := ops.BoottimeNow()
	if err != nil {
		return err
	}
	remaining, err := wallTimeRemaining(actual.Value)
	if err != nil {
		return err
	}
	if actual.Interval != (unix.Timespec{}) {
		return errors.New("wall-time timer unexpectedly repeats")
	}
	if err = validateWallTimeBracket(before, after, remaining, deadline); err != nil {
		return err
	}
	before, err = ops.BoottimeNow()
	if err != nil {
		return err
	}
	raw, err := ops.ReadFDInfo(fd)
	if err != nil {
		return err
	}
	after, err = ops.BoottimeNow()
	if err != nil {
		return err
	}
	remaining, err = parseWallTimeTimerInfo(raw)
	if err != nil {
		return err
	}
	return validateWallTimeBracket(before, after, remaining, deadline)
}
