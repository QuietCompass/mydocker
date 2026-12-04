//go:build linux

package shim

import (
	"errors"
	"math"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestWallTimeTimerFDInfo validates real Linux field spelling and rejects truncated, duplicate or wrong-clock witnesses.
func TestWallTimeTimerFDInfo(t *testing.T) {
	k := timerKernelFixture(t)
	k.deadline = 1_000_000_100
	raw, _ := k.ReadFDInfo(41)
	if n, err := parseWallTimeTimerInfo(raw); err != nil || n != k.deadline {
		t.Fatalf("valid remaining %d %v", n, err)
	}
	for name, mutation := range map[string]string{
		"short":               strings.TrimSuffix(string(raw), "\n"),
		"clock":               strings.Replace(string(raw), "clockid: 7", "clockid: 1", 1),
		"relative":            strings.Replace(string(raw), "settime flags: 01", "settime flags: 00", 1),
		"extra-flags":         strings.Replace(string(raw), "settime flags: 01", "settime flags: 03", 1),
		"periodic":            strings.Replace(string(raw), "it_interval: (0, 0)", "it_interval: (0, 1)", 1),
		"duplicate":           string(raw) + "clockid: 7\n",
		"unknown":             string(raw) + "policy: 7\n",
		"missing-false":       strings.Replace(string(raw), "ticks: 0\n", "", 1),
		"negative":            strings.Replace(string(raw), "it_value: (1, 100)", "it_value: (-1, 100)", 1),
		"nanosecond-overflow": strings.Replace(string(raw), "it_value: (1, 100)", "it_value: (1, 1000000000)", 1),
		"integer-overflow":    strings.Replace(string(raw), "it_value: (1, 100)", "it_value: (9223372037, 0)", 1),
		"alias":               strings.Replace(string(raw), "clockid:", "Clockid:", 1),
		"octal":               strings.Replace(string(raw), "settime flags: 01", "settime flags: 09", 1),
		"over-bound":          strings.Repeat("x", 4097),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseWallTimeTimerInfo([]byte(mutation)); err == nil {
				t.Fatal("invalid fdinfo accepted")
			}
		})
	}
}

// TestWallTimeTimerReadbackBracket checks exact bounds without introducing timing tolerances or addition overflow.
func TestWallTimeTimerReadbackBracket(t *testing.T) {
	for _, tt := range []struct {
		name       string
		b, a, r, d int64
		valid      bool
	}{
		{"interior", 100, 102, 899, 1000, true}, {"left-edge", 100, 102, 900, 1000, true}, {"right-edge", 100, 102, 898, 1000, true},
		{"too-long", 100, 102, 901, 1000, false}, {"too-short", 100, 102, 897, 1000, false}, {"backward", 102, 100, 899, 1000, false},
		{"early-zero", 100, 999, 0, 1000, false}, {"expired", 1000, 1001, 0, 1000, true}, {"expired-during-read", 999, 1001, 0, 1000, true},
		{"nonzero-past-deadline", 1001, 1002, 1, 1000, false}, {"max", math.MaxInt64 - 2, math.MaxInt64 - 1, 1, math.MaxInt64, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := validateWallTimeBracket(tt.b, tt.a, tt.r, tt.d)
			if (err == nil) != tt.valid {
				t.Fatalf("bracket: %v", err)
			}
		})
	}
}

// wallTimeReadbackKernel injects independently bracketed gettime/fdinfo observations using the existing syscall-only fake.
type wallTimeReadbackKernel struct {
	*wallTimeTimerKernel
	now     []int64
	failNow int
	calls   int
	actual  unix.ItimerSpec
	raw     []byte
	infoErr error
}

// BoottimeNow advances only through the supplied readings and can fail at every bracket boundary.
func (k *wallTimeReadbackKernel) BoottimeNow() (int64, error) {
	k.calls++
	if k.calls == k.failNow {
		return 0, unix.EIO
	}
	return k.now[k.calls-1], nil
}

// TimerfdGettime returns an independent kernel duration rather than echoing the requested absolute deadline.
func (k *wallTimeReadbackKernel) TimerfdGettime(_ int, value *unix.ItimerSpec) error {
	*value = k.actual
	return nil
}

// ReadFDInfo supplies a separate full kernel record, including an injected close/read error.
func (k *wallTimeReadbackKernel) ReadFDInfo(int) ([]byte, error) { return k.raw, k.infoErr }

// TestWallTimeTimerIndependentReadbacks requires both witnesses, all four clock observations and every descriptor close.
func TestWallTimeTimerIndependentReadbacks(t *testing.T) {
	for _, name := range []string{"valid", "expired", "get-value", "get-negative", "get-overflow", "info-value", "info-clock", "info-close", "clock1", "clock2", "clock3", "clock4"} {
		t.Run(name, func(t *testing.T) {
			base := timerKernelFixture(t)
			base.deadline = 1_000_000_000
			raw, _ := base.ReadFDInfo(41)
			k := &wallTimeReadbackKernel{wallTimeTimerKernel: base, now: []int64{0, 0, 0, 0}, actual: unix.ItimerSpec{Value: unix.Timespec{Sec: 1}}, raw: raw}
			switch name {
			case "expired":
				k.now = []int64{1e9, 1e9, 1e9, 1e9}
				k.actual.Value = unix.Timespec{}
				k.raw = []byte(strings.Replace(string(raw), "it_value: (1, 0)", "it_value: (0, 0)", 1))
			case "get-value":
				k.actual.Value.Nsec = 1
			case "get-negative":
				k.actual.Value.Nsec = -1
			case "get-overflow":
				k.actual.Value.Sec = math.MaxInt64
			case "info-value":
				k.raw = []byte(strings.Replace(string(raw), "it_value: (1, 0)", "it_value: (1, 1)", 1))
			case "info-clock":
				k.raw = []byte(strings.Replace(string(raw), "clockid: 7", "clockid: 1", 1))
			case "info-close":
				k.infoErr = errors.New("fdinfo close failed")
			case "clock1":
				k.failNow = 1
			case "clock2":
				k.failNow = 2
			case "clock3":
				k.failNow = 3
			case "clock4":
				k.failNow = 4
			}
			timer, err := newWallTimeTimer(1e9, k)
			valid := name == "valid" || name == "expired"
			if valid {
				if err != nil {
					t.Fatal(err)
				}
				if err = timer.Close(); err != nil {
					t.Fatal(err)
				}
			} else if err == nil || timer != nil {
				t.Fatal("inconsistent timer accepted")
			}
			if len(base.closed) != 2 {
				t.Fatalf("closed %v", base.closed)
			}
		})
	}
}
