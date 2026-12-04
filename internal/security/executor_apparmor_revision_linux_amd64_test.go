//go:build linux && amd64

package security

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// revisionFixture models a notification file: reads after the initial line have
// no EOF and return EAGAIN. No test opens an actual kernel policy interface.
type revisionFixture struct {
	ops           executorRevisionOps
	reads, closes int
}

// newRevisionFixture requires the fixed path and nonblocking syscall flags, and
// returns FD zero to ensure valid zero-valued descriptor ownership is preserved.
func newRevisionFixture(t *testing.T, line string) *revisionFixture {
	t.Helper()
	f := &revisionFixture{}
	f.ops = executorRevisionOps{
		open: func(path string, flags int, mode uint32) (int, error) {
			if path != executorAppArmorRevisionPath || flags != unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK || mode != 0 {
				t.Fatal("revision open lost fixed path or nonblocking flags", path, flags, mode)
			}
			return 0, nil
		},
		statfs: func(fd int, st *unix.Statfs_t) error {
			if fd != 0 {
				t.Fatal("wrong revision FD")
			}
			st.Type = executorAppArmorFSMagic
			return nil
		},
		stat: func(fd int, st *unix.Stat_t) error {
			if fd != 0 {
				t.Fatal("wrong revision FD")
			}
			st.Mode = unix.S_IFREG | 0444
			return nil
		},
		read: func(fd int, target []byte) (int, error) {
			if fd != 0 {
				t.Fatal("wrong revision FD")
			}
			f.reads++
			if f.reads != 1 {
				return 0, unix.EAGAIN
			}
			return copy(target, line), nil
		},
		close: func(fd int) error {
			if fd != 0 {
				t.Fatal("wrong revision close FD")
			}
			f.closes++
			return nil
		},
	}
	return f
}

// TestExecutorAppArmorRevisionSingleRead proves a full first line succeeds
// without asking the notification stream for EOF or waiting on another update.
func TestExecutorAppArmorRevisionSingleRead(t *testing.T) {
	for _, line := range []string{"0\n", "1\n", "497\n", "9223372036854775807\n"} {
		f := newRevisionFixture(t, line)
		raw, err := readExecutorAppArmorRevision(f.ops)
		if err != nil || string(raw) != line || f.reads != 1 || f.closes != 1 {
			t.Fatalf("one snapshot: raw=%q error=%v reads=%d closes=%d", raw, err, f.reads, f.closes)
		}
	}
}

// TestExecutorAppArmorRevisionMalformed rejects partial/multiple lines and the
// unsigned range beyond the kernel's signed long, without consuming more events.
func TestExecutorAppArmorRevisionMalformed(t *testing.T) {
	for _, line := range []string{"", "1", "\n", "01\n", "+1\n", "-1\n", "1 \n", "1\r\n", "1\n2\n", "9223372036854775808\n", strings.Repeat("1", 32)} {
		f := newRevisionFixture(t, line)
		raw, err := readExecutorAppArmorRevision(f.ops)
		if err == nil || raw != nil || f.reads != 1 || f.closes != 1 {
			t.Fatalf("accepted incomplete revision %q: raw=%q err=%v", line, raw, err)
		}
	}
}

// TestExecutorAppArmorRevisionFailures keeps open/read/close errors distinct,
// never retries a consumed descriptor, and rejects stand-ins before any read.
func TestExecutorAppArmorRevisionFailures(t *testing.T) {
	for _, scenario := range []string{"open", "statfs", "stat", "wrong-filesystem", "fifo", "again", "interrupted", "read-error-with-bytes", "close", "read-and-close"} {
		t.Run(scenario, func(t *testing.T) {
			f := newRevisionFixture(t, "7\n")
			want := errors.New("injected revision failure")
			closeErr := errors.New("revision close failed")
			reads, closes := 0, 1
			switch scenario {
			case "open":
				f.ops.open = func(string, int, uint32) (int, error) { return -1, want }
				closes = 0
			case "statfs":
				f.ops.statfs = func(int, *unix.Statfs_t) error { return want }
			case "stat":
				f.ops.stat = func(int, *unix.Stat_t) error { return want }
			case "wrong-filesystem":
				f.ops.statfs = func(_ int, st *unix.Statfs_t) error { st.Type = unix.EXT4_SUPER_MAGIC; return nil }
			case "fifo":
				f.ops.stat = func(_ int, st *unix.Stat_t) error { st.Mode = unix.S_IFIFO | 0600; return nil }
			case "again", "interrupted", "read-error-with-bytes", "read-and-close":
				reads = 1
				if scenario == "again" {
					want = unix.EAGAIN
				}
				if scenario == "interrupted" {
					want = unix.EINTR
				}
				f.ops.read = func(_ int, b []byte) (int, error) { f.reads++; return copy(b, "7\n"), want }
			case "close":
				reads = 1
			}
			if scenario == "close" || scenario == "read-and-close" {
				f.ops.close = func(int) error { f.closes++; return closeErr }
			}
			raw, err := readExecutorAppArmorRevision(f.ops)
			if err == nil || raw != nil || f.reads != reads || f.closes != closes {
				t.Fatalf("unsafe failure handling: raw=%q err=%v reads=%d closes=%d", raw, err, f.reads, f.closes)
			}
			if scenario != "wrong-filesystem" && scenario != "fifo" && scenario != "close" && !errors.Is(err, want) {
				t.Fatal("lost original error", err)
			}
			if (scenario == "close" || scenario == "read-and-close") && !errors.Is(err, closeErr) {
				t.Fatal("lost close error", err)
			}
		})
	}
}
