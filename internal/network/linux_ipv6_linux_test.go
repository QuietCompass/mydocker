//go:build linux

package network

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// fakePeerIPv6Control models actual Boolean readback and records every action;
// it has no paths or host access, making policy fault tests non-privileged.
type fakePeerIPv6Control struct {
	disabled        bool
	writeNoEffect   bool
	writeErr        error
	readErrors      map[int]error
	verifyErrors    map[int]error
	reads, verifies int
	calls           []string
}

// VerifyPeer provides deterministic identity drift before or after mutation.
func (control *fakePeerIPv6Control) VerifyPeer() error {
	control.calls = append(control.calls, "verify")
	control.verifies++
	return control.verifyErrors[control.verifies]
}

// ReadDisabled exposes the simulated actual switch independently of writes.
func (control *fakePeerIPv6Control) ReadDisabled() (bool, error) {
	control.calls = append(control.calls, "read")
	control.reads++
	return control.disabled, control.readErrors[control.reads]
}

// Disable optionally leaves readback enabled despite a successful syscall.
func (control *fakePeerIPv6Control) Disable() error {
	control.calls = append(control.calls, "disable")
	if !control.writeNoEffect {
		control.disabled = true
	}
	return control.writeErr
}

// TestPeerIPv6PolicyUsesActualSwitch verifies write order, idempotency and
// read-only observation, including enabled interfaces with no IPv6 addresses.
func TestPeerIPv6PolicyUsesActualSwitch(t *testing.T) {
	for _, test := range []struct {
		name                   string
		initial, enforce, want bool
		calls                  []string
	}{
		{"disable first", false, true, true, []string{"verify", "read", "verify", "disable", "read", "verify"}},
		{"idempotent", true, true, true, []string{"verify", "read", "verify"}},
		{"observe enabled", false, false, false, []string{"verify", "read", "verify"}},
		{"observe disabled", true, false, true, []string{"verify", "read", "verify"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			control := &fakePeerIPv6Control{disabled: test.initial}
			actual, err := applyPeerIPv6Policy(context.Background(), control, test.enforce)
			if err != nil || actual != test.want || !reflect.DeepEqual(control.calls, test.calls) {
				t.Fatalf("policy = %t %v calls=%v", actual, err, control.calls)
			}
		})
	}
}

// TestPeerIPv6PolicyPreservesFailureCauses refuses unsuccessful readback,
// unreadable switches and identity drift, retaining errors after a real write.
func TestPeerIPv6PolicyPreservesFailureCauses(t *testing.T) {
	readErr, writeErr, driftErr := errors.New("sysctl unreadable"), errors.New("sysctl write failed"), errors.New("peer identity drift")
	for _, test := range []struct {
		name    string
		control *fakePeerIPv6Control
		want    []error
		noWrite bool
	}{
		{"write success readback zero", &fakePeerIPv6Control{writeNoEffect: true}, []error{ErrUnsafeObservation}, false},
		{"initial unreadable", &fakePeerIPv6Control{readErrors: map[int]error{1: readErr}}, []error{readErr}, true},
		{"write readback and identity failures", &fakePeerIPv6Control{writeErr: writeErr, readErrors: map[int]error{2: readErr}, verifyErrors: map[int]error{3: driftErr}}, []error{writeErr, readErr, driftErr}, false},
		{"identity before read", &fakePeerIPv6Control{verifyErrors: map[int]error{1: driftErr}}, []error{driftErr}, true},
		{"identity before write", &fakePeerIPv6Control{verifyErrors: map[int]error{2: driftErr}}, []error{driftErr}, true},
		{"identity after observe", &fakePeerIPv6Control{disabled: true, verifyErrors: map[int]error{2: driftErr}}, []error{driftErr}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := applyPeerIPv6Policy(context.Background(), test.control, true)
			for _, wanted := range test.want {
				if !errors.Is(err, wanted) {
					t.Fatalf("error %v omits %v", err, wanted)
				}
			}
			if test.noWrite && strings.Contains(strings.Join(test.control.calls, ","), "disable") {
				t.Fatalf("unexpected write: %v", test.control.calls)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	control := &fakePeerIPv6Control{}
	if _, err := applyPeerIPv6Policy(ctx, control, true); !errors.Is(err, context.Canceled) || len(control.calls) != 0 {
		t.Fatalf("cancelled policy = %v calls=%v", err, control.calls)
	}
}

// TestPeerIPv6SwitchRejectsNoncanonicalValues prevents missing, truncated or
// loosely parsed values from becoming affirmative kernel policy evidence.
func TestPeerIPv6SwitchRejectsNoncanonicalValues(t *testing.T) {
	for _, value := range []string{"", "2\n", "01\n", " 1\n", "true", "1\x00", "1\nextra", "1\n\n"} {
		if _, err := parsePeerIPv6Disabled([]byte(value)); !errors.Is(err, ErrUnsafeObservation) {
			t.Fatalf("value %q accepted: %v", value, err)
		}
	}
	for _, value := range []string{"0", "0\n", "1", "1\n"} {
		got, err := parsePeerIPv6Disabled([]byte(value))
		if err != nil || got != (value[0] == '1') {
			t.Fatalf("value %q = %t %v", value, got, err)
		}
	}
}

// TestPeerIPv6OpenIsFixedAndRejectsSymlinks proves both read and write are
// restricted to eth0 with no symlink traversal and no global/default/lo path.
func TestPeerIPv6OpenIsFixedAndRejectsSymlinks(t *testing.T) {
	for _, write := range []bool{false, true} {
		called := false
		file, err := openPeerIPv6ControlWithOps(write, peerIPv6FileOps{open: func(dirfd int, path string, how *unix.OpenHow) (int, error) {
			called = true
			wantFlags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW
			if write {
				wantFlags = unix.O_WRONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW
			}
			if dirfd != unix.AT_FDCWD || path != "/proc/sys/net/ipv6/conf/eth0/disable_ipv6" || how.Flags != uint64(wantFlags) || how.Resolve != unix.RESOLVE_NO_SYMLINKS|unix.RESOLVE_NO_MAGICLINKS {
				t.Fatalf("unsafe open dir=%d path=%q options=%+v", dirfd, path, how)
			}
			return -1, unix.ELOOP
		}})
		if !called || file != nil || !errors.Is(err, unix.ELOOP) {
			t.Fatalf("symlink open = %v %v", file, err)
		}
	}
}

// TestPeerIPv6OpenRejectsNonProcfsAndRetainsCloseError proves an impostor
// descriptor cannot become sysctl authority and its cleanup failure survives.
func TestPeerIPv6OpenRejectsNonProcfsAndRetainsCloseError(t *testing.T) {
	closeErr := errors.New("close failed")
	closed := false
	file, err := openPeerIPv6ControlWithOps(true, peerIPv6FileOps{
		open:   func(int, string, *unix.OpenHow) (int, error) { return 123, nil },
		statfs: func(_ int, fs *unix.Statfs_t) error { fs.Type = unix.TMPFS_MAGIC; return nil },
		close:  func(fd int) error { closed = fd == 123; return closeErr },
	})
	if file != nil || !closed || !errors.Is(err, closeErr) || !strings.Contains(err.Error(), "not on procfs") {
		t.Fatalf("impostor file=%v error=%v closed=%t", file, err, closed)
	}
}

// TestConfigurationCannotInferIPv6DisabledFromEmptyAddresses proves only a
// pristine down peer can initialize; existing configuration drift stays unknown.
func TestConfigurationCannotInferIPv6DisabledFromEmptyAddresses(t *testing.T) {
	wanted, gateway := netip.MustParsePrefix("10.218.0.2/24"), netip.MustParseAddr("10.218.0.1")
	pristine := linuxLinkSnapshot{PeerPresent: true, PeerIndex: 30, PeerName: linuxPeerName}
	if ready, safe := configurationState(pristine, wanted, gateway); ready || !safe {
		t.Fatalf("pristine = ready %t safe %t", ready, safe)
	}
	if _, err := configurationEvidenceFor(pristine, wanted, gateway, strings.Repeat("a", 64)); !errors.Is(err, ErrUnsafeObservation) {
		t.Fatalf("empty addresses manufactured evidence: %v", err)
	}
	for _, mutate := range []func(*linuxLinkSnapshot){
		func(s *linuxLinkSnapshot) { s.PeerUp = true },
		func(s *linuxLinkSnapshot) {
			s.IPv4 = []netip.Prefix{wanted}
			s.IPv4Routes = []linuxRouteSnapshot{expectedLocalRoute(wanted, 30)}
		},
		func(s *linuxLinkSnapshot) { s.IPv6 = []netip.Prefix{netip.MustParsePrefix("fe80::1/64")} },
	} {
		state := pristine
		mutate(&state)
		if _, safe := configurationState(state, wanted, gateway); safe {
			t.Fatalf("enabled configured peer accepted: %+v", state)
		}
	}
	pristine.PeerIPv6Disabled = true
	if !configurationAbsent(pristine) {
		t.Fatal("disabled switch prevents symmetric link deletion")
	}
}
