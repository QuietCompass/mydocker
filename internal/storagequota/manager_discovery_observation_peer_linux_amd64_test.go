//go:build linux && amd64

package storagequota

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestDiscoveryObservationPeerFinalGuardCannotHideDirectoryChange changes an
// already-read graph member during the following allocator configuration read.
// The mutation finishes before the observation returns; held FDs alone cannot
// establish that the original names and full attributes stayed unchanged.
func TestDiscoveryObservationPeerFinalGuardCannotHideDirectoryChange(t *testing.T) {
	for _, method := range []string{"parent", "prefix", "directories"} {
		t.Run(method, func(t *testing.T) {
			state := AllocationLimitsPrepared
			if method == "directories" {
				state = AllocationDirectoriesPrepared
			}
			f := newDiscoveryObservationFixture(t, AttemptUpperWork, state, true)
			h, m := f.h, f.d.state.manager
			ioctl := m.abi.ioctl
			seenParent, fired := false, false
			m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
				n, err := ioctl(fd, command, payload)
				if err != nil || command != getProjectAttrs {
					return n, err
				}
				if fd == int(h.parent.Fd()) {
					seenParent = true
				}
				if !seenParent || fired || fd != int(m.root.Fd()) {
					return n, err
				}
				fired = true
				switch method {
				case "parent":
					h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: 0x20}
				case "prefix":
					path := h.leaves[0].Name()
					if err := os.Rename(path, path+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(path, 0o700); err != nil {
						t.Fatal(err)
					}
				case "directories":
					h.attrs[h.binding.Leaves[0].Identity.Inode] = projectAttributes{Flags: 0xe0}
				}
				return n, err
			}
			err := observeOne(t, f, method, context.Background())
			if !fired || err == nil {
				t.Errorf("final ledger guard concealed original directory drift: method=%s fired=%t err=%v", method, fired, err)
			}
			if !reflect.DeepEqual(f.before, discoveryTestInventoryBytes(t, h.f.path)) {
				t.Fatal("observer changed original pending control files")
			}
		})
	}
}

// TestDiscoveryObservationPeerFinalConfigurationBindsRoot replaces the named
// allocator root during its final configuration GET. The retained original root
// and controls remain open, so relative control checks must not conceal the fact
// that the configured path now names a different allocator directory.
func TestDiscoveryObservationPeerFinalConfigurationBindsRoot(t *testing.T) {
	f := newDiscoveryObservationFixture(t, AttemptUpperWork, AllocationLimitsPrepared, true)
	m := f.d.state.manager
	ioctl := m.abi.ioctl
	reads := 0
	m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
		n, err := ioctl(fd, command, payload)
		if fd == int(m.root.Fd()) && command == getProjectAttrs {
			reads++
		}
		return n, err
	}
	if got, err := f.d.InspectAllocation(context.Background(), f.h.r); err != nil || got != f.want {
		t.Fatalf("original inventory baseline failed: %+v %v", got, err)
	}
	last, current, fired := reads, 0, false
	retainedPath := filepath.Join(t.TempDir(), "original-root")
	m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
		n, err := ioctl(fd, command, payload)
		if err != nil || fd != int(m.root.Fd()) || command != getProjectAttrs {
			return n, err
		}
		current++
		if current == last {
			fired = true
			if err := os.Rename(m.path, retainedPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(m.path, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		return n, err
	}
	got, err := f.d.InspectAllocation(context.Background(), f.h.r)
	if !fired || err == nil || got != (Allocation{}) {
		t.Fatalf("original root replacement escaped final configuration: fired=%t result=%+v err=%v", fired, got, err)
	}
}

// activeObservationPeer reads a real active Manager through each public
// observer and requires a failed call to erase its complete typed result.
func activeObservationPeer(t *testing.T, h *directoryFixture, original FreshDirectoryFacts, method string) error {
	t.Helper()
	ctx := context.Background()
	switch method {
	case "allocation":
		value, err := h.m.InspectAllocation(ctx, h.r)
		if err != nil && value != (Allocation{}) {
			t.Fatal("failed active allocation returned facts")
		}
		return err
	case "parent":
		return h.m.InspectControlParent(ctx, h.r, original, h.parent)
	case "prefix":
		value, err := h.m.ReadFreshPrefix(ctx, h.r, h.parent, h.leaves)
		if err != nil && value != (FreshDirectoryPrefixObservation{}) {
			t.Fatal("failed active prefix returned facts")
		}
		return err
	case "directories":
		value, err := h.m.InspectDirectoryPreparation(ctx, h.r, h.binding, h.parent, h.leaves)
		if err != nil && value != "" {
			t.Fatal("failed active preparation returned stage")
		}
		return err
	default:
		t.Fatal("unknown active observation method")
		return nil
	}
}

// TestActiveObservationPeerFinalGuardCannotHideDirectoryChange repeats the
// discovery faults against an actual active Manager so shared helper extraction
// cannot leave active observations returning stale parent, name or label facts.
func TestActiveObservationPeerFinalGuardCannotHideDirectoryChange(t *testing.T) {
	for _, method := range []string{"parent", "prefix", "directories"} {
		t.Run(method, func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			if method == "directories" {
				if _, err := h.prepare(); err != nil {
					t.Fatal(err)
				}
			}
			m := h.m
			original, err := m.readFreshDirectoryFacts(context.Background(), h.parent)
			if err != nil {
				t.Fatal(err)
			}
			forbidFreshEffects(t, m)
			before := discoveryTestInventoryBytes(t, h.f.path)
			ioctl := m.abi.ioctl
			seenParent, fired := false, false
			m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
				n, err := ioctl(fd, command, payload)
				if err != nil || command != getProjectAttrs {
					return n, err
				}
				if fd == int(h.parent.Fd()) {
					seenParent = true
				}
				if !seenParent || fired || fd != int(m.root.Fd()) {
					return n, err
				}
				fired = true
				switch method {
				case "parent":
					h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: 0x20}
				case "prefix":
					path := h.leaves[0].Name()
					if err := os.Rename(path, path+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(path, 0o700); err != nil {
						t.Fatal(err)
					}
				case "directories":
					h.attrs[h.binding.Leaves[0].Identity.Inode] = projectAttributes{Flags: 0xe0}
				}
				return n, err
			}
			if err := activeObservationPeer(t, h, original, method); !fired || err == nil {
				t.Errorf("active final guard concealed directory drift: method=%s fired=%t err=%v", method, fired, err)
			}
			if !reflect.DeepEqual(before, discoveryTestInventoryBytes(t, h.f.path)) {
				t.Fatal("active observer changed original control files")
			}
		})
	}
}

// TestActiveObservationPeerFinalConfigurationBindsControls mutates only after
// the active observer has read its last root/head/next state. Every public shape
// must reject a newly present successor or lost head instead of publishing facts
// from the no-longer-current active ledger; a replaced named root is also fenced.
func TestActiveObservationPeerFinalConfigurationBindsControls(t *testing.T) {
	for _, method := range []string{"allocation", "parent", "prefix", "directories"} {
		for _, fault := range []string{"next-appeared", "head-lost", "root-replaced"} {
			t.Run(method+"/"+fault, func(t *testing.T) {
				h := newDirectoryFixture(t, AttemptUpperWork)
				m := h.m
				original, err := m.readFreshDirectoryFacts(context.Background(), h.parent)
				if err != nil {
					t.Fatal(err)
				}
				forbidFreshEffects(t, m)
				ioctl := m.abi.ioctl
				reads := 0
				m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
					n, err := ioctl(fd, command, payload)
					if fd == int(m.root.Fd()) && command == getProjectAttrs {
						reads++
					}
					return n, err
				}
				if err := activeObservationPeer(t, h, original, method); err != nil {
					t.Fatal(err)
				}
				last, current, fired := reads, 0, false
				retained := filepath.Join(t.TempDir(), "retained-original")
				m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
					n, err := ioctl(fd, command, payload)
					if err != nil || fd != int(m.root.Fd()) || command != getProjectAttrs {
						return n, err
					}
					current++
					if current != last {
						return n, err
					}
					fired = true
					switch fault {
					case "next-appeared":
						if err := os.WriteFile(filepath.Join(m.path, nextJournalName), []byte("unknown successor\n"), 0o600); err != nil {
							t.Fatal(err)
						}
					case "head-lost":
						if err := os.Rename(filepath.Join(m.path, journalName), retained); err != nil {
							t.Fatal(err)
						}
					case "root-replaced":
						if err := os.Rename(m.path, retained); err != nil {
							t.Fatal(err)
						}
						if err := os.Mkdir(m.path, 0o700); err != nil {
							t.Fatal(err)
						}
					}
					return n, err
				}
				if err := activeObservationPeer(t, h, original, method); !fired || err == nil {
					t.Fatalf("active final configuration lost original authority: method=%s fault=%s fired=%t err=%v", method, fault, fired, err)
				}
			})
		}
	}
}

// TestObservationPeerLastDirectoryReadKeepsNamedRoot replaces the allocator
// pathname during the last parent attribute read, after the finish fence's root
// check. Both observer kinds must preserve root identity through directory reads;
// relative controls on the retained old root alone cannot prove that binding.
func TestObservationPeerLastDirectoryReadKeepsNamedRoot(t *testing.T) {
	for _, active := range []bool{false, true} {
		kind := "discovery"
		if active {
			kind = "active"
		}
		for _, method := range []string{"parent", "prefix", "directories"} {
			t.Run(kind+"/"+method, func(t *testing.T) {
				var h *directoryFixture
				var m *Manager
				var original FreshDirectoryFacts
				var run func() error
				if active {
					h = newDirectoryFixture(t, AttemptUpperWork)
					m = h.m
					var err error
					original, err = h.m.readFreshDirectoryFacts(context.Background(), h.parent)
					if err != nil {
						t.Fatal(err)
					}
					forbidFreshEffects(t, h.m)
					run = func() error { return activeObservationPeer(t, h, original, method) }
				} else {
					f := newDiscoveryObservationFixture(t, AttemptUpperWork, AllocationLimitsPrepared, true)
					h, original = f.h, f.original
					m = f.d.state.manager
					run = func() error { return observeOne(t, f, method, context.Background()) }
				}
				ioctl := m.abi.ioctl
				reads := 0
				m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
					n, err := ioctl(fd, command, payload)
					if fd == int(h.parent.Fd()) && command == getProjectAttrs {
						reads++
					}
					return n, err
				}
				if err := run(); err != nil {
					t.Fatal(err)
				}
				last, current, fired := reads, 0, false
				retained := filepath.Join(t.TempDir(), "original-root")
				m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
					n, err := ioctl(fd, command, payload)
					if err != nil || fd != int(h.parent.Fd()) || command != getProjectAttrs {
						return n, err
					}
					current++
					if current == last {
						fired = true
						if err := os.Rename(m.path, retained); err != nil {
							t.Fatal(err)
						}
						if err := os.Mkdir(m.path, 0o700); err != nil {
							t.Fatal(err)
						}
					}
					return n, err
				}
				if err := run(); !fired || err == nil {
					t.Fatalf("last directory read concealed named-root replacement: kind=%s method=%s fired=%t err=%v", kind, method, fired, err)
				}
			})
		}
	}
}
