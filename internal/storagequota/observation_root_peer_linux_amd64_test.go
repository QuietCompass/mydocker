//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// TestObservationRootPeerFinalOwnedClosePreservesCallerFDs injects an owned
// named-root Close error only after the last original parent attribute read.
// The final pathname fence must propagate that error and erase partial results,
// while retaining caller-owned directory FDs and the original allocator ledger.
func TestObservationRootPeerFinalOwnedClosePreservesCallerFDs(t *testing.T) {
	for _, active := range []bool{false, true} {
		kind := "discovery"
		if active {
			kind = "active"
		}
		for _, method := range []string{"parent", "prefix", "directories"} {
			t.Run(kind+"/"+method, func(t *testing.T) {
				var h *directoryFixture
				var m *Manager
				var run func() error
				if active {
					h = newDirectoryFixture(t, AttemptUpperWork)
					m = h.m
					original, err := m.readFreshDirectoryFacts(context.Background(), h.parent)
					if err != nil {
						t.Fatal(err)
					}
					forbidFreshEffects(t, m)
					run = func() error { return activeObservationPeer(t, h, original, method) }
				} else {
					f := newDiscoveryObservationFixture(t, AttemptUpperWork, AllocationLimitsPrepared, true)
					h, m = f.h, f.d.state.manager
					run = func() error { return observeOne(t, f, method, context.Background()) }
				}
				before := discoveryTestInventoryBytes(t, m.path)
				originalRoot := m.root
				ioctl, closeFile := m.abi.ioctl, m.files.close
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
				if last == 0 {
					t.Fatal("baseline did not observe the original parent")
				}
				m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
					n, err := ioctl(fd, command, payload)
					if fd == int(h.parent.Fd()) && command == getProjectAttrs {
						current++
					}
					return n, err
				}
				var closedNamed *os.File
				m.files.close = func(file *os.File) error {
					err := closeFile(file)
					if current == last && file != originalRoot && file.Name() == m.path && !fired {
						fired, closedNamed = true, file
						return errors.Join(err, unix.EIO)
					}
					return err
				}
				err := run()
				m.abi.ioctl, m.files.close = ioctl, closeFile
				if !fired || !errors.Is(err, unix.EIO) {
					t.Fatalf("final named-root Close error lost: fired=%t err=%v", fired, err)
				}
				if _, err := closedNamed.Stat(); err == nil || closedNamed.Fd() != ^uintptr(0) {
					t.Fatalf("owned named-root descriptor was not closed: %v", err)
				}
				if m.root != originalRoot {
					t.Fatal("observation replaced the retained root descriptor")
				}
				for _, file := range append([]*os.File{originalRoot, h.parent}, h.leaves...) {
					if _, err := file.Stat(); err != nil {
						t.Fatalf("observation closed a retained or borrowed descriptor: %v", err)
					}
				}
				if !reflect.DeepEqual(before, discoveryTestInventoryBytes(t, m.path)) {
					t.Fatal("failed final pathname observation changed original control files")
				}
				if err := run(); err != nil {
					t.Fatalf("read-only Close failure consumed original observer authority: %v", err)
				}
			})
		}
	}
}
