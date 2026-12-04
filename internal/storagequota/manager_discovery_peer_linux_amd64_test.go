//go:build linux && amd64

package storagequota

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestManagerDiscoveryPeerFinalConfigurationCannotAuthorizePromotion changes
// one original slot during the last configuration read before promotion. The
// read callback finishes before rename starts, so a rejected inventory must
// never move a foreign next or overwrite a changed head before reporting error.
func TestManagerDiscoveryPeerFinalConfigurationCannotAuthorizePromotion(t *testing.T) {
	for _, slot := range []string{ownerMarkerName, journalName, nextJournalName} {
		t.Run(slot, func(t *testing.T) {
			f, source := discoveryTestPending(t)
			var events []string
			ops := discoveryTestEffects(&events)
			syncFile, rename := ops.sync, ops.rename
			nextSynced, armed, fired := false, false, false
			reads, renames := 0, 0
			ops.sync = func(file *os.File) error {
				err := syncFile(file)
				if file.Name() == nextJournalName {
					nextSynced = true
				} else if file.Name() == f.path && nextSynced {
					armed = true
				}
				return err
			}
			ops.rename = func(root *os.File, initial bool) error {
				renames++
				return rename(root, initial)
			}
			discovery, err := discoveryTestOpen(t, f, source, context.Background(), ops)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := discovery.Close(); err != nil {
					t.Error(err)
				}
			})
			m := discovery.state.manager
			ioctl := m.abi.ioctl
			path := filepath.Join(f.path, slot)
			raw := mustReadDiscoveryBytes(t, path)
			originalNext := mustReadDiscoveryBytes(t, filepath.Join(f.path, nextJournalName))
			m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
				result, err := ioctl(fd, command, payload)
				if err != nil || command != getProjectAttrs || !armed || fired {
					return result, err
				}
				reads++
				// Each full inventory check performs two complete configuration
				// brackets with two root attribute reads apiece. After next/root
				// sync, checks seven and eight precede the actual rename.
				if reads == 8 {
					fired = true
					if err := os.Rename(path, filepath.Join(t.TempDir(), "original-slot")); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, raw, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return result, err
			}
			rootFD := int(m.root.Fd())
			active, err := discovery.Activate(context.Background())
			if active != nil {
				if closeErr := active.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			}
			if !fired || err == nil || active != nil || renames != 0 {
				t.Fatalf("changed original reached promotion: fired=%t renames=%d manager=%v err=%v", fired, renames, active, err)
			}
			if !bytes.Equal(mustReadDiscoveryBytes(t, path), raw) || !bytes.Equal(mustReadDiscoveryBytes(t, filepath.Join(f.path, nextJournalName)), originalNext) {
				t.Fatal("failed activation moved or rewrote the changed original inventory")
			}
			if _, err := discovery.Activate(context.Background()); !errors.Is(err, ErrReopenRequired) {
				t.Fatalf("failed activation was reusable: %v", err)
			}
			if _, err := unix.FcntlInt(uintptr(rootFD), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
				t.Fatalf("failed activation retained its original root descriptor: %v", err)
			}
		})
	}
}
