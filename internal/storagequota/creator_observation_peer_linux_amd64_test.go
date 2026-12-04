//go:build linux && amd64

package storagequota

import (
	"context"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// peerMutateAfterWorkRead injects one ordinary graph change at a selected work
// attribute readback; all filesystem and quota identities remain fixture-only.
func peerMutateAfterWorkRead(t *testing.T, h *directoryFixture, at int, mutate func()) *bool {
	t.Helper()
	fired := new(bool)
	calls := 0
	ioctl := h.m.abi.ioctl
	h.m.abi.ioctl = func(fd int, command uint32, data []byte) (uintptr, error) {
		result, err := ioctl(fd, command, data)
		var stat unix.Stat_t
		if err != nil || command != getProjectAttrs || unix.Fstat(fd, &stat) != nil || stat.Ino != h.binding.Leaves[1].Identity.Inode {
			return result, err
		}
		calls++
		if calls == at {
			*fired = true
			mutate()
		}
		return result, err
	}
	return fired
}

// TestCreatorObservationPeerFreshFinalWorkRead rejects fresh evidence when the
// second graph pass's work read changes the already-read original upper flags.
func TestCreatorObservationPeerFreshFinalWorkRead(t *testing.T) {
	for _, operation := range []string{"prefix", "limits-inspection"} {
		t.Run(operation, func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			fired := peerMutateAfterWorkRead(t, h, 4, func() {
				attrs := h.attrs[h.binding.Leaves[0].Identity.Inode]
				attrs.Flags ^= 0x20
				h.attrs[h.binding.Leaves[0].Identity.Inode] = attrs
			})
			forbidFreshEffects(t, h.m)
			if operation == "prefix" {
				got, err := h.m.ReadFreshPrefix(context.Background(), h.r, h.parent, h.leaves)
				if !*fired || err == nil || got != (FreshDirectoryPrefixObservation{}) {
					t.Fatalf("changed upper escaped final fresh read: fired=%t current_flags=%#x observation_flags=%#x err=%v", *fired, h.attrs[h.binding.Leaves[0].Identity.Inode].Flags, got.Leaves[0].Flags, err)
				}
			} else {
				got, err := h.m.InspectDirectoryPreparation(context.Background(), h.r, h.binding, h.parent, h.leaves)
				if !*fired || err == nil || got != "" {
					t.Fatalf("changed upper escaped limits inspection: fired=%t current_flags=%#x state=%q err=%v", *fired, h.attrs[h.binding.Leaves[0].Identity.Inode].Flags, got, err)
				}
			}
		})
	}
}

// TestCreatorObservationPeerBoundFinalWorkRead preserves a foreign named upper
// installed during the second pass instead of reporting the original bound graph.
func TestCreatorObservationPeerBoundFinalWorkRead(t *testing.T) {
	h := newDirectoryFixture(t, AttemptUpperWork)
	h.failSet = 2
	if _, err := h.prepare(); err == nil {
		t.Fatal("fixture did not stop at the original partial binding")
	}
	path := h.leaves[0].Name()
	fired := peerMutateAfterWorkRead(t, h, 2, func() {
		if err := os.Rename(path, path+"-original"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	})
	forbidFreshEffects(t, h.m)
	got, err := h.m.InspectDirectoryPreparation(context.Background(), h.r, h.binding, h.parent, h.leaves)
	if !*fired || err == nil || got != "" {
		t.Fatalf("foreign named upper escaped bound inspection: fired=%t state=%q err=%v", *fired, got, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("read-only inspection modified foreign upper: %v", err)
	}
}

// TestCreatorObservationPeerPreparedFinalWorkRead refuses a prepared checkpoint
// when the final label read clears the earlier upper's original project label.
func TestCreatorObservationPeerPreparedFinalWorkRead(t *testing.T) {
	h := newDirectoryFixture(t, AttemptUpperWork)
	if _, err := h.prepare(); err != nil {
		t.Fatal(err)
	}
	fired := peerMutateAfterWorkRead(t, h, 4, func() {
		h.attrs[h.binding.Leaves[0].Identity.Inode] = projectAttributes{Flags: h.binding.Leaves[0].InitialFlags}
	})
	forbidFreshEffects(t, h.m)
	got, err := h.m.InspectDirectoryPreparation(context.Background(), h.r, h.binding, h.parent, h.leaves)
	if !*fired || err == nil || got != "" {
		t.Fatalf("cleared upper label escaped prepared inspection: fired=%t state=%q err=%v", *fired, got, err)
	}
}
