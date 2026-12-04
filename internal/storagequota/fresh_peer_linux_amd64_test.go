//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// freshPeerAfterWorkRead injects one graph change after the last leaf's selected
// fake GET. Each capture pass currently reads work once for facts and once for
// graph verification; no native quota or inode ioctl is used by this fixture.
func freshPeerAfterWorkRead(t *testing.T, h *directoryFixture, at int, mutate func()) *bool {
	t.Helper()
	original := h.m.abi.ioctl
	reads, fired := 0, false
	h.m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
		result, err := original(fd, command, payload)
		if err != nil || command != getProjectAttrs {
			return result, err
		}
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			t.Fatal(err)
		}
		if stat.Ino == h.binding.Leaves[1].Identity.Inode {
			reads++
			if reads == at {
				fired = true
				mutate()
			}
		}
		return result, err
	}
	return &fired
}

// freshPeerAssertRejected requires every failed capture to discard all facts,
// preserve the unbound reservation and leave the creator's borrowed FDs open.
func freshPeerAssertRejected(t *testing.T, h *directoryFixture, fired bool, result FreshDirectoryObservation, err error) {
	t.Helper()
	if !fired || err == nil || result != (FreshDirectoryObservation{}) {
		t.Fatalf("changed fresh graph escaped: fired=%v result=%+v err=%v", fired, result, err)
	}
	if h.setAttempts != 0 || h.m.journal.Allocations[0].State != AllocationLimitsPrepared {
		t.Fatal("failed capture advanced allocation or labeled a directory")
	}
	for _, file := range append([]*os.File{h.parent}, h.leaves...) {
		if _, err := file.Stat(); err != nil {
			t.Fatalf("capture closed caller-owned descriptor: %v", err)
		}
	}
}

// TestFreshPeerParentFlagsChangeAcrossGroup rejects a changed earlier parent's
// supported flags even when each separate attribute read remains admissible.
// The second-pass case changes flags before verification actually rereads them.
func TestFreshPeerParentFlagsChangeAcrossGroup(t *testing.T) {
	for _, at := range []int{1, 3} {
		t.Run(fmt.Sprintf("work-read-%d", at), func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			fired := freshPeerAfterWorkRead(t, h, at, func() {
				h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: 0x20}
			})
			forbidFreshEffects(t, h.m)
			result, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
			freshPeerAssertRejected(t, h, *fired, result, err)
		})
	}
}

// TestFreshPeerHeldGenerationChangesAcrossGroup ensures a later leaf read cannot
// silently replace an earlier held identity or the just-sampled work generation.
func TestFreshPeerHeldGenerationChangesAcrossGroup(t *testing.T) {
	for _, name := range []string{"parent", "upper", "work"} {
		t.Run(name, func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			inode := h.binding.Parent.Inode
			if name == "upper" {
				inode = h.binding.Leaves[0].Identity.Inode
			} else if name == "work" {
				inode = h.binding.Leaves[1].Identity.Inode
			}
			fired := freshPeerAfterWorkRead(t, h, 3, func() {
				h.identityAdjust = func(identity *directoryIdentity) {
					if identity.Inode == inode {
						identity.Generation++
					}
				}
			})
			forbidFreshEffects(t, h.m)
			result, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
			freshPeerAssertRejected(t, h, *fired, result, err)
		})
	}
}

// TestFreshPeerReplacedBorrowedFDRejectsDifferentInode replaces one numeric FD
// through an ordinary dup3 after its facts were sampled. Retaining Go references
// cannot make that raw substitution safe; complete identity checks must reject it.
func TestFreshPeerReplacedBorrowedFDRejectsDifferentInode(t *testing.T) {
	h := newDirectoryFixture(t, AttemptUpperWork)
	heldFD := int(h.leaves[0].Fd())
	backupFD, err := unix.Dup(heldFD)
	if err != nil {
		t.Fatal(err)
	}
	// Restore the original before the fixture closes its caller-owned files.
	t.Cleanup(func() {
		if err := errors.Join(unix.Dup3(backupFD, heldFD, unix.O_CLOEXEC), unix.Close(backupFD)); err != nil {
			t.Errorf("restore original borrowed descriptor: %v", err)
		}
	})
	path := filepath.Join(h.parent.Name(), "replacement-held-leaf")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	replacement, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := replacement.Close(); err != nil {
			t.Errorf("close replacement descriptor: %v", err)
		}
	})
	fired := freshPeerAfterWorkRead(t, h, 3, func() {
		if err := unix.Dup3(int(replacement.Fd()), heldFD, unix.O_CLOEXEC); err != nil {
			t.Fatal(err)
		}
	})
	forbidFreshEffects(t, h.m)
	result, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
	freshPeerAssertRejected(t, h, *fired, result, err)
	if directoryTestInode(t, h.leaves[0]) == h.binding.Leaves[0].Identity.Inode {
		t.Fatal("test did not replace the numeric borrowed descriptor")
	}
}

// TestFreshPeerNamedLeafReplacementKeepsOriginalBorrowedFD preserves the original
// held inode while replacing its fixed name with a different empty private leaf;
// an otherwise valid replacement must never become the creator's original facts.
func TestFreshPeerNamedLeafReplacementKeepsOriginalBorrowedFD(t *testing.T) {
	for _, name := range []string{"upper", "work"} {
		t.Run(name, func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			index := 0
			if name == "work" {
				index = 1
			}
			fired := freshPeerAfterWorkRead(t, h, 3, func() {
				path := filepath.Join(h.parent.Name(), name)
				if err := os.Rename(path, path+"-retained-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			})
			forbidFreshEffects(t, h.m)
			result, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
			freshPeerAssertRejected(t, h, *fired, result, err)
			if directoryTestInode(t, h.leaves[index]) != h.binding.Leaves[index].Identity.Inode {
				t.Fatal("test lost the original retained directory")
			}
		})
	}
}

// TestFreshPeerOwnedCloseErrorsEraseFacts covers owned named and independent
// enumeration FDs; Close errors must not publish observations or close originals.
func TestFreshPeerOwnedCloseErrorsEraseFacts(t *testing.T) {
	for _, name := range []string{"upper", "work", "quota-empty-directory"} {
		t.Run(name, func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			closeFile := h.m.files.close
			fired := false
			h.m.files.close = func(file *os.File) error {
				err := closeFile(file)
				if file.Name() == name && !fired {
					fired = true
					return errors.Join(err, unix.EIO)
				}
				return err
			}
			forbidFreshEffects(t, h.m)
			result, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
			freshPeerAssertRejected(t, h, fired, result, err)
			if !errors.Is(err, unix.EIO) {
				t.Fatalf("owned Close failure lost: %v", err)
			}
		})
	}
}

// TestFreshPeerFinalLedgerChangesRejectObservation changes persistent allocator
// authority after the final work read, exercising the final manager fence without
// requiring native quota or any destructive filesystem operation.
func TestFreshPeerFinalLedgerChangesRejectObservation(t *testing.T) {
	for _, name := range []string{journalName, nextJournalName, ownerMarkerName} {
		t.Run(name, func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			fired := freshPeerAfterWorkRead(t, h, 4, func() {
				if err := os.WriteFile(filepath.Join(h.f.path, name), []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			})
			forbidFreshEffects(t, h.m)
			result, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
			freshPeerAssertRejected(t, h, *fired, result, err)
			payload, readErr := os.ReadFile(filepath.Join(h.f.path, name))
			if readErr != nil || string(payload) != "{}\n" {
				t.Fatalf("capture repaired or removed conflicting ledger: %q %v", payload, readErr)
			}
		})
	}
}

// TestFreshPeerCancellationAfterFinalLeafRead requires cancellation discovered
// after the kernel supplies the last attributes to discard the complete result.
func TestFreshPeerCancellationAfterFinalLeafRead(t *testing.T) {
	h := newDirectoryFixture(t, AttemptUpperWork)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fired := freshPeerAfterWorkRead(t, h, 4, cancel)
	forbidFreshEffects(t, h.m)
	result, err := h.m.ReadFreshDirectories(ctx, h.r, h.parent, h.leaves)
	freshPeerAssertRejected(t, h, *fired, result, err)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("final cancellation was lost: %v", err)
	}
}

// TestFreshPeerPrepareRejectsChangedOriginalGraph applies the same later-pass
// parent-attribute race to initial binding; no durable binding or label may occur.
func TestFreshPeerPrepareRejectsChangedOriginalGraph(t *testing.T) {
	h := newDirectoryFixture(t, AttemptUpperWork)
	fired := freshPeerAfterWorkRead(t, h, 3, func() {
		h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: 0x20}
	})
	result, err := h.prepare()
	if !*fired || err == nil || result != (DirectoryAuthority{}) || h.setAttempts != 0 || h.m.journal.Allocations[0].State != AllocationLimitsPrepared {
		t.Fatalf("changed graph reached binding: fired=%v result=%+v sets=%d state=%s err=%v", *fired, result, h.setAttempts, h.m.journal.Allocations[0].State, err)
	}
}
