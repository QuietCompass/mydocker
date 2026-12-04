//go:build linux && amd64

package storagequota

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestDirectoryPeerEachLabelRechecksNamedSet changes the second directory's
// name after the first fake SET, proving a stale borrowed inode is not labeled.
func TestDirectoryPeerEachLabelRechecksNamedSet(t *testing.T) {
	h := newDirectoryFixture(t, AttemptUpperWork)
	original := h.m.abi.ioctl
	changed := false
	h.m.abi.ioctl = func(fd int, cmd uint32, payload []byte) (uintptr, error) {
		result, err := original(fd, cmd, payload)
		if err == nil && cmd == 0x401c5820 && h.setAttempts == 1 && !changed {
			changed = true
			name := filepath.Join(h.parent.Name(), "work")
			if err := os.Rename(name, name+"-retained-original"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(name, 0700); err != nil {
				t.Fatal(err)
			}
		}
		return result, err
	}
	got, err := h.prepare()
	if !changed || err == nil || got != (DirectoryAuthority{}) || h.setAttempts != 1 {
		t.Fatalf("changed second name crossed label boundary: changed=%v sets=%d proof=%+v err=%v", changed, h.setAttempts, got, err)
	}
	if h.m.journal.Allocations[0].State != AllocationDirectoriesBound {
		t.Fatal("original graph was not retained")
	}
}

// TestDirectoryPeerFinalObservationRechecksHead changes the ledger after the
// last label readback; no successful current-authority proof may escape.
func TestDirectoryPeerFinalObservationRechecksHead(t *testing.T) {
	h := newDirectoryFixture(t, WorkspaceData)
	authority, err := h.prepare()
	if err != nil {
		t.Fatal(err)
	}
	original := h.m.abi.ioctl
	reads, changed := 0, false
	h.m.abi.ioctl = func(fd int, cmd uint32, payload []byte) (uintptr, error) {
		result, err := original(fd, cmd, payload)
		var st unix.Stat_t
		if err == nil && cmd == 0x801c581f {
			if err := unix.Fstat(fd, &st); err != nil {
				t.Fatal(err)
			}
			if st.Ino == h.binding.Leaves[0].Identity.Inode {
				reads++
				// Two complete sets and two exact-label reads precede return.
				if reads == 4 {
					changed = true
					if err := os.WriteFile(filepath.Join(h.f.path, journalName), []byte("{}\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		return result, err
	}
	got, err := h.m.InspectDirectories(context.Background(), authority, h.parent, h.leaves)
	if !changed || reads != 4 || err == nil || got != (LimitObservation{}) {
		t.Fatalf("changed ledger escaped final fence: changed=%v reads=%d proof=%+v err=%v", changed, reads, got, err)
	}
	if h.setAttempts != 1 {
		t.Fatal("inspection attempted label repair")
	}
}

// TestDirectoryPeerOwnedCloseErrorsFailBeforeBinding covers both temporary
// descriptor paths without closing any caller-owned directory reference.
func TestDirectoryPeerOwnedCloseErrorsFailBeforeBinding(t *testing.T) {
	for _, kind := range []string{"data", "quota-empty-directory"} {
		t.Run(kind, func(t *testing.T) {
			h := newDirectoryFixture(t, WorkspaceData)
			closeFile := h.m.files.close
			fired := false
			h.m.files.close = func(file *os.File) error {
				err := closeFile(file)
				if file.Name() == kind && !fired {
					fired = true
					return errors.Join(err, unix.EIO)
				}
				return err
			}
			got, err := h.prepare()
			if !fired || !errors.Is(err, unix.EIO) || got != (DirectoryAuthority{}) || h.setAttempts != 0 {
				t.Fatalf("owned Close error not fenced: fired=%v proof=%+v sets=%d err=%v", fired, got, h.setAttempts, err)
			}
			if h.m.journal.Allocations[0].State != AllocationLimitsPrepared {
				t.Fatal("close failure reached binding")
			}
			for _, f := range append([]*os.File{h.parent}, h.leaves...) {
				if _, err := f.Stat(); err != nil {
					t.Fatal("borrowed file closed", err)
				}
			}
		})
	}
}

// TestDirectoryPeerPartialBoundJournalPreventsSet leaves a real incomplete next
// file after injected short write, requiring Unknown on reopen with no label.
func TestDirectoryPeerPartialBoundJournalPreventsSet(t *testing.T) {
	h := newDirectoryFixture(t, WorkspaceData)
	write := h.m.files.write
	fired := false
	h.m.files.write = func(file *os.File, payload []byte) (int, error) {
		var next allocationJournal
		if err := json.Unmarshal(payload, &next); err != nil {
			t.Fatal(err)
		}
		if len(next.Allocations) == 1 && next.Allocations[0].State == AllocationDirectoriesBound {
			fired = true
			return write(file, payload[:len(payload)/2])
		}
		return write(file, payload)
	}
	got, err := h.prepare()
	if !fired || !errors.Is(err, ErrReopenRequired) || got != (DirectoryAuthority{}) || h.setAttempts != 0 {
		t.Fatalf("partial binding permitted SET: fired=%v proof=%+v sets=%d err=%v", fired, got, h.setAttempts, err)
	}
	nextPath := filepath.Join(h.f.path, nextJournalName)
	before, err := os.ReadFile(nextPath)
	if err != nil || len(before) == 0 {
		t.Fatal("partial next missing", err)
	}
	if err := h.m.Close(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := h.f.open(false); reopened != nil || !errors.Is(err, ErrUnknown) {
		t.Fatalf("partial next adopted: %v %v", reopened, err)
	}
	after, err := os.ReadFile(nextPath)
	if err != nil || string(before) != string(after) {
		t.Fatal("partial next repaired or removed", err)
	}
}
