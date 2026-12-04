//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestManagerFreshOnlyInitializesOnce exercises the actual durable journal path
// over ordinary files; a later operator call cannot turn recovery into creation.
func TestManagerFreshOnlyInitializesOnce(t *testing.T) {
	f := newManagerFixture(t)
	m, err := f.openMode(true, true)
	if err != nil {
		t.Fatal(err)
	}
	original, err := m.ObserveOriginal(context.Background())
	if err != nil || original.Validate() != nil {
		t.Fatal(original, err)
	}
	values, err := m.List(context.Background())
	if err != nil || len(values) != 0 {
		t.Fatal(values, err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if next, err := f.openMode(true, true); err == nil || next != nil {
		t.Fatal("fresh initializer resumed old owner", err)
	}
	// The old recovery-capable API deliberately remains available to its callers.
	if _, err := f.open(true); err != nil {
		t.Fatal("existing initializer compatibility", err)
	}
}

// TestManagerFreshOnlyRejectsHistoryBeforeWrites includes valid old history,
// malformed files and unrelated data; all are rejected before a durable write.
func TestManagerFreshOnlyRejectsHistoryBeforeWrites(t *testing.T) {
	for _, state := range []string{"initialized", "owner", "head", "next", "snapshot", "symlink"} {
		t.Run(state, func(t *testing.T) {
			f := newManagerFixture(t)
			if state == "initialized" {
				m := f.initialize()
				if err := m.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				name := map[string]string{"owner": ownerMarkerName, "head": journalName, "next": nextJournalName, "snapshot": "snapshots", "symlink": ownerMarkerName}[state]
				var err error
				switch state {
				case "snapshot":
					err = os.Mkdir(filepath.Join(f.path, name), 0700)
				case "symlink":
					err = os.Symlink("missing", filepath.Join(f.path, name))
				default:
					err = os.WriteFile(filepath.Join(f.path, name), []byte("unknown original"), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			writes := 0
			originalWrite := f.files.write
			f.files.write = func(file *os.File, data []byte) (int, error) { writes++; return originalWrite(file, data) }
			if m, err := f.openMode(true, true); err == nil || m != nil || writes != 0 {
				t.Fatal("prior state initialized", m, err, writes)
			}
		})
	}
}

// TestManagerFreshOnlyPartialRemainsUnknown proves that failure after an owner
// write is permanent for this operator path and never triggers cleanup or repair.
func TestManagerFreshOnlyPartialRemainsUnknown(t *testing.T) {
	f := newManagerFixture(t)
	fault := errors.New("owner sync result lost")
	f.files.sync = func(*os.File) error { return fault }
	if m, err := f.openMode(true, true); !errors.Is(err, fault) || m != nil {
		t.Fatal(m, err)
	}
	if _, err := os.Stat(filepath.Join(f.path, ownerMarkerName)); err != nil {
		t.Fatal("lost original partial owner", err)
	}
	f.files = nativeJournalIO()
	writes := 0
	f.files.write = func(*os.File, []byte) (int, error) { writes++; return 0, errors.New("unexpected write") }
	if m, err := f.openMode(true, true); err == nil || m != nil || writes != 0 {
		t.Fatal("partial retry repaired history", m, err, writes)
	}
}

// TestManagerFreshOnlySharesOriginalLock ensures path aliases cannot bypass an
// already-held allocator lock; failed candidates do not consume the live owner.
func TestManagerFreshOnlySharesOriginalLock(t *testing.T) {
	f := newManagerFixture(t)
	m := f.initialize()
	if candidate, err := f.openMode(true, true); err == nil || candidate != nil {
		t.Fatal("exclusive root lock bypassed", err)
	}
	if err := m.verifyRoot(context.Background()); err != nil {
		t.Fatal("live owner damaged", err)
	}
}

// TestManagerFreshOnlyBindsPreflightRoot replaces the configured directory
// between preflight and initialization. Both eligible, empty roots remain empty,
// and the operator retains a usable original even after the manager refuses it.
func TestManagerFreshOnlyBindsPreflightRoot(t *testing.T) {
	f := newManagerFixture(t)
	base := t.TempDir()
	named := filepath.Join(base, "quota")
	moved := filepath.Join(base, "original")
	if err := os.Mkdir(named, 0700); err != nil {
		t.Fatal(err)
	}
	original, err := openQuotaRoot(named)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := original.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	if err := os.Rename(named, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(named, 0700); err != nil {
		t.Fatal(err)
	}
	originalInfo, err := original.Stat()
	if err != nil {
		t.Fatal(err)
	}
	// Model both directories as valid filesystem roots. The physical directory
	// behind each actual FD selects its own ext4 generation in the fake kernel.
	first := true
	read := func(file *os.File) (directoryIdentity, error) {
		info, err := file.Stat()
		if err != nil {
			return directoryIdentity{}, err
		}
		if first {
			f.kernel.fd = int(file.Fd())
			first = false
		}
		id := directoryIdentity{FilesystemUUID: strings.Repeat("12", 16), Inode: 2, Device: 3, MountID: 4, Generation: 7, UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Mode: unix.S_IFDIR | 0700}
		if !os.SameFile(info, originalInfo) {
			id.Generation++
		}
		return id, nil
	}
	readEpoch := func(*os.File) (quotaMountEpoch, error) {
		return quotaMountEpoch{BootID: "abcdef01-2345-6789-abcd-ef0123456789", Device: 3, MountID: 4, UniqueMountID: 400}, nil
	}
	ctx := context.Background()
	manager, err := openManagerModeWithOps(ctx, named, f.config, true, original, read, readEpoch, f.kernel.abi(), f.files)
	if manager != nil {
		t.Fatalf("opened substituted quota root: %v", manager.Close())
	}
	if !errors.Is(err, ErrUnknown) {
		t.Fatalf("want original identity mismatch, got %v", err)
	}
	for _, path := range []string{named, moved} {
		entries, err := os.ReadDir(path)
		if err != nil || len(entries) != 0 {
			t.Fatalf("quota metadata appeared at %s: %v, %v", path, entries, err)
		}
	}
	if _, err := original.Stat(); err != nil {
		t.Fatal("manager consumed borrowed preflight descriptor", err)
	}
}
