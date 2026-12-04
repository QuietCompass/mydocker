package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// snapshotOpenIdentities records original fixed roots so an existing-only open
// cannot hide replacement or repair behind a successful return value.
func snapshotOpenIdentities(t *testing.T, root string) map[string]os.FileInfo {
	t.Helper()
	identities := make(map[string]os.FileInfo)
	for _, relative := range []string{"", "snapshots", ".staging", ".intents"} {
		info, err := os.Lstat(filepath.Join(root, relative))
		if err != nil {
			t.Fatal(err)
		}
		identities[relative] = info
	}
	return identities
}

// TestOpenFileSnapshotterPreservesCompleteLayout verifies real existing roots
// are unchanged, opening invokes no effect seam, and no parent-chain callback is
// mistaken for the daemon's later complete discovery gate.
func TestOpenFileSnapshotterPreservesCompleteLayout(t *testing.T) {
	_, chains, root := newTestSnapshotter(t)
	original := snapshotOpenIdentities(t, root)
	syncs, publications := 0, 0
	opened, err := constructFileSnapshotter(root, chains, func(string) error {
		syncs++
		return errors.New("unexpected opening Sync")
	}, func(string, string) error {
		publications++
		return errors.New("unexpected opening publication")
	}, false)
	if err != nil || opened == nil {
		t.Fatalf("open complete existing layout: opened=%v err=%v", opened, err)
	}
	if syncs != 0 || publications != 0 {
		t.Errorf("opening invoked effects: Sync=%d publish=%d", syncs, publications)
	}
	for relative, current := range snapshotOpenIdentities(t, root) {
		if !os.SameFile(original[relative], current) || original[relative].Mode() != current.Mode() {
			t.Errorf("opening changed original directory %q", relative)
		}
	}
	if verify, get := chains.calls(); verify != 0 || get != 0 {
		t.Errorf("opening performed unrelated chain observation: Verify=%d Get=%d", verify, get)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestOpenFileSnapshotterRejectsIncompleteOrUnsafeLayout checks every fixed
// directory and root independently; missing entries, wrong types, modes and
// symlinks remain exactly as found and are never repaired or synchronized.
func TestOpenFileSnapshotterRejectsIncompleteOrUnsafeLayout(t *testing.T) {
	for _, relative := range []string{"", "snapshots", ".staging", ".intents"} {
		name := relative
		if name == "" {
			name = "root"
		}
		for _, fault := range []string{"missing", "file", "mode", "symlink"} {
			t.Run(name+"/"+fault, func(t *testing.T) {
				_, chains, root := newTestSnapshotter(t)
				path := filepath.Join(root, relative)
				if fault == "mode" {
					if err := os.Chmod(path, 0o755); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.Rename(path, path+".original"); err != nil {
						t.Fatal(err)
					}
					if relative == "" {
						t.Cleanup(func() { _ = os.RemoveAll(path + ".original") })
					}
					switch fault {
					case "file":
						if err := os.WriteFile(path, []byte("foreign original bytes"), 0o600); err != nil {
							t.Fatal(err)
						}
					case "symlink":
						if err := os.Symlink(path+".original", path); err != nil {
							t.Fatal(err)
						}
					}
				}
				before, beforeErr := os.Lstat(path)
				effects := 0
				opened, err := constructFileSnapshotter(root, chains, func(string) error { effects++; return nil }, func(string, string) error { effects++; return nil }, false)
				if err == nil || opened != nil || effects != 0 {
					t.Errorf("unsafe original admitted or modified: opened=%v effects=%d err=%v", opened, effects, err)
				}
				after, afterErr := os.Lstat(path)
				if errors.Is(beforeErr, os.ErrNotExist) {
					if !errors.Is(afterErr, os.ErrNotExist) {
						t.Errorf("missing original was repaired: %v", afterErr)
					}
				} else if beforeErr != nil || afterErr != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Errorf("invalid original changed: before=%v after=%v", beforeErr, afterErr)
				}
				if fault == "file" {
					payload, err := os.ReadFile(path)
					if err != nil || string(payload) != "foreign original bytes" {
						t.Errorf("foreign file changed: bytes=%q err=%v", payload, err)
					}
				}
			})
		}
	}
}

// TestOpenFileSnapshotterHonorsQuotaExclusiveGate confirms the existing-only
// ordinary SH open fails under a real quota EX owner without consuming its gate.
func TestOpenFileSnapshotterHonorsQuotaExclusiveGate(t *testing.T) {
	fixture := newQuotaCreatorFixture(t)
	root := filepath.Dir(fixture.snapshotter.intentRoot)
	opened, err := OpenFileSnapshotter(root, fixture.snapshotter.chains)
	if err == nil || opened != nil {
		t.Fatalf("ordinary open bypassed quota EX gate: opened=%v err=%v", opened, err)
	}
	if err := fixture.snapshotter.verifyQuotaGate(); err != nil {
		t.Errorf("rejected ordinary open consumed quota creator: %v", err)
	}
	if err := fixture.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	opened, err = OpenFileSnapshotter(root, fixture.snapshotter.chains)
	if err != nil {
		t.Fatal(err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestOpenFileSnapshotterRetainsOrdinaryLifecycle verifies the public opener
// returns a normal legacy snapshotter after startup's external gate, including
// Prepare, immutable Get, replay and idempotent Close without a retained lock.
func TestOpenFileSnapshotterRetainsOrdinaryLifecycle(t *testing.T) {
	_, chains, root := newTestSnapshotter(t)
	opened, err := OpenFileSnapshotter(root, chains)
	if err != nil {
		t.Fatal(err)
	}
	prepared := prepareTestSnapshot(t, opened)
	observed, err := opened.Get(context.Background(), prepared.Key)
	if err != nil || observed.Key != prepared.Key || observed.UpperIdentity != prepared.UpperIdentity || observed.WorkIdentity != prepared.WorkIdentity {
		t.Fatalf("opened lifecycle lost prepared identity: got=%+v err=%v", observed, err)
	}
	replayed := prepareTestSnapshot(t, opened)
	if replayed.UpperIdentity != prepared.UpperIdentity || replayed.WorkIdentity != prepared.WorkIdentity {
		t.Error("opened Prepare replay replaced original data directories")
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	gate, err := openQuotaCreatorGate(root)
	if err != nil {
		t.Fatalf("ordinary calls retained an unexpected SH lock: %v", err)
	}
	if err := gate.close(); err != nil {
		t.Fatal(err)
	}
}
