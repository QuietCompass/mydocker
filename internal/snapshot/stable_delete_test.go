package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
)

// stableDeletePendingFixture writes original creation records through the real
// private helpers and stops at a deterministic prepublication boundary. All
// filesystem effects are confined to ordinary test temporary directories.
func stableDeletePendingFixture(t *testing.T, step int) (*FileSnapshotter, *fakeChainStore, string, *stableControl) {
	t.Helper()
	s, chains, root := newTestSnapshotter(t)
	control, err := s.ensureStableIntent(context.Background(), "stable-delete", testChainID, "attempt-stable-delete")
	if err != nil {
		t.Fatal(err)
	}
	stage, _ := s.stablePaths(control)
	if step >= 1 {
		if err := s.createStableDirectory(context.Background(), control, 0, stage); err != nil {
			t.Fatal(err)
		}
	}
	if step >= 2 {
		owner, err := stableOwner(control)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.writeStableRecord(filepath.Join(stage, "owner.json"), owner); err != nil {
			t.Fatal(err)
		}
	}
	for index := 1; index <= 2; index++ {
		if step >= index+2 {
			if err := s.createStableDirectory(context.Background(), control, index, filepath.Join(stage, stableDirectoryName(index))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if step >= 5 {
		if err := os.Chmod(filepath.Join(stage, "upper"), 0o755); err != nil {
			t.Fatal(err)
		}
		metadata, err := stablePrepared(control)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.writeStableRecord(filepath.Join(stage, "metadata.json"), metadata); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.syncStableControl(control); err != nil {
		t.Fatal(err)
	}
	return s, chains, root, control
}

// stableDeleteOriginalBytes retains the actual external birth/control bytes so
// retries can prove the original incarnation was never removed or rewritten.
func stableDeleteOriginalBytes(t *testing.T, control *stableControl) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, name := range []string{"intent.json", "parent.json", "upper.json", "work.json"} {
		raw, err := os.ReadFile(filepath.Join(control.Directory, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		out[name] = raw
	}
	return out
}

// assertStableDeleteOriginalBytes verifies exact retained original records after
// a failure, successful cleanup and one independent snapshotter reopen.
func assertStableDeleteOriginalBytes(t *testing.T, control *stableControl, want map[string][]byte) {
	t.Helper()
	for name, raw := range want {
		got, err := os.ReadFile(filepath.Join(control.Directory, name))
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("original %s changed: %v", name, err)
		}
	}
}

// TestStableCancelAllPendingBoundaries consumes the original intent even before
// its parent exists, preserves external originals and permanently fences key reuse.
func TestStableCancelAllPendingBoundaries(t *testing.T) {
	for step := 0; step <= 5; step++ {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			s, chains, root, control := stableDeletePendingFixture(t, step)
			before := stableDeleteOriginalBytes(t, control)
			if _, err := s.Get(context.Background(), control.Intent.SnapshotKey); !errors.Is(err, ErrPending) {
				t.Fatalf("pending get: %v", err)
			}
			if err := s.Cancel(context.Background(), control.Intent.SnapshotKey, testOtherChainID, control.Intent.AttemptID, MountStateAbsent); !errors.Is(err, ErrConflict) {
				t.Fatal("different original spec canceled")
			}
			for _, state := range []MountState{MountStateMounted, MountStateUnknown} {
				if err := s.Cancel(context.Background(), control.Intent.SnapshotKey, testChainID, control.Intent.AttemptID, state); err == nil {
					t.Fatal("unproved absent mount canceled")
				}
			}
			if _, err := os.Lstat(filepath.Join(control.Directory, "delete.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed preconditions created deletion intent")
			}
			if err := s.Cancel(context.Background(), control.Intent.SnapshotKey, testChainID, control.Intent.AttemptID, MountStateAbsent); err != nil {
				t.Fatal(err)
			}
			for _, get := range []func(context.Context, string) (Snapshot, error){s.Get, s.GetForCleanup} {
				if _, err := get(context.Background(), control.Intent.SnapshotKey); !errors.Is(err, ErrNotFound) {
					t.Fatalf("terminal absence: %v", err)
				}
			}
			if _, err := s.Prepare(context.Background(), control.Intent.SnapshotKey, testChainID, control.Intent.AttemptID); !errors.Is(err, ErrConflict) {
				t.Fatalf("canceled key recreated: %v", err)
			}
			reopened, err := NewFileSnapshotter(root, chains)
			if err != nil {
				t.Fatal(err)
			}
			if err := reopened.Cancel(context.Background(), control.Intent.SnapshotKey, testChainID, control.Intent.AttemptID, MountStateAbsent); err != nil {
				t.Fatal(err)
			}
			assertStableDeleteOriginalBytes(t, control, before)
		})
	}
}

// TestStableDeletePublishedPartialRetryKeepsReceipt verifies every fixed unlink
// boundary and a payload failure preserve the original published projection for
// provider receipt comparison while ordinary Get remains pending until fenced.
func TestStableDeletePublishedPartialRetryKeepsReceipt(t *testing.T) {
	for _, fault := range []string{"payload", "work", "upper", "metadata.json", "owner.json", "parent"} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/after=%t", fault, after), func(t *testing.T) {
				s, chains, root := newTestSnapshotter(t)
				value := prepareTestSnapshot(t, s)
				control, err := s.readStableControl(context.Background(), value.Key)
				if err != nil {
					t.Fatal(err)
				}
				before := stableDeleteOriginalBytes(t, control)
				if err := os.WriteFile(filepath.Join(value.UpperDir, "payload"), []byte{0, 1, 2, 255}, 0o600); err != nil {
					t.Fatal(err)
				}
				outside := filepath.Join(t.TempDir(), "keep")
				if err := os.WriteFile(outside, []byte("not-owned"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, filepath.Join(value.UpperDir, "symlink")); err != nil {
					t.Fatal(err)
				}
				fired := false
				s.stableDeleteOps = &stableDeleteOps{unlink: func(fd int, name string, flags int) error {
					match := name == fault || (fault == "parent" && name == snapshotDirectoryName(value.Key))
					if match && !fired {
						fired = true
						if after {
							return errors.Join(unix.Unlinkat(fd, name, flags), unix.EIO)
						}
						return unix.EIO
					}
					return unix.Unlinkat(fd, name, flags)
				}}
				if err := s.Remove(context.Background(), value.Key, MountStateAbsent); err == nil || !fired {
					t.Fatalf("fault escaped fired=%t err=%v", fired, err)
				}
				if _, err := s.Get(context.Background(), value.Key); !errors.Is(err, ErrPending) {
					t.Fatalf("partial delete was absent/executable: %v", err)
				}
				original, err := s.GetForCleanup(context.Background(), value.Key)
				if err != nil || !reflect.DeepEqual(original, value) {
					t.Fatalf("original cleanup receipt changed: %+v %v", original, err)
				}
				reopened, err := NewFileSnapshotter(root, chains)
				if err != nil {
					t.Fatal(err)
				}
				if err := reopened.Remove(context.Background(), value.Key, MountStateAbsent); err != nil {
					t.Fatal(err)
				}
				if _, err := reopened.GetForCleanup(context.Background(), value.Key); !errors.Is(err, ErrNotFound) {
					t.Fatal("finished deletion is not absent")
				}
				if raw, err := os.ReadFile(outside); err != nil || string(raw) != "not-owned" {
					t.Fatal("cleanup followed workload symlink")
				}
				assertStableDeleteOriginalBytes(t, control, before)
			})
		}
	}
}

// TestStableDeleteUnknownBirthAndForeignEntries refuses every unrecorded mkdir,
// missing original leaf, replacement inode and unexpected control-tree entry.
func TestStableDeleteUnknownBirthAndForeignEntries(t *testing.T) {
	for _, kind := range []string{"parent-no-fresh", "upper-no-fresh", "work-no-fresh", "missing-upper", "replacement-work", "unknown-top", "symlink-parent", "pending-data"} {
		t.Run(kind, func(t *testing.T) {
			step := 5
			if kind == "parent-no-fresh" {
				step = 0
			}
			if kind == "upper-no-fresh" {
				step = 2
			}
			if kind == "work-no-fresh" {
				step = 3
			}
			s, _, _, control := stableDeletePendingFixture(t, step)
			stage, _ := s.stablePaths(control)
			switch kind {
			case "parent-no-fresh":
				if err := os.Mkdir(stage, 0o700); err != nil {
					t.Fatal(err)
				}
			case "upper-no-fresh":
				if err := os.Mkdir(filepath.Join(stage, "upper"), 0o700); err != nil {
					t.Fatal(err)
				}
			case "work-no-fresh":
				if err := os.Mkdir(filepath.Join(stage, "work"), 0o700); err != nil {
					t.Fatal(err)
				}
			case "missing-upper":
				if err := os.Remove(filepath.Join(stage, "upper")); err != nil {
					t.Fatal(err)
				}
			case "replacement-work":
				if err := os.Rename(filepath.Join(stage, "work"), filepath.Join(t.TempDir(), "original")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Join(stage, "work"), 0o700); err != nil {
					t.Fatal(err)
				}
			case "unknown-top":
				if err := os.WriteFile(filepath.Join(stage, "foreign"), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "symlink-parent":
				if err := os.Rename(stage, filepath.Join(t.TempDir(), "original")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(t.TempDir(), stage); err != nil {
					t.Fatal(err)
				}
			case "pending-data":
				if err := os.WriteFile(filepath.Join(stage, "upper", "payload"), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Cancel(context.Background(), control.Intent.SnapshotKey, testChainID, control.Intent.AttemptID, MountStateAbsent); err == nil {
				t.Fatal("unknown original tree removed")
			}
			if _, err := os.Lstat(filepath.Join(control.Directory, "delete.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unknown graph recorded deletion intent")
			}
		})
	}
}

// TestStableDeleteRecordFaults preserves complete records for exact retry and
// partial records as Unknown; immutable delete/deleted files are never repaired.
func TestStableDeleteRecordFaults(t *testing.T) {
	for _, recordName := range []string{"delete.json", "deleted.json"} {
		for _, partial := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/partial=%t", recordName, partial), func(t *testing.T) {
				s, chains, root := newTestSnapshotter(t)
				value := prepareTestSnapshot(t, s)
				control, err := s.readStableControl(context.Background(), value.Key)
				if err != nil {
					t.Fatal(err)
				}
				fired := false
				s.stableDeleteOps = &stableDeleteOps{write: func(path string, value any) error {
					if filepath.Base(path) == recordName && !fired {
						fired = true
						if partial {
							payload, err := json.Marshal(value)
							if err != nil {
								return err
							}
							return errors.Join(os.WriteFile(path, payload[:len(payload)/2], 0o600), unix.EIO)
						}
						return errors.Join(writeExclusiveJSON(path, value), unix.EIO)
					}
					return writeExclusiveJSON(path, value)
				}}
				if err := s.Remove(context.Background(), value.Key, MountStateAbsent); err == nil || !fired {
					t.Fatal("record fault escaped")
				}
				path := filepath.Join(control.Directory, recordName)
				before, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				reopened, err := NewFileSnapshotter(root, chains)
				if err != nil {
					t.Fatal(err)
				}
				err = reopened.Remove(context.Background(), value.Key, MountStateAbsent)
				if partial != (err != nil) {
					t.Fatalf("partial=%t retry=%v", partial, err)
				}
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("original failed record was rewritten")
				}
				if partial {
					if _, err := reopened.Get(context.Background(), value.Key); err == nil || errors.Is(err, ErrNotFound) {
						t.Fatal("partial record became published/absent")
					}
				}
			})
		}
	}
}

// TestStableDeleteDurabilityAndCloseFaults does not report completion after an
// uncertain record close or control/data-parent synchronization; exact reopen
// must retain the same original cleanup identity and finish without recreation.
func TestStableDeleteDurabilityAndCloseFaults(t *testing.T) {
	for _, fault := range []string{"delete-close", "deleted-close", "leaf-close", "data-sync", "terminal-sync"} {
		t.Run(fault, func(t *testing.T) {
			s, chains, root := newTestSnapshotter(t)
			value := prepareTestSnapshot(t, s)
			control, err := s.readStableControl(context.Background(), value.Key)
			if err != nil {
				t.Fatal(err)
			}
			fired := false
			baseSync := s.syncDirectoryFn
			s.syncDirectoryFn = func(path string) error {
				if !fired && ((fault == "data-sync" && path == filepath.Dir(value.UpperDir)) || (fault == "terminal-sync" && path == control.Directory && fileExistsForStableDeleteTest(filepath.Join(control.Directory, "deleted.json")))) {
					fired = true
					return unix.EIO
				}
				return baseSync(path)
			}
			s.stableDeleteOps = &stableDeleteOps{close: func(file *os.File) error {
				err := file.Close()
				name := filepath.Base(file.Name())
				if !fired && ((fault == "delete-close" && name == "delete.json") || (fault == "deleted-close" && name == "deleted.json") || (fault == "leaf-close" && name == "work")) {
					fired = true
					return errors.Join(err, unix.EIO)
				}
				return err
			}}
			if err := s.Remove(context.Background(), value.Key, MountStateAbsent); err == nil || !fired {
				t.Fatalf("fault did not fail: %t %v", fired, err)
			}
			reopened, err := NewFileSnapshotter(root, chains)
			if err != nil {
				t.Fatal(err)
			}
			if err := reopened.Remove(context.Background(), value.Key, MountStateAbsent); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestStableDeleteMetadataReaderCloseFailureKeepsOriginal proves that closing
// the readable verification FD is required before unlinking original metadata;
// a failed Close preserves the cleanup receipt and permits exact later retry.
func TestStableDeleteMetadataReaderCloseFailureKeepsOriginal(t *testing.T) {
	for _, name := range []string{"metadata.json", "owner.json"} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := newTestSnapshotter(t)
			value := prepareTestSnapshot(t, s)
			path := filepath.Join(filepath.Dir(value.UpperDir), name)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			fired := false
			s.stableDeleteOps = &stableDeleteOps{close: func(file *os.File) error {
				flags, flagErr := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
				closeErr := file.Close()
				if flagErr != nil {
					return errors.Join(flagErr, closeErr)
				}
				if !fired && file.Name() == name && flags&unix.O_PATH == 0 {
					fired = true
					return errors.Join(closeErr, unix.EIO)
				}
				return closeErr
			}}
			if err := s.Remove(context.Background(), value.Key, MountStateAbsent); !errors.Is(err, unix.EIO) || !fired {
				t.Fatalf("readable metadata Close did not stop unlink: fired=%t err=%v", fired, err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("original metadata changed after failed reader Close: %v", err)
			}
			cleanup, err := s.GetForCleanup(context.Background(), value.Key)
			if err != nil || !reflect.DeepEqual(value, cleanup) {
				t.Fatalf("original cleanup receipt changed: %v", err)
			}
			s.stableDeleteOps = nil
			if err := s.Remove(context.Background(), value.Key, MountStateAbsent); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// fileExistsForStableDeleteTest inspects only a temporary fixture marker to
// trigger an exact durable phase, without timing thresholds or background races.
func fileExistsForStableDeleteTest(path string) bool { _, err := os.Lstat(path); return err == nil }

// TestStableDeletedFenceRejectsReappearance preserves the permanent original
// key even when another directory is recreated at either old location.
func TestStableDeletedFenceRejectsReappearance(t *testing.T) {
	for _, location := range []string{"staging", "published"} {
		t.Run(location, func(t *testing.T) {
			s, _, _ := newTestSnapshotter(t)
			value := prepareTestSnapshot(t, s)
			control, err := s.readStableControl(context.Background(), value.Key)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Remove(context.Background(), value.Key, MountStateAbsent); err != nil {
				t.Fatal(err)
			}
			stage, pub := s.stablePaths(control)
			path := stage
			if location == "published" {
				path = pub
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Get(context.Background(), value.Key); err == nil || errors.Is(err, ErrNotFound) {
				t.Fatal("reappeared path treated as retired absence")
			}
			if err := s.Remove(context.Background(), value.Key, MountStateAbsent); err == nil {
				t.Fatal("retired proof removed foreign new directory")
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatal("foreign path changed")
			}
		})
	}
}

// TestStableCancelContextAndLegacyCompatibility preserves canceled-context
// no-effects behavior and explicit old published removal without upgrading wire.
func TestStableCancelContextAndLegacyCompatibility(t *testing.T) {
	s, _, _, control := stableDeletePendingFixture(t, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Cancel(ctx, control.Intent.SnapshotKey, testChainID, control.Intent.AttemptID, MountStateAbsent); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(control.Directory, "delete.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("canceled context wrote delete record")
	}
	if err := s.Cancel(context.Background(), "legacy-absent", testChainID, domain.AttemptID("legacy-attempt"), MountStateAbsent); err != nil {
		t.Fatal(err)
	}
}

// TestStableDeletionStrictRecordsAndOriginalGraph rejects independently re-signed
// foreign graphs and incomplete canonical fields without changing data or proof.
func TestStableDeletionStrictRecordsAndOriginalGraph(t *testing.T) {
	for _, kind := range []string{"missing-prepared", "null-owner", "wrong-intent", "wrong-fresh", "wrong-location", "schema", "duplicate", "missing-field", "terminal-without-delete", "wrong-terminal"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _ := newTestSnapshotter(t)
			value := prepareTestSnapshot(t, s)
			control, err := s.readStableControl(context.Background(), value.Key)
			if err != nil {
				t.Fatal(err)
			}
			s.stableDeleteOps = &stableDeleteOps{unlink: func(int, string, int) error { return unix.EIO }}
			if err := s.Remove(context.Background(), value.Key, MountStateAbsent); err == nil {
				t.Fatal("injected deletion did not stop")
			}
			s.stableDeleteOps = nil
			record, err := readSnapshotDeletion(control)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(control.Directory, "delete.json"))
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "missing-prepared":
				record.Prepared = nil
			case "null-owner":
				record.Owner = nil
			case "wrong-intent":
				record.Intent.AttemptID = "another-attempt"
			case "wrong-fresh":
				record.Fresh[1].InitialMode = 0o755
			case "wrong-location":
				record.Location = "staging"
			case "schema":
				record.SchemaVersion++
			case "duplicate":
				raw = bytes.Replace(raw, []byte(`"location":"published"`), []byte(`"location":"published","location":"published"`), 1)
			case "missing-field":
				raw = bytes.Replace(raw, []byte(`"location":"published",`), nil, 1)
			case "terminal-without-delete":
				if err := os.Remove(filepath.Join(control.Directory, "delete.json")); err != nil {
					t.Fatal(err)
				}
				if err := writeExclusiveJSON(filepath.Join(control.Directory, "deleted.json"), snapshotDeletedRecord{SchemaVersion: 1}); err != nil {
					t.Fatal(err)
				}
			case "wrong-terminal":
				terminal := snapshotDeletedRecord{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum, DeleteChecksum: "different-delete"}
				terminal.Checksum, err = checksumJSON(terminal)
				if err != nil {
					t.Fatal(err)
				}
				if err := writeExclusiveJSON(filepath.Join(control.Directory, "deleted.json"), terminal); err != nil {
					t.Fatal(err)
				}
			}
			if kind != "duplicate" && kind != "missing-field" && kind != "terminal-without-delete" && kind != "wrong-terminal" {
				record.Checksum = ""
				record.Checksum, err = checksumJSON(record)
				if err != nil {
					t.Fatal(err)
				}
				raw, err = json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				raw = append(raw, '\n')
			}
			if kind != "terminal-without-delete" {
				if err := os.WriteFile(filepath.Join(control.Directory, "delete.json"), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, get := range []func(context.Context, string) (Snapshot, error){s.Get, s.GetForCleanup} {
				if _, err := get(context.Background(), value.Key); err == nil || errors.Is(err, ErrNotFound) {
					t.Fatal("corrupt deletion record became usable/absent")
				}
			}
			if err := s.Remove(context.Background(), value.Key, MountStateAbsent); err == nil {
				t.Fatal("foreign deletion proof consumed")
			}
			for _, path := range []string{value.UpperDir, value.WorkDir} {
				if _, err := os.Stat(path); err != nil {
					t.Fatal("corrupt deletion changed original leaf")
				}
			}
		})
	}
}

// TestStableDeletionRejectsOutOfOrderMissingControls requires a legitimate fixed
// cleanup prefix; an owner or metadata hole cannot authorize remaining data loss.
func TestStableDeletionRejectsOutOfOrderMissingControls(t *testing.T) {
	for _, name := range []string{"upper", "metadata.json", "owner.json"} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := newTestSnapshotter(t)
			value := prepareTestSnapshot(t, s)
			s.stableDeleteOps = &stableDeleteOps{unlink: func(int, string, int) error { return unix.EIO }}
			if err := s.Remove(context.Background(), value.Key, MountStateAbsent); err == nil {
				t.Fatal("fault did not stop")
			}
			s.stableDeleteOps = nil
			if err := os.Remove(filepath.Join(filepath.Dir(value.UpperDir), name)); err != nil {
				t.Fatal(err)
			}
			if err := s.Remove(context.Background(), value.Key, MountStateAbsent); err == nil {
				t.Fatal("out-of-order disappearance adopted")
			}
			if _, err := os.Stat(value.WorkDir); err != nil {
				t.Fatal("original earlier work leaf removed")
			}
		})
	}
}

// TestStableCancelGlobalBarrierAndAfterIntentCancellation stops before effects
// on an unknown sibling, and preserves a durable original delete after context
// cancellation rather than starting a new incarnation on the next request.
func TestStableCancelGlobalBarrierAndAfterIntentCancellation(t *testing.T) {
	t.Run("unknown-sibling", func(t *testing.T) {
		s, _, _, control := stableDeletePendingFixture(t, 5)
		if err := os.Mkdir(filepath.Join(s.stagingRoot, "foreign"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := s.Cancel(context.Background(), control.Intent.SnapshotKey, testChainID, control.Intent.AttemptID, MountStateAbsent); err == nil {
			t.Fatal("unknown sibling did not block cancellation")
		}
		if _, err := os.Lstat(filepath.Join(control.Directory, "delete.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("global barrier failure wrote deletion intent")
		}
	})
	t.Run("cancel-after-intent", func(t *testing.T) {
		s, _, _, control := stableDeletePendingFixture(t, 5)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s.stableDeleteOps = &stableDeleteOps{write: func(path string, value any) error {
			err := writeExclusiveJSON(path, value)
			if filepath.Base(path) == "delete.json" {
				cancel()
			}
			return err
		}}
		if err := s.Cancel(ctx, control.Intent.SnapshotKey, testChainID, control.Intent.AttemptID, MountStateAbsent); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel error: %v", err)
		}
		if _, err := readSnapshotDeletion(control); err != nil {
			t.Fatal("original delete intent lost", err)
		}
		s.stableDeleteOps = nil
		if err := s.Cancel(context.Background(), control.Intent.SnapshotKey, testChainID, control.Intent.AttemptID, MountStateAbsent); err != nil {
			t.Fatal(err)
		}
	})
}

// TestStableCancelLegacyPublishedKeepsOriginalWire verifies the new cancellation
// entry can remove an exact historical published owner without creating intents.
func TestStableCancelLegacyPublishedKeepsOriginalWire(t *testing.T) {
	s, _, _ := newTestSnapshotter(t)
	legacy := prepareLegacySnapshotFixture(t, s)
	if err := s.Cancel(context.Background(), legacy.Key, testChainID, "wrong-attempt", MountStateAbsent); !errors.Is(err, ErrConflict) {
		t.Fatal("wrong legacy spec accepted")
	}
	if err := s.Cancel(context.Background(), legacy.Key, legacy.ParentChainID, legacy.AttemptID, MountStateAbsent); err != nil {
		t.Fatal(err)
	}
	if _, err := s.readStableControl(context.Background(), legacy.Key); !errors.Is(err, ErrNotFound) {
		t.Fatal("legacy cleanup gained new private schema")
	}
}

// TestStableDeleteScansBothLeavesBeforeUnlink constructs only ordinary nested
// directories; a bounded later upper scan fails before any earlier work unlink.
func TestStableDeleteScansBothLeavesBeforeUnlink(t *testing.T) {
	s, _, _ := newTestSnapshotter(t)
	value := prepareTestSnapshot(t, s)
	path := value.UpperDir
	for index := 0; index < 258; index++ {
		path = filepath.Join(path, "d")
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	unlinks := 0
	s.stableDeleteOps = &stableDeleteOps{unlink: func(fd int, name string, flags int) error { unlinks++; return unix.Unlinkat(fd, name, flags) }}
	if err := s.Remove(context.Background(), value.Key, MountStateAbsent); !errors.Is(err, ErrUsageLimit) || unlinks != 0 {
		t.Fatalf("later invalid upper deleted earlier work: unlinks=%d err=%v", unlinks, err)
	}
	if _, err := os.Stat(value.WorkDir); err != nil {
		t.Fatal("original work removed")
	}
}
