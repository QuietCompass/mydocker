package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
)

// stableRecoveryIntentFixture models a durable original intent before its first
// workload mkdir, without invoking privileged operations or supplying fake births.
func stableRecoveryIntentFixture(t *testing.T, snapshotter *FileSnapshotter, key string) *stableControl {
	t.Helper()
	directory := filepath.Join(snapshotter.intentRoot, snapshotDirectoryName(key))
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	identity, err := directoryIdentity(directory, ".")
	if err != nil {
		t.Fatal(err)
	}
	name, err := newStagingName(key)
	if err != nil {
		t.Fatal(err)
	}
	intent := snapshotCreateIntent{SchemaVersion: 1, Profile: stableCreationProfile, SnapshotKey: key, ParentChainID: testChainID, AttemptID: domain.AttemptID("attempt-stable-recovery"), StagingName: name, Control: identity}
	intent.Checksum, err = checksumJSON(intent)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeExclusiveJSON(filepath.Join(directory, "intent.json"), intent); err != nil {
		t.Fatal(err)
	}
	control, err := snapshotter.readStableControl(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return control
}

// stableRecoveryPendingFixture interrupts the real publication boundary after
// normal creation has durably written its exact original upper/work records.
func stableRecoveryPendingFixture(t *testing.T, snapshotter *FileSnapshotter, key string) *stableControl {
	t.Helper()
	publish := snapshotter.publishFn
	injected := errors.New("injected publication interruption")
	snapshotter.publishFn = func(string, string) error { return injected }
	_, err := snapshotter.Prepare(context.Background(), key, testChainID, domain.AttemptID("attempt-stable-recovery"))
	snapshotter.publishFn = publish
	if err == nil {
		t.Fatal("publication interruption returned success")
	}
	control, err := snapshotter.readStableControl(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return control
}

// TestStableRecoveryRetainsKnownCreationStages proves intent-only and complete
// unpublished creation are known, read-only observations and survive Recover
// while an independent v2 staging directory follows its old cleanup contract.
func TestStableRecoveryRetainsKnownCreationStages(t *testing.T) {
	for _, phase := range []string{"intent-only", "unpublished"} {
		t.Run(phase, func(t *testing.T) {
			s, _, root := newTestSnapshotter(t)
			var control *stableControl
			if phase == "intent-only" {
				control = stableRecoveryIntentFixture(t, s, "stable-pending")
			} else {
				control = stableRecoveryPendingFixture(t, s, "stable-pending")
			}
			legacy := createRecoverableStaging(t, s, "legacy-recovery")
			before := recoveryTree(t, root)
			synchronize := s.syncDirectoryFn
			s.syncDirectoryFn = func(string) error { t.Fatal("discovery attempted synchronization"); return nil }
			report, err := s.Discover(context.Background())
			if err != nil || report != (RecoverReport{}) {
				t.Fatalf("known pending discovery: %+v %v", report, err)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("discovery changed original pending graph")
			}
			s.syncDirectoryFn = synchronize
			report, err = s.Recover(context.Background())
			if err != nil || report.RemovedStaging != 1 || report.SkippedStaging != 0 || report.VerifiedSnapshots != 0 {
				t.Fatalf("known pending recovery: %+v %v", report, err)
			}
			if _, err := os.Lstat(legacy); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("legacy staging was not cleaned: %v", err)
			}
			after := recoveryTree(t, root)
			for path, value := range before {
				if path == legacy || filepath.Dir(path) == legacy {
					continue
				}
				if after[path] != value {
					t.Fatalf("retained original changed: %s", path)
				}
			}
			actual, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey)
			if err != nil || !reflect.DeepEqual(actual, control) {
				t.Fatalf("original intent changed: %v", err)
			}
		})
	}
}

// TestStableRecoveryRejectsUnknownControlsBeforeLegacyCleanup verifies complete
// .intents coverage, original-loss rejection and strict file bounds prevent all
// old-protocol deletions even when a recoverable legacy sibling is present.
func TestStableRecoveryRejectsUnknownControlsBeforeLegacyCleanup(t *testing.T) {
	for _, problem := range []string{"foreign-name", "empty-control", "lost-intent", "unknown-record", "overflow", "symlink-record", "orphan-stage", "orphan-published"} {
		t.Run(problem, func(t *testing.T) {
			s, _, root := newTestSnapshotter(t)
			createRecoverableStaging(t, s, "legacy-retain")
			control := stableRecoveryPendingFixture(t, s, "stable-broken")
			switch problem {
			case "foreign-name":
				if err := os.Mkdir(filepath.Join(s.intentRoot, "foreign"), 0o700); err != nil {
					t.Fatal(err)
				}
			case "empty-control":
				if err := os.Mkdir(filepath.Join(s.intentRoot, snapshotDirectoryName("empty")), 0o700); err != nil {
					t.Fatal(err)
				}
			case "lost-intent":
				if err := os.Remove(filepath.Join(control.Directory, "intent.json")); err != nil {
					t.Fatal(err)
				}
			case "unknown-record":
				if err := os.WriteFile(filepath.Join(control.Directory, "foreign"), []byte("retain"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "overflow":
				for _, name := range []string{"delete.json", "deleted.json", "seventh.json"} {
					if err := os.WriteFile(filepath.Join(control.Directory, name), []byte("retain"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			case "symlink-record":
				if err := os.Symlink(filepath.Join(control.Directory, "intent.json"), filepath.Join(control.Directory, "delete.json")); err != nil {
					t.Fatal(err)
				}
			case "orphan-stage":
				if err := os.Rename(control.Directory, filepath.Join(t.TempDir(), "retained-original")); err != nil {
					t.Fatal(err)
				}
			case "orphan-published":
				staging, published := s.stablePaths(control)
				if err := os.Rename(staging, published); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(control.Directory, filepath.Join(t.TempDir(), "retained-original")); err != nil {
					t.Fatal(err)
				}
			}
			before := recoveryTree(t, root)
			s.syncDirectoryFn = func(string) error { t.Fatal("unknown graph attempted synchronization"); return nil }
			for _, operation := range []func(context.Context) (RecoverReport, error){s.Discover, s.Recover} {
				report, err := operation(context.Background())
				if err == nil || report.RemovedStaging != 0 {
					t.Fatalf("accepted unknown control: %+v %v", report, err)
				}
				if !reflect.DeepEqual(before, recoveryTree(t, root)) {
					t.Fatal("unknown stable graph caused mutation")
				}
			}
		})
	}
}

// TestStableRecoveryControlDigestBindsRawBytesAndOriginalInode distinguishes
// byte-identical replacement from the original private metadata file identity.
func TestStableRecoveryControlDigestBindsRawBytesAndOriginalInode(t *testing.T) {
	s, _, _ := newTestSnapshotter(t)
	control := stableRecoveryIntentFixture(t, s, "stable-digest")
	before, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(control.Directory, "intent.json")
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, filepath.Join(t.TempDir(), "original-intent")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	after, err := stableRecoveryControlDigest(control.Directory)
	if err != nil || before == after {
		t.Fatalf("replacement has same digest: %v", err)
	}
	if err := os.WriteFile(path, append(payload, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := stableRecoveryControlDigest(control.Directory)
	if err != nil || changed == after {
		t.Fatalf("changed raw bytes have same digest: %v", err)
	}
}

// TestStableRecoveryRejectsChangedOriginalDuringValidation uses a deterministic
// chain callback to replace original intent bytes after initial observation;
// both recovery entry points must preserve every legacy and pending directory.
func TestStableRecoveryRejectsChangedOriginalDuringValidation(t *testing.T) {
	for _, operationName := range []string{"discover", "recover"} {
		t.Run(operationName, func(t *testing.T) {
			s, chains, _ := newTestSnapshotter(t)
			control := stableRecoveryPendingFixture(t, s, "stable-late-original")
			legacy := createRecoverableStaging(t, s, "legacy-retained")
			path := filepath.Join(control.Directory, "intent.json")
			payload, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			injected := false
			s.chains = &peerRecoveryChains{ChainStore: chains, hook: func() {
				injected = true
				if err := os.Rename(path, filepath.Join(t.TempDir(), "original-intent")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, payload, 0o600); err != nil {
					t.Fatal(err)
				}
			}}
			s.syncDirectoryFn = func(string) error { t.Fatal("changed graph attempted synchronization"); return nil }
			operation := s.Discover
			if operationName == "recover" {
				operation = s.Recover
			}
			report, err := operation(context.Background())
			if err == nil || !injected || report.RemovedStaging != 0 {
				t.Fatalf("late control replacement: %+v %v injected=%v", report, err, injected)
			}
			for _, retained := range []string{legacy, control.Directory, filepath.Join(s.stagingRoot, control.Intent.StagingName)} {
				if _, err := os.Lstat(retained); err != nil {
					t.Fatalf("original graph removed: %s: %v", retained, err)
				}
			}
		})
	}
}

// stableRecoveryDeletionFixture writes an exact original deletion record and
// simulates an already completed unlink prefix. Recovery itself must never
// advance these states or infer a new original from the remaining directory.
func stableRecoveryDeletionFixture(t *testing.T, snapshotter *FileSnapshotter, prefix int, terminal bool) *stableControl {
	t.Helper()
	published := prepareTestSnapshot(t, snapshotter)
	control, err := snapshotter.readStableControl(context.Background(), published.Key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Dir(published.UpperDir)
	owner, err := readOwner(path)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := readPrepared(path)
	if err != nil {
		t.Fatal(err)
	}
	record := snapshotDeletionRecord{SchemaVersion: 1, Intent: control.Intent, Fresh: control.Fresh, Location: "published", Owner: &owner, Prepared: &prepared}
	record.Checksum, err = checksumJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeExclusiveJSON(filepath.Join(control.Directory, "delete.json"), record); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"work", "upper", "metadata.json", "owner.json", "."}[:prefix] {
		if err := os.Remove(filepath.Join(path, name)); err != nil {
			t.Fatal(err)
		}
	}
	if terminal {
		deleted := snapshotDeletedRecord{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum, DeleteChecksum: record.Checksum}
		deleted.Checksum, err = checksumJSON(deleted)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeExclusiveJSON(filepath.Join(control.Directory, "deleted.json"), deleted); err != nil {
			t.Fatal(err)
		}
	}
	return control
}

// TestStableRecoveryRetainsEveryDeletionPrefix establishes that complete,
// partially removed and fully removed graphs remain known through their exact
// external originals; neither Discover nor Recover performs pending deletion.
func TestStableRecoveryRetainsEveryDeletionPrefix(t *testing.T) {
	for _, phase := range []struct {
		name     string
		prefix   int
		terminal bool
	}{
		{"intent", 0, false}, {"work-absent", 1, false}, {"upper-absent", 2, false},
		{"metadata-absent", 3, false}, {"owner-absent", 4, false}, {"parent-absent", 5, false}, {"terminal", 5, true},
	} {
		t.Run(phase.name, func(t *testing.T) {
			s, _, root := newTestSnapshotter(t)
			control := stableRecoveryDeletionFixture(t, s, phase.prefix, phase.terminal)
			before := recoveryTree(t, root)
			s.syncDirectoryFn = func(string) error { t.Fatal("discovery/recovery advanced stable deletion"); return nil }
			for _, operation := range []func(context.Context) (RecoverReport, error){s.Discover, s.Recover} {
				report, err := operation(context.Background())
				if err != nil || report != (RecoverReport{}) {
					t.Fatalf("known deletion graph: %+v %v", report, err)
				}
				if !reflect.DeepEqual(before, recoveryTree(t, root)) {
					t.Fatal("stable deletion graph changed")
				}
			}
			after, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey)
			if err != nil || !reflect.DeepEqual(after, control) {
				t.Fatalf("original deletion control changed: %v", err)
			}
			createRecoverableStaging(t, s, "legacy-beside-deletion")
			s.syncDirectoryFn = syncDirectory
			report, err := s.Recover(context.Background())
			if err != nil || report.RemovedStaging != 1 || report.SkippedStaging != 0 || report.VerifiedSnapshots != 0 {
				t.Fatalf("legacy cleanup beside known deletion: %+v %v", report, err)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("legacy cleanup advanced stable deletion")
			}
		})
	}
}

// TestStableRecoveryRejectsUnknownDeletionSuffix blocks unrelated legacy
// cleanup when an external deletion record is corrupt, an original remains out
// of order, or a terminal fence is contradicted by a reappearing original path.
func TestStableRecoveryRejectsUnknownDeletionSuffix(t *testing.T) {
	for _, problem := range []string{"missing-upper-with-work", "corrupt-delete", "orphan-terminal", "reappearing-parent", "foreign-child"} {
		t.Run(problem, func(t *testing.T) {
			s, _, root := newTestSnapshotter(t)
			prefix, terminal := 0, false
			if problem == "reappearing-parent" {
				prefix, terminal = 5, true
			}
			control := stableRecoveryDeletionFixture(t, s, prefix, terminal)
			_, published := s.stablePaths(control)
			switch problem {
			case "missing-upper-with-work":
				// Removing upper while earlier work remains is not a legal prefix.
				if err := os.Remove(filepath.Join(published, "upper")); err != nil {
					t.Fatal(err)
				}
			case "corrupt-delete":
				if err := os.WriteFile(filepath.Join(control.Directory, "delete.json"), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "orphan-terminal":
				if err := os.Remove(filepath.Join(control.Directory, "delete.json")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(control.Directory, "deleted.json"), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "reappearing-parent":
				if err := os.Mkdir(published, 0o700); err != nil {
					t.Fatal(err)
				}
			case "foreign-child":
				if err := os.WriteFile(filepath.Join(published, "foreign"), []byte("retain"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			createRecoverableStaging(t, s, "legacy-retain-on-delete-error")
			before := recoveryTree(t, root)
			s.syncDirectoryFn = func(string) error { t.Fatal("unknown deletion caused cleanup"); return nil }
			for _, operation := range []func(context.Context) (RecoverReport, error){s.Discover, s.Recover} {
				report, err := operation(context.Background())
				if err == nil || report.RemovedStaging != 0 {
					t.Fatalf("unknown deletion accepted: %+v %v", report, err)
				}
				if !reflect.DeepEqual(before, recoveryTree(t, root)) {
					t.Fatal("unknown deletion caused mutation")
				}
			}
		})
	}
}
