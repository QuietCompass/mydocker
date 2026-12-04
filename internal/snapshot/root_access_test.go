package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
)

// prepareLegacySnapshotFixture constructs the exact historical publication shape directly, without invoking or modifying the fresh-v2 writer.
func prepareLegacySnapshotFixture(t *testing.T, snapshotter *FileSnapshotter) Snapshot {
	t.Helper()
	const key = "legacy-snapshot"
	directory := filepath.Join(snapshotter.snapshotsRoot, snapshotDirectoryName(key))
	for _, path := range []string{directory, filepath.Join(directory, "upper"), filepath.Join(directory, "work")} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	parent, err := directoryIdentity(directory, ".")
	if err != nil {
		t.Fatal(err)
	}
	upper, err := directoryIdentity(filepath.Join(directory, "upper"), "upper")
	if err != nil {
		t.Fatal(err)
	}
	work, err := directoryIdentity(filepath.Join(directory, "work"), "work")
	if err != nil {
		t.Fatal(err)
	}
	staging, err := newStagingName(key)
	if err != nil {
		t.Fatal(err)
	}
	owner := ownerMetadata{SchemaVersion: 1, SnapshotKey: key, ParentChainID: testChainID, AttemptID: "legacy-attempt", StagingName: staging, Directory: parent}
	if err := writeOwner(directory, owner); err != nil {
		t.Fatal(err)
	}
	metadata := snapshotMetadata{SchemaVersion: 1, SnapshotKey: key, ParentChainID: testChainID, AttemptID: owner.AttemptID, State: StatePrepared, Upper: upper, Work: work}
	if err := writePrepared(directory, metadata); err != nil {
		t.Fatal(err)
	}
	value, err := snapshotter.Get(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// TestLegacySnapshotReopenReplayAndRemovalPreserveBytes proves v1 remains private and byte-identical through reads, duplicate Prepare, recovery and explicit absent-mount cleanup.
func TestLegacySnapshotReopenReplayAndRemovalPreserveBytes(t *testing.T) {
	snapshotter, chains, root := newTestSnapshotter(t)
	value := prepareLegacySnapshotFixture(t, snapshotter)
	directory := filepath.Dir(value.UpperDir)
	before := make(map[string]string)
	for _, name := range []string{"owner.json", "metadata.json"} {
		payload, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			t.Fatal(err)
		}
		before[name] = string(payload)
	}
	reopened, err := NewFileSnapshotter(root, chains)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := reopened.Prepare(context.Background(), value.Key, value.ParentChainID, value.AttemptID)
	if err != nil || !reflect.DeepEqual(replay, value) || replay.RootAccess != nil || replay.SchemaVersion != 1 {
		t.Fatalf("legacy replay=%+v %v", replay, err)
	}
	spec, err := reopened.Mounts(context.Background(), value.Key)
	if err != nil || spec.RootAccess != nil {
		t.Fatalf("legacy mount=%+v %v", spec, err)
	}
	if _, err := reopened.Usage(context.Background(), value.Key); err != nil {
		t.Fatal(err)
	}
	if report, err := reopened.Recover(context.Background()); err != nil || report.VerifiedSnapshots != 1 {
		t.Fatalf("legacy recovery=%+v %v", report, err)
	}
	for name, expected := range before {
		payload, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil || string(payload) != expected {
			t.Fatalf("legacy %s rewritten: %s %v", name, payload, err)
		}
	}
	for _, path := range []string{directory, value.UpperDir, value.WorkDir} {
		if err := validateOwnedDirectory(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := reopened.Remove(context.Background(), value.Key, MountStateMounted); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if err := reopened.Remove(context.Background(), value.Key, MountStateAbsent); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Remove(context.Background(), value.Key, MountStateAbsent); err != nil {
		t.Fatal(err)
	}
}

// TestSnapshotV1EvidenceWireHasNoAccessExtension pins the original value serialization used by ownership receipt evidence.
func TestSnapshotV1EvidenceWireHasNoAccessExtension(t *testing.T) {
	value := Snapshot{SchemaVersion: 1, Key: "key", ParentChainID: "parent", AttemptID: domain.AttemptID("attempt"), State: StatePrepared, UpperDir: "/private/upper", WorkDir: "/private/work", UpperIdentity: DirectoryIdentity{Name: "upper", Device: 1, Inode: 2}, WorkIdentity: DirectoryIdentity{Name: "work", Device: 1, Inode: 3}}
	payload, err := json.Marshal(value)
	const expected = `{"SchemaVersion":1,"Key":"key","ParentChainID":"parent","AttemptID":"attempt","State":"prepared","UpperDir":"/private/upper","WorkDir":"/private/work","UpperIdentity":{"name":"upper","device":1,"inode":2},"WorkIdentity":{"name":"work","device":1,"inode":3}}`
	if err != nil || string(payload) != expected {
		t.Fatalf("legacy evidence=%s %v", payload, err)
	}
	metadata := snapshotMetadata{SchemaVersion: 1, SnapshotKey: "key", ParentChainID: "parent", AttemptID: "attempt", State: StatePrepared, Upper: value.UpperIdentity, Work: value.WorkIdentity}
	digest, err := checksumSnapshot(metadata)
	if err != nil || digest != "87f7848befc33d2d06ce4fd8901da39a0cbc9d642399ec98e03f7dda562c95a2" {
		t.Fatalf("legacy checksum changed: %s %v", digest, err)
	}
}

// TestSnapshotV2BindsFixedModesAndIsolatesReturnedProof verifies reopen/replay keeps the same inode proof while caller mutation cannot affect the next observation.
func TestSnapshotV2BindsFixedModesAndIsolatesReturnedProof(t *testing.T) {
	snapshotter, chains, root := newTestSnapshotter(t)
	value := prepareTestSnapshot(t, snapshotter)
	if value.SchemaVersion != 2 || value.RootAccess == nil || value.RootAccess.Validate() != nil {
		t.Fatalf("missing fresh authority: %+v", value)
	}
	for path, mode := range map[string]os.FileMode{filepath.Dir(value.UpperDir): 0o700, value.UpperDir: 0o755, value.WorkDir: 0o700} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("%s mode=%v %v", path, info, err)
		}
	}
	reopened, err := NewFileSnapshotter(root, chains)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := reopened.Prepare(context.Background(), value.Key, value.ParentChainID, value.AttemptID)
	if err != nil || !reflect.DeepEqual(value, replay) {
		t.Fatalf("v2 replay=%+v %v", replay, err)
	}
	spec, err := reopened.Mounts(context.Background(), value.Key)
	if err != nil {
		t.Fatal(err)
	}
	if spec.RootAccess == nil || *spec.RootAccess != *value.RootAccess || spec.RootAccess == value.RootAccess {
		t.Fatal("mount source lost or aliased proof")
	}
	spec.RootAccess.Upper.Inode++
	replay.RootAccess.Profile = "foreign"
	again, err := reopened.Get(context.Background(), value.Key)
	if err != nil || !reflect.DeepEqual(again, value) {
		t.Fatalf("caller changed retained proof: %+v %v", again, err)
	}
	if err := reopened.Remove(context.Background(), value.Key, MountStateAbsent); err != nil {
		t.Fatal(err)
	}
}

// TestSnapshotV2RejectsReplacementAndPolicyDrift keeps unknown sources untouched, including a same-mode replacement and a mixed owner/prepared schema.
func TestSnapshotV2RejectsReplacementAndPolicyDrift(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, Snapshot){
		"parent mode": func(t *testing.T, value Snapshot) {
			if err := os.Chmod(filepath.Dir(value.UpperDir), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"upper mode": func(t *testing.T, value Snapshot) {
			if err := os.Chmod(value.UpperDir, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"work mode": func(t *testing.T, value Snapshot) {
			if err := os.Chmod(value.WorkDir, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"same-mode replacement": func(t *testing.T, value Snapshot) {
			if err := os.Rename(value.UpperDir, filepath.Join(t.TempDir(), "saved")); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(value.UpperDir, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"owner schema": func(t *testing.T, value Snapshot) {
			directory := filepath.Dir(value.UpperDir)
			owner, err := readOwner(directory)
			if err != nil {
				t.Fatal(err)
			}
			owner.SchemaVersion = 1
			if err := os.Remove(filepath.Join(directory, "owner.json")); err != nil {
				t.Fatal(err)
			}
			if err := writeOwner(directory, owner); err != nil {
				t.Fatal(err)
			}
		},
		"resigned profile": func(t *testing.T, value Snapshot) {
			directory := filepath.Dir(value.UpperDir)
			metadata, err := readPrepared(directory)
			if err != nil {
				t.Fatal(err)
			}
			metadata.RootAccess.Profile = "foreign"
			if err := os.Remove(filepath.Join(directory, "metadata.json")); err != nil {
				t.Fatal(err)
			}
			if err := writePrepared(directory, metadata); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			snapshotter, _, _ := newTestSnapshotter(t)
			value := prepareTestSnapshot(t, snapshotter)
			mutate(t, value)
			if _, err := snapshotter.Get(context.Background(), value.Key); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Get=%v", err)
			}
			if err := snapshotter.Remove(context.Background(), value.Key, MountStateAbsent); err == nil {
				t.Fatal("removed unproven snapshot")
			}
			if _, err := os.Lstat(value.UpperDir); err != nil {
				t.Fatalf("unknown upper removed: %v", err)
			}
		})
	}
}

// TestSnapshotRawVersionVocabularyRejectsNullAndMissingProof rejects null under v1 even when omission would reproduce the original valid checksum.
func TestSnapshotRawVersionVocabularyRejectsNullAndMissingProof(t *testing.T) {
	for _, version := range []uint32{1, 2} {
		snapshotter, _, _ := newTestSnapshotter(t)
		var value Snapshot
		if version == 1 {
			value = prepareLegacySnapshotFixture(t, snapshotter)
		} else {
			value = prepareTestSnapshot(t, snapshotter)
		}
		path := filepath.Join(filepath.Dir(value.UpperDir), "metadata.json")
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var document map[string]json.RawMessage
		if err := json.Unmarshal(original, &document); err != nil {
			t.Fatal(err)
		}
		for _, raw := range []json.RawMessage{nil, []byte("null"), []byte(`{"profile":"traversable-root-v1"}`)} {
			if version == 1 && raw == nil {
				continue
			}
			if raw == nil {
				delete(document, "root_access")
			} else {
				document["root_access"] = raw
			}
			payload, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := snapshotter.Get(context.Background(), value.Key); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("version %d accepted %s: %v", version, raw, err)
			}
		}
	}
}

// TestSnapshotV2RecoveryAcceptsOnlyOwnedPrepublicationModes handles a crash before upper chmod without weakening published mode checks.
func TestSnapshotV2RecoveryAcceptsOnlyOwnedPrepublicationModes(t *testing.T) {
	for _, mode := range []os.FileMode{0o700, 0o755, 0o777} {
		snapshotter, _, _ := newTestSnapshotter(t)
		directory := createRecoverableStaging(t, snapshotter, "partial-v2")
		if err := os.Mkdir(filepath.Join(directory, "upper"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(directory, "upper"), mode); err != nil {
			t.Fatal(err)
		}
		report, err := snapshotter.Recover(context.Background())
		if mode == 0o777 {
			if !errors.Is(err, ErrUnsafeStaging) || report.SkippedStaging != 1 {
				t.Fatalf("unsafe staging=%+v %v", report, err)
			}
		} else if err != nil || report.RemovedStaging != 1 {
			t.Fatalf("recoverable mode %o: %+v %v", mode, report, err)
		}
	}
}
