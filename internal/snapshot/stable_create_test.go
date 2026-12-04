package snapshot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
)

// TestStableCreateLostRecordResponsesKeepOriginalGraph verifies complete durable
// writes followed by errors resume all six creation boundaries without replacing
// the original intent, parent or either writable inode.
func TestStableCreateLostRecordResponsesKeepOriginalGraph(t *testing.T) {
	for _, name := range []string{"intent.json", "parent.json", "owner.json", "upper.json", "work.json", "metadata.json"} {
		t.Run(name, func(t *testing.T) {
			s, chains, root := newTestSnapshotter(t)
			failed := false
			s.stableWriteFn = func(path string, value any) error {
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if filepath.Base(path) == name && !failed {
					failed = true
					return errors.New("lost successful write response")
				}
				return nil
			}
			if _, err := s.Prepare(context.Background(), "stable-record", testChainID, "attempt-record"); err == nil || !failed {
				t.Fatalf("injection was not reached: %v", err)
			}
			original, err := s.readStableControl(context.Background(), "stable-record")
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = s.validateStableCreation(context.Background(), original)
			if err != nil {
				t.Fatal(err)
			}
			r, err := NewFileSnapshotter(root, chains)
			if err != nil {
				t.Fatal(err)
			}
			result, err := r.Prepare(context.Background(), "stable-record", testChainID, "attempt-record")
			if err != nil {
				t.Fatal(err)
			}
			after, err := r.readStableControl(context.Background(), "stable-record")
			if err != nil {
				t.Fatal(err)
			}
			if original.Intent != after.Intent {
				t.Fatal("retry changed immutable creation intent")
			}
			for i, fresh := range original.Fresh {
				if fresh != nil && !reflect.DeepEqual(fresh, after.Fresh[i]) {
					t.Fatal("retry replaced recorded original inode")
				}
			}
			if result.SchemaVersion != 2 || result.RootAccess == nil {
				t.Fatal("private owner protocol changed public snapshot wire")
			}
		})
	}
}

// TestStableCreateUnrecordedInodesAreNeverAdopted checks unavoidable mkdir-to-
// journal gaps remain explicit errors through retry, discovery and cancellation.
func TestStableCreateUnrecordedInodesAreNeverAdopted(t *testing.T) {
	for _, name := range []string{"intent.json", "parent.json", "upper.json", "work.json"} {
		t.Run(name, func(t *testing.T) {
			s, chains, root := newTestSnapshotter(t)
			s.stableWriteFn = func(path string, value any) error {
				if filepath.Base(path) == name {
					return errors.New("before original record write")
				}
				return writeExclusiveJSON(path, value)
			}
			if _, err := s.Prepare(context.Background(), "unknown-birth", testChainID, "attempt-birth"); err == nil {
				t.Fatal("missing birth record accepted")
			}
			before := stableTestTree(t, root)
			r, err := NewFileSnapshotter(root, chains)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Prepare(context.Background(), "unknown-birth", testChainID, "attempt-birth"); err == nil {
				t.Fatal("unrecorded inode adopted on retry")
			}
			if _, err := r.Discover(context.Background()); err == nil {
				t.Fatal("unknown birth graph discovered as known")
			}
			if err := r.Cancel(context.Background(), "unknown-birth", testChainID, "attempt-birth", MountStateAbsent); err == nil {
				t.Fatal("unknown birth graph canceled without proof")
			}
			if !reflect.DeepEqual(before, stableTestTree(t, root)) {
				t.Fatal("unknown graph changed during failed recovery")
			}
		})
	}
}

// stableTestTree captures names, original Unix identities and private control
// bytes for ordinary failure tests; read-induced atime is deliberately excluded.
func stableTestTree(t *testing.T, root string) map[string]string {
	t.Helper()
	result := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		var data []byte
		if entry.IsDir() {
			id, err := directoryIdentity(path, ".")
			if err != nil {
				return err
			}
			data = []byte(fmt.Sprintf("%+v", id))
		} else {
			data, err = os.ReadFile(path)
			if err != nil {
				return err
			}
		}
		result[path] = fmt.Sprintf("%v:%s", info.Mode(), data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// TestStableCreateRenameResponseLostPublishesOnlyOriginalInodes covers rename
// taking effect before an error response and immutable-spec conflict on replay.
func TestStableCreateRenameResponseLostPublishesOnlyOriginalInodes(t *testing.T) {
	s, chains, root := newTestSnapshotter(t)
	s.publishFn = func(stage, published string) error {
		if err := publishNoReplace(stage, published); err != nil {
			return err
		}
		return errors.New("lost rename response")
	}
	if _, err := s.Prepare(context.Background(), "rename-lost", testChainID, "attempt-rename"); err == nil {
		t.Fatal("lost rename response accepted")
	}
	control, err := s.readStableControl(context.Background(), "rename-lost")
	if err != nil {
		t.Fatal(err)
	}
	before := stableTestTree(t, root)
	if _, err := s.Prepare(context.Background(), "rename-lost", testChainID, "different-attempt"); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed specification: %v", err)
	}
	if !reflect.DeepEqual(before, stableTestTree(t, root)) {
		t.Fatal("conflicting retry changed original graph")
	}
	r, err := NewFileSnapshotter(root, chains)
	if err != nil {
		t.Fatal(err)
	}
	result, err := r.Prepare(context.Background(), "rename-lost", testChainID, "attempt-rename")
	if err != nil {
		t.Fatal(err)
	}
	if result.UpperIdentity != control.Fresh[1].Directory || result.WorkIdentity != control.Fresh[2].Directory {
		t.Fatal("rename retry replaced original leaves")
	}
}

// TestStableCreatePreservesLegacyOwnerWire rejects even null new owner fields
// on v1/v2 while leaving the original valid checksum projection unchanged.
func TestStableCreatePreservesLegacyOwnerWire(t *testing.T) {
	for _, version := range []uint32{1, 2} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			s, _, _ := newTestSnapshotter(t)
			stage := createRecoverableStaging(t, s, "legacy-wire")
			owner, err := readOwner(stage)
			if err != nil {
				t.Fatal(err)
			}
			owner.SchemaVersion = version
			owner.Checksum, err = checksumOwner(owner)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(stage, "owner.json")); err != nil {
				t.Fatal(err)
			}
			if err := writeExclusiveJSON(filepath.Join(stage, "owner.json"), owner); err != nil {
				t.Fatal(err)
			}
			original, err := os.ReadFile(filepath.Join(stage, "owner.json"))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(original, []byte("creation_intent")) {
				t.Fatal("legacy wire gained new vocabulary")
			}
			altered := bytes.Replace(original, []byte("{\"schema_version\""), []byte("{\"creation_intent\":null,\"schema_version\""), 1)
			if err := os.WriteFile(filepath.Join(stage, "owner.json"), altered, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readOwner(stage); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("legacy null vocabulary: %v", err)
			}
		})
	}
}

// TestStableCreateCanceledPendingCannotRevive keeps the completed tombstone
// authoritative even after a new instance receives a stale original create retry.
func TestStableCreateCanceledPendingCannotRevive(t *testing.T) {
	s, chains, root := newTestSnapshotter(t)
	s.publishFn = func(string, string) error { return errors.New("stop before rename") }
	if _, err := s.Prepare(context.Background(), "canceled-key", testChainID, domain.AttemptID("attempt-canceled")); err == nil {
		t.Fatal("expected pending")
	}
	if err := s.Cancel(context.Background(), "canceled-key", testChainID, "attempt-canceled", MountStateAbsent); err != nil {
		t.Fatal(err)
	}
	r, err := NewFileSnapshotter(root, chains)
	if err != nil {
		t.Fatal(err)
	}
	before := stableTestTree(t, root)
	if _, err := r.Prepare(context.Background(), "canceled-key", testChainID, "attempt-canceled"); !errors.Is(err, ErrConflict) {
		t.Fatalf("retired creation returned %v", err)
	}
	if !reflect.DeepEqual(before, stableTestTree(t, root)) {
		t.Fatal("stale creation revived deleted key")
	}
}
