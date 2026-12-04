package state

import (
	"bytes"
	"context"
	"fmt"
	"mydocker/internal/ownership"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// TestActorIOHistoricalEnvelopeRejectsNewVocabulary rejects a v3 actor field
// in either historical record before migration or the Store graph can use it.
func TestActorIOHistoricalEnvelopeRejectsNewVocabulary(t *testing.T) {
	for _, pair := range []bool{true, false} {
		p := testIORuntimeStatePayload(t)
		p.executorIdentityLeasesPresent = true
		p.ExecutorIdentityLeases = []ExecutorIdentityLease{}
		if pair {
			p.ContainerAttempts[0].IOIntent.Actor = &ownership.IOActorBinding{}
		} else {
			p.Operations[0].IOIntent.Actor = &ownership.IOActorBinding{}
		}
		if err := validateFileSchemaVocabulary(p, fileSchemaVersionV17); err == nil {
			t.Fatal("old file accepted actor I/O vocabulary")
		}
	}
}

// TestActorIOV17MigrationKeepsOriginalEvidence opens an actual v17 graph
// with its v2 I/O intent, quota policy, actor receipts and irreversible lease.
// The first open migrates the file envelope; the second must not write it.
func TestActorIOV17MigrationKeepsOriginalEvidence(t *testing.T) {
	p := executorStoragePayload(t)
	path := filepath.Join(secureStateTestDir(t), "state.json")
	old := writeSchemaEnvelopeForTest(t, path, p, fileSchemaVersionV17)
	expectedOp := p.Operations[0]
	expectedPair := p.ContainerAttempts[0]
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	err = store.View(context.Background(), func(reader Reader) error {
		op, err := reader.GetOperation(expectedOp.Operation.ID)
		if err != nil {
			return err
		}
		pair, err := reader.GetContainerAttempt(expectedPair.ContainerAttempt.Container.ID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(pair.IOIntent, expectedPair.IOIntent) || !reflect.DeepEqual(op.IOIntent, expectedOp.IOIntent) || op.IOIntent.SchemaVersion != 2 || op.IOIntent.Actor != nil || !reflect.DeepEqual(op.Receipts, expectedOp.Receipts) || !reflect.DeepEqual(op.Rollback, expectedOp.Rollback) || !reflect.DeepEqual(pair.ContainerAttempt.Container.Spec.Limits, expectedPair.ContainerAttempt.Container.Spec.Limits) || !reflect.DeepEqual(op.ExecutorBinding, expectedOp.ExecutorBinding) {
			return fmt.Errorf("historical actor graph changed during migration")
		}
		return nil
	})
	closeFileStoreForTest(t, store)
	if err != nil {
		t.Fatal(err)
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := decodeFileEnvelope(migrated)
	if err != nil || envelope.SchemaVersion != currentFileSchemaVersion || bytes.Equal(migrated, old) || !reflect.DeepEqual(envelope.Payload.ExecutorIdentityLeases, p.ExecutorIdentityLeases) {
		t.Fatalf("invalid migrated envelope or leases: %v", err)
	}
	store, err = NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	closeFileStoreForTest(t, store)
	again, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(migrated, again) {
		t.Fatal("current reopen rewrote migrated original", err)
	}
}

// TestActorIOV3SignedFileReopen verifies that v18 signs and reopens the full
// pre-effect record without granting an admission receipt. An identical v3
// candidate in a v17 envelope must fail before its original bytes change.
func TestActorIOV3SignedFileReopen(t *testing.T) {
	p := executorProfilePayload(t)
	op, pair := &p.Operations[0], &p.ContainerAttempts[0]
	i := op.IOIntent.Clone()
	i.SchemaVersion = 3
	i.RuntimeJoin = nil
	i.OverlayRoot = i.Root
	sample := strings.Repeat("a", 64)
	op.Receipts[10].Attributes["rootfs_evidence_sha256"] = i.RootfsPreparationSHA256
	var err error
	i.RootfsReceiptSHA256, err = ownership.OriginalReceiptDigest(op.Receipts[10])
	if err != nil {
		t.Fatal(err)
	}
	op.Rollback = executorProfileInverses(t, op.Receipts)
	actor := &ownership.IOActorBinding{Incarnation: op.Receipts[3].Attributes["actor_incarnation"], BirthSHA256: op.Receipts[3].Attributes["actor_birth_sha256"], SourceCheckpointSHA256: sample, RootMetadataSHA256: sample, ProjectionSHA256: sample}
	for _, r := range []struct {
		slot   int
		target *string
	}{{6, &actor.PinSHA256}, {7, &actor.SnapshotSHA256}, {8, &actor.OverlaySHA256}, {9, &actor.BundleSHA256}} {
		*r.target, err = ownership.OriginalReceiptDigest(op.Receipts[r.slot])
		if err != nil {
			t.Fatal(err)
		}
	}
	for pos := range i.Sources {
		if i.Sources[pos].Role == "runtime" {
			i.Sources[pos].Object = i.DNS.RuntimeDirectory
			actor.RuntimeUUID = i.Sources[pos].FilesystemUUID
			actor.RuntimeGeneration = i.Sources[pos].Generation
		}
	}
	for _, role := range []string{"executor", "spool"} {
		source := i.Sources[0]
		source.Role = role
		i.Sources = append(i.Sources, source)
	}
	sort.Slice(i.Sources, func(a, b int) bool { return i.Sources[a].Role < i.Sources[b].Role })
	i.Actor = actor
	op.IOIntent, pair.IOIntent = cloneIOIntent(&i), cloneIOIntent(&i)
	if err := validateOperationIOIntent(*op); err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint32{fileSchemaVersionV17, fileSchemaVersionV18, currentFileSchemaVersion} {
		path := filepath.Join(secureStateTestDir(t), "state.json")
		before := writeSchemaEnvelopeForTest(t, path, p, version)
		store, err := NewFileStore(path)
		if version == fileSchemaVersionV17 {
			if err == nil {
				closeFileStoreForTest(t, store)
				t.Fatal("v17 migrated unknown actor I/O into valid evidence")
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			err = store.View(context.Background(), func(reader Reader) error {
				got, err := reader.GetContainerAttempt(pair.ContainerAttempt.Container.ID)
				if err != nil {
					return err
				}
				create, err := reader.GetOperation(op.Operation.ID)
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(got.IOIntent, &i) || !reflect.DeepEqual(create.IOIntent, &i) || RequireIOAdmitted(got, create) == nil {
					return fmt.Errorf("current reopen altered pre-effect intent")
				}
				return nil
			})
			closeFileStoreForTest(t, store)
			if err != nil {
				t.Fatal(err)
			}
		}
		after, err := os.ReadFile(path)
		if err != nil || (bytes.Equal(before, after) != (version != fileSchemaVersionV18)) {
			t.Fatal("reopen replaced pre-effect evidence", version, err)
		}
	}
}
