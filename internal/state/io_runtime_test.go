package state

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/ownership"
)

// testIORuntimeStatePayload supplies separate synthetic mount originals for a
// v2 intent; this tests durable identity retention, never live kernel authority.
func testIORuntimeStatePayload(t *testing.T) filePayload {
	t.Helper()
	payload := testIOStatePayload(t)
	intent := payload.Operations[0].IOIntent.Clone()
	original := intent.DNS.RuntimeDirectory
	alias := original
	alias.MountID += 100
	alias.UniqueMountID += 1000
	intent.SchemaVersion = 2
	for index, source := range intent.Sources {
		if source.Role == "runtime" {
			intent.Sources[index].Object = alias
			intent.RuntimeJoin = &ownership.IORuntimeJoin{Original: original, HostAlias: alias, FilesystemUUID: source.FilesystemUUID, Generation: source.Generation}
		}
	}
	if err := intent.Validate(); err != nil {
		t.Fatal(err)
	}
	payload.Operations[0].IOIntent = cloneIOIntent(&intent)
	payload.ContainerAttempts[0].IOIntent = cloneIOIntent(&intent)
	return payload
}

// TestIORuntimeIntentFileReopen keeps the two independent runtime mount IDs
// and ext4 join exact in both records; reading or reopening cannot seal a gate.
func TestIORuntimeIntentFileReopen(t *testing.T) {
	payload := testIORuntimeStatePayload(t)
	path := filepath.Join(secureStateTestDir(t), "state.json")
	before := writeSchemaEnvelopeForTest(t, path, payload, currentFileSchemaVersion)
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileStoreForTest(t, store)
	if err := store.View(context.Background(), func(reader Reader) error {
		pair, err := reader.GetContainerAttempt(payload.ContainerAttempts[0].ContainerAttempt.Container.ID)
		if err != nil {
			return err
		}
		record, err := reader.GetOperation(payload.Operations[0].Operation.ID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(pair.IOIntent, payload.Operations[0].IOIntent) || !reflect.DeepEqual(record.IOIntent, pair.IOIntent) {
			t.Fatal("reopen changed the original runtime join")
		}
		if RequireIOAdmitted(pair, record) == nil {
			t.Fatal("intent-only reopen claimed sealed admission")
		}
		pair.IOIntent.RuntimeJoin.Original.Inode++
		record.IOIntent.RuntimeJoin.HostAlias.UniqueMountID++
		again, err := reader.GetOperation(record.Operation.ID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(again.IOIntent, payload.Operations[0].IOIntent) {
			t.Fatal("read returned shared runtime-join pointer")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("same-schema reopen rewrote durable bytes", err)
	}
}

// TestIORuntimeIntentVersionsCannotRepair rejects even semantically valid
// version replacement at the original CAS; v1 history never upgrades to v2.
func TestIORuntimeIntentVersionsCannotRepair(t *testing.T) {
	for _, version := range []uint32{1, 2} {
		t.Run(string(rune('0'+version)), func(t *testing.T) {
			old, newer := testIOStatePayload(t), testIORuntimeStatePayload(t)
			if version == 2 {
				old, newer = newer, old
			}
			path := filepath.Join(secureStateTestDir(t), "state.json")
			before := writeSchemaEnvelopeForTest(t, path, old, currentFileSchemaVersion)
			store, err := NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer closeFileStoreForTest(t, store)
			err = store.Update(context.Background(), func(tx Tx) error {
				record, err := tx.GetOperation(old.Operations[0].Operation.ID)
				if err != nil {
					return err
				}
				record.IOIntent = cloneIOIntent(newer.Operations[0].IOIntent)
				_, err = tx.PutOperation(record, record.Revision)
				return err
			})
			if !errors.Is(err, ErrInvalidRecord) {
				t.Fatal("runtime history replacement accepted", err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("rejected update rewrote original", err)
			}
		})
	}
}

// TestIORuntimeIntentBrokenJoinReopen refuses a checksum-valid snapshot whose
// separately retained host/original facts disagree and preserves the raw file.
func TestIORuntimeIntentBrokenJoinReopen(t *testing.T) {
	payload := testIORuntimeStatePayload(t)
	payload.Operations[0].IOIntent.RuntimeJoin.Original.UniqueMountID++
	payload.ContainerAttempts[0].IOIntent = cloneIOIntent(payload.Operations[0].IOIntent)
	path := filepath.Join(secureStateTestDir(t), "state.json")
	before := writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV16)
	store, err := NewFileStore(path)
	if err == nil {
		closeFileStoreForTest(t, store)
		t.Fatal("invalid runtime original reopened")
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil || !bytes.Equal(before, after) {
		t.Fatal("invalid join was repaired", readErr)
	}
}
