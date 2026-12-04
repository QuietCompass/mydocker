//go:build linux && amd64

package slim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/state"
	"mydocker/internal/storagequota"
)

// TestStorageActorRecoveryJournalRequiresOnlyOriginalBirthAndConfig exercises
// an actual temporary journal, including an extra, otherwise valid scoped record.
func TestStorageActorRecoveryJournalRequiresOnlyOriginalBirthAndConfig(t *testing.T) {
	_, j, ref := storageActorJournalFixture(t)
	ctx := context.Background()
	config := storageActorOperatorFixture()
	if _, _, err := j.freshRecoveryRecords(ctx, config); err == nil {
		t.Fatal("missing configuration accepted")
	}
	if err := j.append(ctx, nil, "actor-configuration", config); err != nil {
		t.Fatal(err)
	}
	first, last, err := j.freshRecoveryRecords(ctx, config)
	if err != nil || first != j.records[0].Checksum || last != j.records[1].Checksum {
		t.Fatalf("original journal: %s %s %v", first, last, err)
	}
	other := config
	other.BundleRoot += "-different"
	if _, _, err := j.freshRecoveryRecords(ctx, other); err == nil {
		t.Fatal("different configuration accepted")
	}
	if err := j.append(ctx, &ref, "newborn-prepared", map[string]string{"test": "birth"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := j.freshRecoveryRecords(ctx, config); err == nil {
		t.Fatal("additional acquisition history accepted")
	}
}

// TestStorageActorRecoveryPinsUseOriginalDirectoryAndFreshCursor keeps a real
// pins inode open as normal directory entries are added, removed and renamed.
func TestStorageActorRecoveryPinsUseOriginalDirectoryAndFreshCursor(t *testing.T) {
	f := newQuotaPinFixture(t)
	root, err := os.Open(f.root)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	path := filepath.Join(f.root, "pins")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	held, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	rid, err := f.identity(root)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := f.identity(held)
	if err != nil {
		t.Fatal(err)
	}
	s := &storageActorServer{controller: root, pins: held, controllerID: rid, pinsID: pid}
	if err := s.verifyNamedEmptyPins(f.identity); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(path, "entry")
	if err := os.WriteFile(entry, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.verifyNamedEmptyPins(f.identity); err == nil {
		t.Fatal("pin entry was ignored")
	}
	if err := os.Remove(entry); err != nil {
		t.Fatal(err)
	}
	if err := s.verifyNamedEmptyPins(f.identity); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.verifyNamedEmptyPins(f.identity); err == nil {
		t.Fatal("empty replacement became original")
	}
}

// TestStorageActorRecoveryRetainsFirstPeerWitness compares every later sample
// with the immutable first one, including changed provider and terminal errors.
func TestStorageActorRecoveryRetainsFirstPeerWitness(t *testing.T) {
	_, j, _ := storageActorJournalFixture(t)
	origin := j.origin
	controller := j.identity
	pins := controller
	pins.Inode++
	nonce := strings.Repeat("d", 64)
	original := storageActorRecoveryWitness{Birth: nonce, Configuration: nonce, Controller: controller, Pins: pins, SocketInode: pins.Inode + 1, Inventory: storageActorFreshInventory{nonce, nonce, nonce}}
	response := storageActorRecoveryResponse{nonce, original}
	frame := storageActorFrame{SchemaVersion: 1, Binding: origin.Incarnation, Action: "recovery-snapshot-result"}
	read := func(context.Context) (storageActorRecoveryWitness, error) {
		var err error
		frame.Payload, err = json.Marshal(response)
		if err != nil {
			return storageActorRecoveryWitness{}, err
		}
		return decodeStorageActorRecoveryResponse(frame, nonce, origin, "recovery-snapshot")
	}
	ctx := context.Background()
	verify, err := retainStorageActorRecovery(ctx, read)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(ctx); err != nil {
		t.Fatal(err)
	}
	response.Witness.Inventory.Retired = strings.Repeat("c", 64)
	if err := verify(ctx); err == nil {
		t.Fatal("accepted a different original quota history")
	}
	if err := verify(ctx); err == nil {
		t.Fatal("updated first witness after rejection")
	}
	response.Witness = original
	response.Nonce = strings.Repeat("e", 64)
	if err := verify(ctx); err == nil {
		t.Fatal("unrelated response nonce accepted")
	}
	response.Nonce = nonce
	frame.Failure = "owner unavailable"
	if err := verify(ctx); err == nil {
		t.Fatal("lost original accepted")
	}
}

// TestStorageActorRecoveryRetiredHistoryBindsCompleteAllocation checks full
// integer identity precision and disallows any retained unretired allocation.
func TestStorageActorRecoveryRetiredHistoryBindsCompleteAllocation(t *testing.T) {
	data := []storagequota.Allocation{{ProjectID: 100, State: storagequota.AllocationRetired}}
	data[0].Directories.Parent.Inode = 1 << 60
	first, err := storageActorRetiredFingerprint(data)
	if err != nil {
		t.Fatal(err)
	}
	data[0].Directories.Parent.Inode++
	second, err := storageActorRetiredFingerprint(data)
	if err != nil || first == second {
		t.Fatalf("changed identity: %q %v", second, err)
	}
	data[0].State = storagequota.AllocationReserved
	if got, err := storageActorRetiredFingerprint(data); err == nil || got != "" {
		t.Fatal("active allocation accepted")
	}
}

// TestStorageActorRecoveryRequiresLiveOriginalsForRetainedStore rejects incomplete
// per-Attempt evidence before contacting an actor or returning a startup witness.
func TestStorageActorRecoveryRequiresLiveOriginalsForRetainedStore(t *testing.T) {
	var c *StorageActorClient
	ctx := context.Background()
	for _, records := range []struct {
		pairs []state.ContainerAttemptRecord
		ops   []state.OperationRecord
	}{
		{pairs: []state.ContainerAttemptRecord{{}}}, {ops: []state.OperationRecord{{}}}, {},
	} {
		if verify, err := c.CaptureRecoverySnapshot(ctx, records.pairs, records.ops); err == nil || verify != nil {
			t.Fatal("incomplete original acquired a witness")
		}
	}
	sentinel := errors.New("first observation failed")
	read := func(context.Context) (storageActorRecoveryWitness, error) {
		return storageActorRecoveryWitness{}, sentinel
	}
	if verify, err := retainStorageActorRecovery(ctx, read); !errors.Is(err, sentinel) || verify != nil {
		t.Fatal("first observation failure returned a witness")
	}
}

// TestStorageActorConfigurationIdentityRequiresOriginalPublication binds daemon
// startup to the exact operator bytes even after valid scoped journal history.
func TestStorageActorConfigurationIdentityRequiresOriginalPublication(t *testing.T) {
	_, journal, ref := storageActorJournalFixture(t)
	config := storageActorOperatorFixture()
	server := &storageActorServer{ctx: context.Background(), journal: journal, config: config}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(encoded)
	digest := hex.EncodeToString(sum[:])
	raw, err := json.Marshal(digest)
	if err != nil {
		t.Fatal(err)
	}
	nonce := strings.Repeat("1", 64)
	if _, err := server.configurationIdentity(raw, nonce); err == nil {
		t.Fatal("configuration absent from journal")
	}
	if err := journal.append(server.ctx, nil, "actor-configuration", config); err != nil {
		t.Fatal(err)
	}
	if err := journal.append(server.ctx, &ref, "newborn-prepared", map[string]string{"test": "birth"}); err != nil {
		t.Fatal(err)
	}
	got, err := server.configurationIdentity(raw, nonce)
	if err != nil || got.Nonce != nonce || got.SHA256 != digest {
		t.Fatal(got, err)
	}
	server.config.ContentRoot += "-changed"
	if _, err := server.configurationIdentity(raw, nonce); err == nil {
		t.Fatal("replaced configured store accepted")
	}
}
