//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// storageActorStageFixture models a published original only at the routing
// boundary; no clone/pidfd/mount claim is supplied. Valid requests requiring a
// missing live capability must fail and permanently taint this concrete owner.
func storageActorStageFixture(t *testing.T) (*storageActorServer, *storageActorAttempt, providerapi.ExecutorBundleRequest) {
	t.Helper()
	birth, bundleRequest, _ := storageActorBundleFixture(t)
	_, journal, _ := storageActorJournalFixture(t)
	bundleRequest.Reference.Incarnation = journal.origin.Incarnation
	for _, receipt := range []*ownership.Receipt{&bundleRequest.Pin, &bundleRequest.Request.Snapshot, &bundleRequest.Request.Overlay, &bundleRequest.Request.PID, &bundleRequest.Request.Mount} {
		receipt.Attributes["actor_incarnation"] = journal.origin.Incarnation
		receipt.EvidenceSHA256, _ = storageActorReceiptDigest(*receipt)
	}
	init, err := newStorageActorReceipt(bundleRequest.Reference, ownership.ProviderLinux, ownership.KindInitProcess, "executor-newborn-v1", nil, struct{ Stage string }{"original-init"})
	if err != nil {
		t.Fatal(err)
	}
	born := make(chan struct{})
	close(born)
	attempt := &storageActorAttempt{birth: birth, reference: bundleRequest.Reference, init: init, born: born, pinReceipt: bundleRequest.Pin.Clone(), namespaces: map[ownership.Kind]ownership.Receipt{ownership.KindPIDNamespace: bundleRequest.Request.PID.Clone(), ownership.KindMountNamespace: bundleRequest.Request.Mount.Clone()}}
	server := &storageActorServer{ctx: context.Background(), journal: journal, attempts: map[string]*storageActorAttempt{birth.Owner.Token: attempt}}
	return server, attempt, bundleRequest
}

// TestStorageActorReplayHistoryCloseUnknownIsPermanent verifies the actual
// registry's read-only path after a real journal temporary-FD Close response
// loss. A second lookup or original newborn replay cannot repeat that read.
func TestStorageActorReplayHistoryCloseUnknownIsPermanent(t *testing.T) {
	server, attempt, _ := storageActorStageFixture(t)
	if actual, err := server.lookupReference(attempt.reference); err != nil || actual != attempt {
		t.Fatal("original live history rejected", err)
	}
	actualClose := server.journal.ops.close
	calls := 0
	server.journal.ops.close = func(file *os.File) error {
		calls++
		return errors.Join(actualClose(file), errors.New("temporary history Close response lost"))
	}
	if _, err := server.lookupReference(attempt.reference); err == nil || server.unknown == nil {
		t.Fatal("read-only history uncertainty not sticky")
	}
	before := calls
	if _, err := server.lookupReference(attempt.reference); err == nil || calls != before {
		t.Fatal("unknown history lookup repeated its read")
	}
	if _, err := server.ensureOriginalAttempt(attempt.birth); err == nil || calls != before {
		t.Fatal("unknown history replay recreated original")
	}
}

// TestStorageActorStageOriginalMismatchDoesNotGrantEffects distinguishes a
// caller's changed receipt from loss of an actual matched capability. Only the
// latter makes the original owner Unknown, which then blocks every later retry.
func TestStorageActorStageOriginalMismatchDoesNotGrantEffects(t *testing.T) {
	for _, stage := range []string{"namespace", "pin", "confirm-cgroup"} {
		t.Run(stage, func(t *testing.T) {
			server, attempt, bundleRequest := storageActorStageFixture(t)
			changed := attempt.init.Clone()
			changed.Attributes["component_sha256"] = strings.Repeat("9", 64)
			changed.EvidenceSHA256, _ = storageActorReceiptDigest(changed)
			call := func(process ownership.Receipt) error {
				switch stage {
				case "namespace":
					_, err := attempt.ensureNamespace(context.Background(), providerapi.ExecutorNamespaceRequest{Reference: attempt.reference, Process: process, Namespace: isolation.NamespacePID})
					return err
				case "pin":
					_, err := attempt.ensurePin(context.Background(), "/must-not-be-opened", providerapi.ExecutorPinRequest{Reference: attempt.reference, Process: process, PID: bundleRequest.Request.PID, Mount: bundleRequest.Request.Mount})
					return err
				default:
					_, err := attempt.confirmCgroup(context.Background(), storageActorAttachmentRequest{attempt.reference, providerapi.AttachProcessRequest{Owner: attempt.birth.Owner, Cgroup: attempt.birth.Cgroup, Process: process}})
					return err
				}
			}
			if err := call(changed); err == nil || attempt.unknown != nil {
				t.Fatal("changed request touched original or became authority", err, attempt.unknown)
			}
			if err := call(attempt.init); err == nil || attempt.unknown == nil {
				t.Fatal("missing actual capability did not fence original", err)
			}
			if err := call(attempt.init); err == nil {
				t.Fatal("unknown original retried")
			}
			if attempt.rawPin != nil || attempt.process != nil || server.acquiring != nil || len(attempt.namespaceHandles) != 0 {
				t.Fatal("rejection created original resources")
			}
		})
	}
}

// TestStorageActorSourceReplayUsesOnlyRetainedContinuation exercises the actual
// server route without a Manager: a durable fake checkpoint can be returned
// from its same live continuation, but crossed pins or prior uncertainty cannot
// enter a fresh Reserve path or recapture a prepared source after owner loss.
func TestStorageActorSourceReplayUsesOnlyRetainedContinuation(t *testing.T) {
	server, attempt, bundleRequest := storageActorStageFixture(t)
	prepared := make(chan struct{})
	close(prepared)
	attempt.source = &storageActorSourceContinuation{prepared: prepared, snapshotReceipt: bundleRequest.Request.Snapshot.Clone()}
	request := providerapi.ExecutorSnapshotRequest{Reference: attempt.reference, Pin: attempt.pinReceipt.Clone()}
	receipt, err := server.ensureSnapshot(request)
	if err != nil || !reflect.DeepEqual(receipt, bundleRequest.Request.Snapshot) {
		t.Fatal("retained checkpoint replay changed", err)
	}
	receipt.Attributes["component_sha256"] = "changed"
	if attempt.source.snapshotReceipt.Attributes["component_sha256"] == "changed" {
		t.Fatal("response alias changed held original")
	}
	changed := request
	changed.Pin = request.Pin.Clone()
	changed.Pin.Attributes["component_sha256"] = strings.Repeat("8", 64)
	changed.Pin.EvidenceSHA256, _ = storageActorReceiptDigest(changed.Pin)
	if _, err := server.ensureSnapshot(changed); err == nil {
		t.Fatal("different pin replay admitted")
	}
	attempt.unknown = errors.New("actual source Close response lost")
	if _, err := server.ensureSnapshot(request); err == nil {
		t.Fatal("unknown original replay admitted")
	}
	if server.acquiring != nil || attempt.snapshotRequestSHA256 != "" || attempt.reservation.ProjectID != 0 {
		t.Fatal("replay performed fresh acquisition")
	}
}

// TestStorageActorAcquisitionSlotIsOnlyIncompleteWindow proves that concurrent
// beginnings have one winner while completed Attempts do not retain the slot.
// A wrong owner cannot release somebody else's pending callback reservation.
func TestStorageActorAcquisitionSlotIsOnlyIncompleteWindow(t *testing.T) {
	server := &storageActorServer{}
	owners := []*storageActorAttempt{{}, {}}
	start := make(chan struct{})
	results := make(chan int, 2)
	var group sync.WaitGroup
	for index := range owners {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			<-start
			if server.beginAcquisition(owners[index]) == nil {
				results <- index
			} else {
				results <- -1
			}
		}(index)
	}
	close(start)
	group.Wait()
	close(results)
	winner := -1
	wins := 0
	for index := range results {
		if index >= 0 {
			winner = index
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("got %d simultaneous creator owners", wins)
	}
	server.endAcquisition(owners[winner])
	if err := server.beginAcquisition(owners[1-winner]); err != nil {
		t.Fatal("completed Attempt retained global gate", err)
	}
	server.endAcquisition(owners[winner])
	if server.unknown == nil || server.acquiring != owners[1-winner] {
		t.Fatal("wrong owner released active continuation")
	}
}

// TestStorageActorAttachmentResponseJoinsExactPair tests the real typed client
// validator, including an internally valid result for a different receipt pair.
func TestStorageActorAttachmentResponseJoinsExactPair(t *testing.T) {
	_, attempt, _ := storageActorStageFixture(t)
	request := providerapi.AttachProcessRequest{Owner: attempt.birth.Owner, Cgroup: attempt.birth.Cgroup, Process: attempt.init}
	reference, err := storageActorReferenceFromInit(attempt.reference.Incarnation, request.Process)
	if err != nil || reference != attempt.reference {
		t.Fatal("original routing differs", err)
	}
	nonce := strings.Repeat("1", 64)
	for _, fault := range []string{"valid", "pair", "nonce", "binding", "phase", "sequence", "version", "failure", "unknown-field", "whitespace"} {
		t.Run(fault, func(t *testing.T) {
			actual := request
			actual.Process = request.Process.Clone()
			if fault == "pair" {
				actual.Process.Attributes["component_sha256"] = strings.Repeat("2", 64)
				actual.Process.EvidenceSHA256, _ = storageActorReceiptDigest(actual.Process)
			}
			observation, err := providerapi.NewAttachmentObservation(actual)
			if err != nil {
				t.Fatal(err)
			}
			response := storageActorAttachmentResponse{Nonce: nonce, Observation: observation}
			frame := storageActorFrame{SchemaVersion: 1, Binding: reference.Incarnation, Action: "confirm-cgroup-result"}
			switch fault {
			case "nonce":
				response.Nonce = strings.Repeat("3", 64)
			case "binding":
				frame.Binding = strings.Repeat("4", 64)
			case "phase":
				frame.Action = "newborn-result"
			case "sequence":
				frame.Sequence = 1
			case "version":
				frame.SchemaVersion = 2
			case "failure":
				frame.Failure = "unknown"
			}
			frame.Payload, err = json.Marshal(response)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "unknown-field" {
				frame.Payload = append(frame.Payload[:len(frame.Payload)-1], []byte(`,"other":true}`)...)
			}
			if fault == "whitespace" {
				frame.Payload = append([]byte(" "), frame.Payload...)
			}
			_, err = validateStorageActorAttachmentResponse(frame, nonce, reference, request)
			if (err == nil) != (fault == "valid") {
				t.Fatalf("%s result %v", fault, err)
			}
		})
	}
}

// TestStorageActorReferenceDispatchNeverCreatesReplacement checks the real
// reconnection handler against original receipt mutation and missing registry
// entries. Persistent-looking attributes cannot cause another newborn launch.
func TestStorageActorReferenceDispatchNeverCreatesReplacement(t *testing.T) {
	server, attempt, _ := storageActorStageFixture(t)
	request := storageActorReferenceRequest{Birth: attempt.birth.Clone(), Receipt: attempt.init.Clone()}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := server.dispatchReceipt("reference", raw)
	if err != nil || !reflect.DeepEqual(actual, attempt.init) {
		t.Fatal("original reference rejected", err)
	}
	request.Receipt.Attributes["component_sha256"] = strings.Repeat("5", 64)
	request.Receipt.EvidenceSHA256, _ = storageActorReceiptDigest(request.Receipt)
	raw, err = json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.dispatchReceipt("reference", raw); err == nil {
		t.Fatal("changed published receipt admitted")
	}
	delete(server.attempts, attempt.birth.Owner.Token)
	if _, err := server.dispatchReceipt("reference", raw); err == nil || len(server.attempts) != 0 {
		t.Fatal("lost actor registry rebuilt from serialized receipt")
	}
}
