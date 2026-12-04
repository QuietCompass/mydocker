//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"strings"
	"testing"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/rollback"
)

// storageCancelAtBirth builds the daemon's durable rollback fence for the
// stage fixture's original three common receipts, before an Init checkpoint.
func storageCancelAtBirth(attempt *storageActorAttempt) providerapi.ExecutorCancelRequest {
	b := attempt.birth
	return providerapi.ExecutorCancelRequest{SchemaVersion: 1, Birth: b, StateRevision: 7, CreateOperation: operation.Operation{SchemaVersion: operation.SchemaVersion, ID: b.Owner.OperationID, Type: operation.TypeCreate, Target: b.Owner.Target, Fingerprint: b.CreateBinding.RequestFingerprint, State: operation.StateRunning, Stage: operation.StageRollback, Result: operation.ResultPending, Reason: operation.ReasonNone}, RollbackCause: rollback.Cause{Reason: operation.ReasonInternal, Message: "stage failed"}, Receipts: []ownership.Receipt{b.Cgroup.Clone(), b.Gate.Clone(), b.Streams.Clone()}}
}

// TestStorageActorCancelBeforeBirthReservesIdentity verifies that a cancel
// received before any clone fences delayed create, survives a lost reply and
// leaves the original log positions intact on replay at a later revision.
func TestStorageActorCancelBeforeBirthReservesIdentity(t *testing.T) {
	server, fixture, _ := storageActorStageFixture(t)
	server.attempts = map[string]*storageActorAttempt{}
	request := storageCancelAtBirth(fixture)
	result, err := server.cancelAcquisition(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := result.ValidateFor(request, fixture.reference.Incarnation); err != nil {
		t.Fatal(err)
	}
	held, err := server.ensureOriginalAttempt(request.Birth)
	if err != nil || held.child != nil || held.inputs != nil || held.init.EvidenceSHA256 != "" {
		t.Fatalf("late birth acquired resources: %v", err)
	}
	if _, err := held.awaitNewborn(context.Background()); err == nil {
		t.Fatal("late newborn reported success")
	}
	n := len(server.journal.records)
	request.StateRevision++
	again, err := server.cancelAcquisition(request)
	if err != nil || again.JournalSHA256 != result.JournalSHA256 || again.JournalIndex != result.JournalIndex || again.RequestSHA256 == result.RequestSHA256 || len(server.journal.records) != n {
		t.Fatalf("replay changed original journal: %v", err)
	}
	request.RollbackCause.Message += " changed"
	if _, err := server.cancelAcquisition(request); err == nil || len(server.journal.records) != n {
		t.Fatal("changed rollback accepted")
	}
}

// TestStorageActorSourceSettlement joins the selected branch, refuses false
// completion on cancellation, and propagates a late original callback error.
func TestStorageActorSourceSettlement(t *testing.T) {
	for _, admitted := range []bool{false, true} {
		source := &storageActorSourceContinuation{accepted: admitted, stop: make(chan struct{}), done: make(chan struct{})}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := source.settle(ctx); err == nil {
			t.Fatal("cancelled context accepted")
		}
		failure := errors.New("late callback error")
		source.failure = failure
		close(source.done)
		if err := source.settle(context.Background()); !errors.Is(err, failure) {
			t.Fatal(err)
		}
		stopped := false
		select {
		case <-source.stop:
			stopped = true
		default:
		}
		if stopped == admitted {
			t.Fatalf("wrong mount decision admitted=%t", admitted)
		}
	}
}

// TestStorageActorPreQuotaRollbackRequiresItsClosedPrefix checks public
// cleanup at the pre-birth fence. Gate cannot precede Streams, a foreign
// fingerprint cannot remove either one, and neither denial consumes an FD.
func TestStorageActorPreQuotaRollbackRequiresItsClosedPrefix(t *testing.T) {
	server, source, _ := storageActorStageFixture(t)
	server.attempts = map[string]*storageActorAttempt{}
	cancel := storageCancelAtBirth(source)
	if _, err := server.cancelAcquisition(cancel); err != nil {
		t.Fatal(err)
	}
	a, err := server.lookupReference(source.reference)
	if err != nil {
		t.Fatal(err)
	}
	req := providerapi.ExecutorCleanupRequest{SchemaVersion: 1, Reference: a.reference, Resource: providerapi.OwnedReceiptRequest{Owner: a.birth.Owner, Receipt: a.birth.Gate.Clone()}, Operation: cancel.CreateOperation}
	if _, err := a.removeResource(context.Background(), server, req); err == nil || !strings.Contains(err.Error(), "predecessor") {
		t.Fatalf("gate advanced ahead of streams: %v", err)
	}
	req.Resource.Receipt = a.birth.Streams.Clone()
	req.Operation.Fingerprint.SHA256 = strings.Repeat("e", 64)
	if _, err := a.removeResource(context.Background(), server, req); err == nil {
		t.Fatal("changed rollback identity admitted")
	}
	if a.retirement != nil || a.artifacts != nil || a.unknown != nil || a.child != nil {
		t.Fatal("pre-effect rollback validation changed original")
	}
}
