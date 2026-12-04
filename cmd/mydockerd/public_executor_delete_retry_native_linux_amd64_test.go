//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/engine"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/slim"
	"mydocker/internal/state"
	"mydocker/pkg/client"
)

const nativeRetryDeleteID = "op-smoke-delete"

var nativeDeleteOrder = [...]ownership.Kind{
	ownership.KindInitProcess, ownership.KindRootfsMount, ownership.KindBundle,
	ownership.KindOverlayMount, ownership.KindMountNamespacePin, ownership.KindMountNamespace,
	ownership.KindPIDNamespace, ownership.KindSnapshot, ownership.KindStreams, ownership.KindStartGate,
	ownership.KindAttemptCgroup,
}

// TestNativePublicExecutorDeleteRetry retains ten real owner acknowledgments
// across an interrupted dispatch to the last cgroup in a single guest daemon.
func TestNativePublicExecutorDeleteRetry(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "delete-retry" {
		t.Skip("dedicated partial Delete guest scenario disabled")
	}
	runNativePublicExecutor(t, nil, "delete-retry")
}

type nativeDeleteCall struct {
	Request     provider.ExecutorCleanupRequest `json:"request"`
	Forwarded   bool                            `json:"forwarded"`
	Observation provider.CleanupObservation     `json:"observation"`
	Failure     string                          `json:"failure,omitempty"`
}

// nativeDeleteRetryActor embeds the concrete authenticated client to preserve its
// full method set, including optional Workspace, I/O and recovery interfaces.
type nativeDeleteRetryActor struct {
	*slim.StorageActorClient
	mu          sync.Mutex
	interrupted bool
	calls       []nativeDeleteCall
}

// openRuntime constructs the regular daemon and authenticates the configured actor
// before installing the guest test wrapper on that exact client.
func (a *nativeDeleteRetryActor) openRuntime(ctx context.Context, config daemonConfig) (daemonRuntime, error) {
	return openProductionRuntimeWithFactories(ctx, config, defaultProductionNetworkHostFactory, func(ctx context.Context, c daemonConfig) (engine.ExecutorActor, error) {
		actor, err := openProductionExecutor(ctx, c)
		if err != nil {
			return nil, err
		}
		client, ok := actor.(*slim.StorageActorClient)
		if !ok || client == nil {
			return nil, errors.New("partial Delete requires the configured storage actor")
		}
		a.StorageActorClient = client
		return a, nil
	})
}

// RemoveResource leaves the fixed original cgroup undispatched exactly once.
// Each subsequent observation and error comes from the original actor unchanged.
func (a *nativeDeleteRetryActor) RemoveResource(ctx context.Context, req provider.ExecutorCleanupRequest) (provider.CleanupObservation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	call := nativeDeleteCall{Request: req}
	var err error
	if !a.interrupted && req.Operation.ID == nativeRetryDeleteID && req.Operation.Type == operation.TypeDelete &&
		req.Reference.Owner.OperationID == "op-smoke-create" && req.Reference.SandboxID == "smoke-sandbox" &&
		req.Reference.AttemptID == "smoke-attempt" && req.Resource.Receipt.Kind == ownership.KindAttemptCgroup && req.Validate() == nil {
		a.interrupted = true
		err = provider.MarkNoEffect(errors.New("test interrupted original cgroup before dispatch"))
	} else {
		call.Forwarded = true
		call.Observation, err = a.StorageActorClient.RemoveResource(ctx, req)
	}
	if err != nil {
		call.Failure = err.Error()
	}
	a.calls = append(a.calls, call)
	return call.Observation, err
}

// snapshot copies the correlated request/response sequence without allowing
// subsequent dispatches to change earlier evidence.
func (a *nativeDeleteRetryActor) snapshot() []nativeDeleteCall {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]nativeDeleteCall(nil), a.calls...)
}

// captureNativeDeleteRecord retains the exact checksummed FileStore envelope
// and verifies the stopped pair and release prefix before or after retirement.
func captureNativeDeleteRecord(t *testing.T, h *rootfulDaemonHarness, label string, originals []ownership.Receipt, count int) state.OperationRecord {
	t.Helper()
	snap := captureRootfulM5WorkspaceState(t, h, executorEvidence, label)
	raw, err := publicIORead(filepath.Join(executorEvidence, label+"-state.json"), 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := decodeRootfulCurrentState(raw)
	if err != nil {
		t.Fatal(err)
	}
	var ops []state.OperationRecord
	if err := json.Unmarshal(fields["operations"], &ops); err != nil {
		t.Fatal(err)
	}
	var record state.OperationRecord
	for _, r := range ops {
		if r.Operation.ID == nativeRetryDeleteID {
			if record.Operation.ID != "" {
				t.Fatal("duplicate Delete")
			}
			record = r
		}
	}
	op := record.Operation
	if op.ID != nativeRetryDeleteID || op.Validate() != nil || op.Type != operation.TypeDelete || op.Target.ID != "smoke-container" ||
		len(record.Releases) != count || len(originals) != len(nativeDeleteOrder) || len(snap.Sandboxes) != 1 {
		t.Fatal("unexpected durable original Delete", label, op.ID, len(record.Releases))
	}
	if count == len(nativeDeleteOrder) {
		if len(snap.Pairs) != 0 || op.State != operation.StateSucceeded || op.Stage != operation.StageComplete {
			t.Fatal("completed Delete retained the pair or lost its terminal result", label)
		}
	} else if len(snap.Pairs) != 1 || snap.Pairs[0].ContainerAttempt.Attempt.Phase != domain.AttemptStopped ||
		!reflect.DeepEqual(snap.Pairs[0].HostResources, originals) || !op.State.Active() || op.Stage != operation.StageTeardown {
		t.Fatal("interrupted Delete lost the original stopped pair or teardown intent", label)
	}
	for i, r := range record.Releases {
		if r.Validate() != nil || r.CleanupOperationID != op.ID || r.Resource.Kind != nativeDeleteOrder[i] {
			t.Fatal("invalid durable release", label, i)
		}
	}
	return record
}

// checkNativeDeleteCalls joins each real reply to its original adopted receipt
// and corresponding durable release. The interrupted call must have no reply.
func checkNativeDeleteCalls(t *testing.T, calls []nativeDeleteCall, record state.OperationRecord, receipts []ownership.Receipt) {
	t.Helper()
	original := make(map[ownership.Kind]ownership.Receipt, len(receipts))
	for _, r := range receipts {
		original[r.Kind] = r
	}
	if len(calls) != len(record.Releases)+1 {
		t.Fatal("unexpected dispatch count", len(calls))
	}
	init := original[ownership.KindInitProcess]
	ref := provider.ExecutorActorReference{SchemaVersion: 1, Owner: init.Owner, SandboxID: "smoke-sandbox", AttemptID: "smoke-attempt",
		Incarnation: init.Attributes["actor_incarnation"], BirthSHA256: init.Attributes["actor_birth_sha256"]}
	for i, call := range calls {
		n := i
		if i == len(nativeDeleteOrder) {
			n--
		}
		req := call.Request
		if req.Validate() != nil || req.Reference != ref || req.Operation.ID != record.Operation.ID || req.Operation.Fingerprint != record.Operation.Fingerprint ||
			!reflect.DeepEqual(req.Resource.Receipt, original[nativeDeleteOrder[n]]) {
			t.Fatal("Delete changed its actor, request or original resource", i)
		}
		if i == len(nativeDeleteOrder)-1 {
			if call.Forwarded || call.Failure == "" || call.Observation != (provider.CleanupObservation{}) {
				t.Fatal("cgroup interruption was not before dispatch")
			}
			continue
		}
		release, err := call.Observation.Release(req.Operation.ID, req.Resource.Receipt)
		if err != nil || !call.Forwarded || call.Failure != "" || !reflect.DeepEqual(release, record.Releases[n]) ||
			(n == len(nativeDeleteOrder)-1 && call.Observation.Disposition != provider.CleanupRemoved) {
			t.Fatal("original actor reply differs from FileStore release", i, err)
		}
	}
}

// verifyNativePublicDeleteRetry interrupts one public Delete, reads all eleven
// originals independently through the live controller, then retries and replays
// the same public operation on the same daemon.
func verifyNativePublicDeleteRetry(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, controller *slim.StorageActorClient, actor *nativeDeleteRetryActor, receipts []ownership.Receipt, stage func(string)) v1.OperationResponse {
	t.Helper()
	defer func() { writeRootfulM5WorkspaceJSON(t, executorEvidence+"/delete-dispatch.json", actor.snapshot()) }()
	api := h.Client()
	drop := func() (v1.OperationResponse, error) {
		return api.DeleteContainer(ctx, nativeRetryDeleteID, "smoke-container")
	}
	stage("delete-before-dispatch")
	_, err := drop()
	var remote *client.RemoteError
	if !errors.As(err, &remote) {
		t.Fatal("first Delete did not return a public server error", err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/delete-first-error.json", remote)
	stage("delete-checkpoint")
	first := captureNativeDeleteRecord(t, h, "delete-prefix", receipts, len(nativeDeleteOrder)-1)
	checkNativeDeleteCalls(t, actor.snapshot(), first, receipts)
	facts := make(map[ownership.Kind]provider.ResourceObservation)
	defer func() { writeRootfulM5WorkspaceJSON(t, executorEvidence+"/delete-gap-presence.json", facts) }()
	for _, r := range receipts {
		fact, err := controller.InspectResource(ctx, provider.OwnedReceiptRequest{Owner: r.Owner, Receipt: r})
		facts[r.Kind] = fact
		presence := provider.PresenceAbsent
		if r.Kind == ownership.KindAttemptCgroup {
			presence = provider.PresencePresent
		}
		if err != nil || fact.Validate() != nil || !fact.Verified || fact.Presence != presence ||
			(presence == provider.PresencePresent && fact.EvidenceSHA256 != r.EvidenceSHA256) {
			t.Fatal("unexpected original after first Delete", r.Kind, fact, err)
		}
	}
	stage("delete-retry")
	result, err := drop()
	if err != nil || result.Operation.ID != nativeRetryDeleteID {
		t.Fatal("public original Delete retry", err)
	}
	last := captureNativeDeleteRecord(t, h, "delete-complete", receipts, len(nativeDeleteOrder))
	if last.Operation.Fingerprint != first.Operation.Fingerprint || !reflect.DeepEqual(first.Releases, last.Releases[:len(first.Releases)]) {
		t.Fatal("retry replaced the operation or acknowledged prefix")
	}
	calls := actor.snapshot()
	checkNativeDeleteCalls(t, calls, last, receipts)
	stage("delete-replay")
	replay, err := drop()
	if err != nil || !reflect.DeepEqual(replay, result) || !reflect.DeepEqual(actor.snapshot(), calls) ||
		!reflect.DeepEqual(captureNativeDeleteRecord(t, h, "delete-replay", receipts, len(nativeDeleteOrder)), last) {
		t.Fatal("completed replay repeated work or changed the public or durable result", err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/delete-replay.json", replay)
	return result
}
