package engine

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
	"mydocker/internal/storagepolicy"
)

// IntegrationDeleteActor owns the synthetic inventory acquired by the ordinary
// FileStore fixture. Only removal is wired; no kernel or process handles exist.
type IntegrationDeleteActor struct {
	ExecutorActor
	host        *fakeHost
	reference   provider.ExecutorActorReference
	fingerprint operation.RequestFingerprint
	uncertain   bool
}

// RemoveResource verifies each adopted original against the fake's acquired
// object. Its first cgroup call fails before effect. In the uncertain case the
// owner continues to return an unverified observation on every retry.
func (a *IntegrationDeleteActor) RemoveResource(_ context.Context, req provider.ExecutorCleanupRequest) (provider.CleanupObservation, error) {
	var zero provider.CleanupObservation
	if err := req.Validate(); err != nil {
		return zero, err
	}
	a.host.mu.Lock()
	defer a.host.mu.Unlock()
	receipt := req.Resource.Receipt
	if a.fingerprint == (operation.RequestFingerprint{}) {
		a.fingerprint = req.Operation.Fingerprint
	}
	original, err := a.host.receipts[receipt.Kind].Adopt()
	if err != nil || !reflect.DeepEqual(original, receipt) || req.Reference != a.reference ||
		req.Operation.ID != "op-retry-delete" || req.Operation.Fingerprint != a.fingerprint || !a.host.present[receipt.Kind] {
		return zero, errors.New("cleanup did not name the still-held original")
	}
	a.host.cleanupOrder = append(a.host.cleanupOrder, receipt.Kind)
	if receipt.Kind == ownership.KindAttemptCgroup {
		if a.uncertain {
			return provider.CleanupObservation{Disposition: provider.CleanupRemoved, After: provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "original removal unconfirmed"}}, nil
		}
		if !a.host.cleanupFailedOnce {
			a.host.cleanupFailedOnce = true
			return zero, provider.MarkNoEffect(errors.New("original cgroup call interrupted before dispatch"))
		}
	}
	a.host.present[receipt.Kind] = false
	return provider.CleanupObservation{Disposition: provider.CleanupRemoved, After: provider.ResourceObservation{Presence: provider.PresenceAbsent, Verified: true}}, nil
}

// DeleteReadback snapshots the actual calls and which original synthetic
// Container objects are still held, independently of FileStore releases.
func (a *IntegrationDeleteActor) DeleteReadback() ([]ownership.Kind, []ownership.Receipt) {
	a.host.mu.Lock()
	defer a.host.mu.Unlock()
	var held []ownership.Receipt
	for kind, original := range a.host.receipts {
		if original.Owner == a.reference.Owner && a.host.present[kind] {
			held = append(held, original.Clone())
		}
	}
	return append([]ownership.Kind(nil), a.host.cleanupOrder...), held
}

// NewIntegrationExecutorDelete builds a stopped, non-I/O Executor in the
// caller's real Store via ordinary lifecycle transitions. Only the provider
// observations are synthetic. None of the deletion checkpoints is preseeded.
func NewIntegrationExecutorDelete(t *testing.T, store state.Store, uncertain bool) (*Engine, *IntegrationDeleteActor) {
	t.Helper()
	ctx := context.Background()
	resources := domain.Resources{Limits: domain.ResourceLimits{Storage: &storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128}}}
	e, host, request, _ := executorNodeResourceFixture(t, store, []string{"A=1", "B=2"}, resources)
	var err error
	request.ExecutorBinding, err = e.resolveFreshExecutor(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	created, err := e.lifecycle.BeginContainerCreate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := ownership.NewOwnerKey(request.OperationID, created.Operation.Target, created.ContainerAttempt.Container.Status.Generation)
	if err != nil {
		t.Fatal(err)
	}
	ref := provider.ExecutorActorReference{SchemaVersion: 1, Owner: owner, SandboxID: request.SandboxID, AttemptID: request.AttemptID,
		Incarnation: strings.Repeat("a", 64), BirthSHA256: strings.Repeat("b", 64)}
	actor := &IntegrationDeleteActor{host: host.fakeHost, uncertain: uncertain, reference: ref}
	e.providers.Executor = actor
	kinds := []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams, ownership.KindInitProcess, ownership.KindPIDNamespace, ownership.KindMountNamespace, ownership.KindMountNamespacePin, ownership.KindSnapshot, ownership.KindOverlayMount, ownership.KindBundle, ownership.KindRootfsMount}
	for i, kind := range kinds {
		r, err := host.ensure(owner, kind)
		if err != nil {
			t.Fatal(err)
		}
		if i >= 3 && kind != ownership.KindBundle {
			profile := "namespace-executor-v1"
			switch kind {
			case ownership.KindInitProcess:
				profile = "executor-newborn-v1"
			case ownership.KindPIDNamespace, ownership.KindMountNamespace, ownership.KindMountNamespacePin:
				profile = "executor-namespace-v1"
			}
			r.Attributes = map[string]string{"profile": profile, "sandbox_id": string(ref.SandboxID), "attempt_id": string(ref.AttemptID), "actor_incarnation": ref.Incarnation, "actor_birth_sha256": ref.BirthSHA256, "component_sha256": r.EvidenceSHA256}
			r.EvidenceSHA256, err = ownership.ExecutorActorReceiptDigest(r)
			if err != nil {
				t.Fatal(err)
			}
			host.receipts[kind] = r.Clone()
		}
		stage, err := executorAcquisitionStage(i)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.checkpointReceipt(ctx, request.OperationID, owner.Target, created.Fingerprint, stage, r, e.unmeasuredCheckpoint()); err != nil {
			t.Fatal(err)
		}
	}
	checkpoint := func(op lifecycle.ContainerResult, stage operation.Stage) {
		t.Helper()
		if _, err := e.checkpointProgress(ctx, op.Operation.ID, owner.Target, op.Fingerprint, stage, "synthetic provider observation", e.unmeasuredCheckpoint()); err != nil {
			t.Fatal(err)
		}
	}
	checkpoint(created, operation.StageAttachCgroup)
	init := host.receipts[ownership.KindInitProcess]
	identity := domain.ProcessIdentity{Verified: true, Handle: processIdentityHandle(init), Evidence: init.EvidenceSHA256}
	now := time.Now().UTC()
	verification := lifecycle.Verification{Kind: lifecycle.VerificationAttemptCreated, Verified: true, Evidence: init.EvidenceSHA256, ObservedAt: now, ProcessIdentity: &identity, Streams: streamReferences(host.receipts[ownership.KindStreams])}
	if _, err := e.lifecycle.ConfirmContainerCreate(ctx, lifecycle.ContainerConfirmRequest{OperationID: request.OperationID, ContainerID: request.ContainerID, Fingerprint: created.Fingerprint, Verification: verification}); err != nil {
		t.Fatal(err)
	}
	started, err := e.lifecycle.BeginContainerStart(ctx, lifecycle.ContainerActionRequest{OperationID: "op-ready-for-delete", ContainerID: request.ContainerID})
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range []operation.Stage{operation.StageAttachCgroup, operation.StageReleaseStartGate, operation.StageObserveProcess} {
		checkpoint(started, stage)
	}
	verification.Kind = lifecycle.VerificationAttemptStopped
	if _, err := e.lifecycle.RecordContainerStartTerminal(ctx, lifecycle.ContainerStartTerminalRequest{OperationID: started.Operation.ID, ContainerID: request.ContainerID, Fingerprint: started.Fingerprint, Verification: verification, Outcome: domain.ExitOutcome(0, domain.EvidenceFalse, now, now, 0)}); err != nil {
		t.Fatal(err)
	}
	return e, actor
}
