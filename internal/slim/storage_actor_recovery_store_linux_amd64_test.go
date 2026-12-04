//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
)

// storageActorRecoveryStoreFixture builds the ordinary successful create
// replay and its independently adopted inventory, with every inverse registered
// before adoption just as it would be at the production acquisition checkpoint.
func storageActorRecoveryStoreFixture(t *testing.T) (*StorageActorClient, state.OperationRecord, state.ContainerAttemptRecord) {
	t.Helper()
	server, a, q := storageActorStageFixture(t)
	b := a.birth
	sandbox, err := domain.NewSandbox(b.SandboxID, domain.SandboxSpec{})
	if err != nil {
		t.Fatal(err)
	}
	sandbox.Status.Phase = domain.SandboxReady
	sandbox.Status.ObservedGeneration = 1
	p, err := domain.NewContainerAttempt(sandbox, domain.ContainerID(b.Owner.Target.ID), b.AttemptID, b.Process, b.ImageDigest, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetProcessIdentity(domain.ProcessIdentity{Verified: true, Handle: "process:" + b.Owner.Token + ":" + a.init.LocalID, Evidence: a.init.EvidenceSHA256}); err != nil {
		t.Fatal(err)
	}
	p.Container.Spec.RootfsView = b.RootfsView
	p.Container.Spec.Limits = b.Limits
	p.Attempt.Phase = domain.AttemptCreated
	p.Container.Status.Phase = domain.AttemptCreated
	p.Container.Status.ObservedGeneration = 1
	fp, err := operation.CanonicalRequestFingerprint(map[string]any{"sandbox_id": b.SandboxID, "container_id": p.Container.ID, "attempt_id": b.AttemptID, "process": b.Process, "image_digest": b.ImageDigest, "rootfs_view": b.RootfsView})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := state.NewContainerCreateBinding(p, b.Owner.OperationID, fp)
	if err != nil {
		t.Fatal(err)
	}
	host := lifecycle.ContainerHostBinding{ContainerID: p.Container.ID, AttemptID: b.AttemptID, Generation: b.Owner.Generation, Owner: b.Owner}
	replay, err := json.Marshal(storageActorStoredResponse{ContainerAttempt: &p, HostBinding: &host})
	if err != nil {
		t.Fatal(err)
	}
	final, err := newStorageActorReceipt(a.reference, ownership.ProviderLinux, ownership.KindRootfsMount, "namespace-executor-v1", nil, "final")
	if err != nil {
		t.Fatal(err)
	}
	bundleReceipt := ownership.Receipt{SchemaVersion: 1, Provider: ownership.ProviderFilesystem, Kind: ownership.KindBundle, Owner: b.Owner, LocalID: "bundle", EvidenceSHA256: strings.Repeat("a", 64)}
	resources := []ownership.Receipt{b.Cgroup, b.Gate, b.Streams, a.init, q.Request.PID, q.Request.Mount, q.Pin, q.Request.Snapshot, q.Request.Overlay, bundleReceipt, final}
	actions := []ownership.Action{ownership.ActionRemoveCgroup, ownership.ActionCloseGate, ownership.ActionCloseStreams, ownership.ActionStopProcess, "", "", ownership.ActionUnpinMountNamespace, ownership.ActionRemoveSnapshot, ownership.ActionUnmountOverlay, ownership.ActionRemoveBundle, ownership.ActionUnmountRoot}
	var inverses []rollback.Record
	for i := range resources {
		if actions[i] != "" {
			descriptor, err := ownership.InverseDescriptor(resources[i], actions[i])
			if err != nil {
				t.Fatal(err)
			}
			inverses = append(inverses, rollback.Record{Descriptor: descriptor})
		}
		resources[i], err = resources[i].Adopt()
		if err != nil {
			t.Fatal(err)
		}
	}
	create := state.OperationRecord{ExecutorBinding: &b.Executor, HostProfile: state.HostProfileLinuxM2, Operation: operation.Operation{SchemaVersion: 1, ID: b.Owner.OperationID, Type: operation.TypeCreate, Target: b.Owner.Target, Fingerprint: fp, State: operation.StateSucceeded, Stage: operation.StageComplete, Result: operation.ResultSucceeded, Reason: operation.ReasonNone, Response: replay}, Receipts: resources, Rollback: inverses}
	pair := state.ContainerAttemptRecord{ExecutorBinding: &b.Executor, ContainerAttempt: p, HostResources: create.Clone().Receipts, CreateBinding: &binding}
	origin := server.journal.origin
	origin.Incarnation = a.reference.Incarnation
	return &StorageActorClient{origin: origin}, create, pair
}

// TestStorageActorRecoveryJoinsLiveAndDeletedStore independently verifies
// complete live and deleted claims, crossed receipts, and a missing release.
func TestStorageActorRecoveryJoinsLiveAndDeletedStore(t *testing.T) {
	c, create, p := storageActorRecoveryStoreFixture(t)
	ctx := context.Background()
	current, err := c.recoveryClaims(ctx, []state.ContainerAttemptRecord{p}, []state.OperationRecord{create})
	if err != nil || len(current.Claims) != 1 || current.Claims[0].Phase != domain.AttemptCreated {
		t.Fatalf("live join: %+v %v", current, err)
	}
	changed := p.Clone()
	changed.HostResources[0].LocalID += "-other"
	if _, err := c.recoveryClaims(ctx, []state.ContainerAttemptRecord{changed}, []state.OperationRecord{create}); err == nil {
		t.Fatal("crossed adopted receipt accepted")
	}
	var original storageActorStoredResponse
	if err := json.Unmarshal(create.Operation.Response, &original); err != nil {
		t.Fatal(err)
	}
	replay, err := json.Marshal(storageActorStoredResponse{HostBinding: original.HostBinding, Removed: true})
	if err != nil {
		t.Fatal(err)
	}
	cleanup := state.OperationRecord{HostProfile: state.HostProfileLinuxM2, Operation: create.Operation.Clone()}
	cleanup.Operation.ID = "cleanup-original"
	cleanup.Operation.Type = operation.TypeDelete
	cleanup.Operation.Response = replay
	for _, r := range create.Receipts {
		release, err := ownership.NewRelease(cleanup.Operation.ID, r, "observed-absent")
		if err != nil {
			t.Fatal(err)
		}
		cleanup.Releases = append(cleanup.Releases, release)
	}
	gone, err := c.recoveryClaims(ctx, nil, []state.OperationRecord{cleanup, create})
	if err != nil || len(gone.Claims) != 1 || gone.Claims[0].DeleteID != cleanup.Operation.ID || gone.Claims[0].Phase != domain.AttemptAbsent {
		t.Fatalf("deleted join: %+v %v", gone, err)
	}
	cleanup.Releases = cleanup.Releases[1:]
	if _, err := c.recoveryClaims(ctx, nil, []state.OperationRecord{cleanup, create}); err == nil {
		t.Fatal("incomplete cleanup history accepted")
	}
}

// TestStorageActorRecoveryRejectsUnevidencedIO refuses an extra I/O receipt,
// a Store-only I/O field or a crossed pair before the actor can claim readiness.
func TestStorageActorRecoveryRejectsUnevidencedIO(t *testing.T) {
	client, create, pair := storageActorRecoveryStoreFixture(t)
	for _, test := range []func(*state.OperationRecord, *state.ContainerAttemptRecord){
		func(op *state.OperationRecord, p *state.ContainerAttemptRecord) { op.IOIntent = &ownership.IOIntent{} },
		func(op *state.OperationRecord, p *state.ContainerAttemptRecord) { p.IOIntent = &ownership.IOIntent{} },
		func(op *state.OperationRecord, p *state.ContainerAttemptRecord) {
			r := op.Receipts[len(op.Receipts)-1].Clone()
			r.Kind = ownership.KindIOAdmission
			op.Receipts = append(op.Receipts, r)
		},
	} {
		op, p := create.Clone(), pair.Clone()
		test(&op, &p)
		if _, err := client.recoveryClaim(op, p, state.OperationRecord{}, false); err == nil {
			t.Fatal("unproved actor I/O recovered")
		}
	}
}

// TestActorRecoveryBindsWorkspaceState rejects missing or cross-profile leases
// even if a historical Bundle and all ordinary actor receipts remain readable.
func TestActorRecoveryBindsWorkspaceState(t *testing.T) {
	_, create, pair := storageActorRecoveryStoreFixture(t)
	p := pair.ContainerAttempt
	if _, err := matchRecoveryWorkspace(p, create, state.OperationRecord{}, false, nil); err != nil {
		t.Fatal(err)
	}
	unbound := create.Clone()
	unbound.IOIntent = &ownership.IOIntent{WorkspaceBindingSHA256: strings.Repeat("f", 64)}
	if _, err := matchRecoveryWorkspace(p, unbound, state.OperationRecord{}, false, nil); err == nil {
		t.Fatal("Workspace I/O claim without its physical source row entered recovery")
	}
	if _, err := matchRecoveryWorkspace(p, create, state.OperationRecord{}, false, &state.WorkspaceAttachmentRecord{}); err == nil {
		t.Fatal("plain actor admitted an unrelated lease")
	}
	p.Container.Spec.Workspace = &domain.WorkspaceAttachmentSpec{WorkspaceID: "data", Mode: domain.WorkspaceReadWrite}
	if _, err := matchRecoveryWorkspace(p, create, state.OperationRecord{}, false, nil); err == nil {
		t.Fatal("missing lease admitted")
	}
	for _, removed := range []bool{true, false} {
		if _, err := matchRecoveryWorkspace(p, create, state.OperationRecord{}, removed, &state.WorkspaceAttachmentRecord{State: state.WorkspaceLeaseReserved}); err == nil {
			t.Fatal("unfinished attachment admitted", removed)
		}
	}
}

// TestStorageActorRecoveryCreateInverseHistory requires the exact production registration
// order and receipts, with no progress, failure, release or active operation at recovery.
func TestStorageActorRecoveryCreateInverseHistory(t *testing.T) {
	client, create, pair := storageActorRecoveryStoreFixture(t)
	if len(create.Receipts) != 11 || len(create.Rollback) != 9 {
		t.Fatal("incomplete fixture")
	}
	recover := func(r state.OperationRecord) error {
		_, err := client.recoveryClaims(context.Background(), []state.ContainerAttemptRecord{pair}, []state.OperationRecord{r})
		return err
	}
	if err := recover(create); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*state.OperationRecord){
		"missing":   func(r *state.OperationRecord) { r.Rollback = r.Rollback[1:] },
		"empty":     func(r *state.OperationRecord) { r.Rollback = nil },
		"duplicate": func(r *state.OperationRecord) { r.Rollback[1] = r.Rollback[0] },
		"reordered": func(r *state.OperationRecord) { r.Rollback[0], r.Rollback[1] = r.Rollback[1], r.Rollback[0] },
		"unexpected-field": func(r *state.OperationRecord) {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(r.Rollback[0].Descriptor.Metadata, &m); err != nil {
				t.Fatal(err)
			}
			m["unrecognized"] = json.RawMessage("true")
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			r.Rollback[0].Descriptor.Metadata = raw
		},
		"wrong-action":  func(r *state.OperationRecord) { r.Rollback[0].Descriptor.Action = string(ownership.ActionCloseStreams) },
		"crossed-owner": func(r *state.OperationRecord) { r.Rollback[0].Descriptor.Target = strings.Repeat("e", 64) },
		"started":       func(r *state.OperationRecord) { r.Rollback[0].Started = true },
		"executed":      func(r *state.OperationRecord) { r.Rollback[0].Started = true; r.Rollback[0].Succeeded = true },
		"attempted":     func(r *state.OperationRecord) { r.Rollback[0].Attempts = 1; r.Rollback[0].LastError = "failed" },
		"cause":         func(r *state.OperationRecord) { r.RollbackCause = &rollback.Cause{} },
		"unadopted":     func(r *state.OperationRecord) { r.Receipts[0].Adopted = false },
		"incomplete":    func(r *state.OperationRecord) { r.Operation.State = operation.StateRunning },
	} {
		t.Run(name, func(t *testing.T) {
			r := create.Clone()
			change(&r)
			if recover(r) == nil {
				t.Fatal("ambiguous create inverse history accepted")
			}
		})
	}
}

// TestStorageActorRecoveryStartPairOnly joins the public writer's pair-only Running
// replay to the original create and rejects crossed process, streams, fingerprint or binding.
func TestStorageActorRecoveryStartPairOnly(t *testing.T) {
	client, create, pair := storageActorRecoveryStoreFixture(t)
	p := pair.ContainerAttempt.Clone()
	p.Attempt.Phase = domain.AttemptRunning
	p.Container.Status.Phase = domain.AttemptRunning
	pair.ContainerAttempt = p.Clone()
	var born storageActorStoredResponse
	if err := json.Unmarshal(create.Operation.Response, &born); err != nil {
		t.Fatal(err)
	}
	start := state.OperationRecord{HostProfile: state.HostProfileLinuxM2, Operation: create.Operation.Clone()}
	start.Operation.ID = "start-original"
	start.Operation.Type = operation.TypeStart
	fp, err := operation.CanonicalRequestFingerprint(map[string]string{"container_id": string(p.Container.ID)})
	if err != nil {
		t.Fatal(err)
	}
	start.Operation.Fingerprint = fp
	check := func(op state.OperationRecord, replay storageActorStoredResponse) error {
		raw, err := json.Marshal(replay)
		if err != nil {
			t.Fatal(err)
		}
		op.Operation.Response = raw
		_, err = client.recoveryClaims(context.Background(), []state.ContainerAttemptRecord{pair}, []state.OperationRecord{create, op})
		return err
	}
	for _, binding := range []*lifecycle.ContainerHostBinding{nil, born.HostBinding} {
		if err := check(start, storageActorStoredResponse{ContainerAttempt: &p, HostBinding: binding}); err != nil {
			t.Fatal(err)
		}
	}
	for name, change := range map[string]func(*state.OperationRecord, *storageActorStoredResponse){
		"crossed-host": func(_ *state.OperationRecord, r *storageActorStoredResponse) {
			other := *born.HostBinding
			other.AttemptID = "other-attempt"
			r.HostBinding = &other
		},
		"missing-pair": func(_ *state.OperationRecord, r *storageActorStoredResponse) { r.ContainerAttempt = nil },
		"wrong-phase": func(_ *state.OperationRecord, r *storageActorStoredResponse) {
			r.ContainerAttempt.Attempt.Phase = domain.AttemptCreated
			r.ContainerAttempt.Container.Status.Phase = domain.AttemptCreated
		},
		"process": func(_ *state.OperationRecord, r *storageActorStoredResponse) {
			r.ContainerAttempt.Attempt.ProcessIdentity.Handle = "replacement"
		},
		"stream": func(_ *state.OperationRecord, r *storageActorStoredResponse) {
			r.ContainerAttempt.Attempt.Streams.Stdout = "replacement"
		},
		"fingerprint": func(o *state.OperationRecord, _ *storageActorStoredResponse) {
			o.Operation.Fingerprint.SHA256 = strings.Repeat("a", 64)
		},
		"inverse-on-start": func(o *state.OperationRecord, _ *storageActorStoredResponse) { o.Rollback = create.Rollback },
	} {
		t.Run(name, func(t *testing.T) {
			original := p.Clone()
			replay := storageActorStoredResponse{ContainerAttempt: &original}
			op := start.Clone()
			change(&op, &replay)
			if check(op, replay) == nil {
				t.Fatal("crossed Start replay accepted")
			}
		})
	}
}

// nextRecoveryGenerationReceipt gives the OOM recovery tests a valid owner
// for a different generation, leaving the original cgroup receipt untouched.
func nextRecoveryGenerationReceipt(t *testing.T, group ownership.Receipt) ownership.Receipt {
	t.Helper()
	foreign := group.Clone()
	owner, err := ownership.NewOwnerKey(group.Owner.OperationID, group.Owner.Target, group.Owner.Generation+1)
	if err != nil {
		t.Fatal(err)
	}
	foreign.Owner = owner
	return foreign
}

// TestStorageActorStoppedGraphBindsOriginalOOMBaseline checks that recovered
// captured Stops carry a private copy of the original Create counters while a
// Created Attempt retains its v1 wire representation.
func TestStorageActorStoppedGraphBindsOriginalOOMBaseline(t *testing.T) {
	client, create, pair := storageActorRecoveryStoreFixture(t)
	group := create.Receipts[0]
	read := func() (storageActorGraphRequest, error) {
		return client.recoveryClaims(context.Background(), []state.ContainerAttemptRecord{pair}, []state.OperationRecord{create})
	}
	created, err := read()
	if err != nil || created.SchemaVersion != 1 || created.Claims[0].OOMBaseline != nil {
		t.Fatalf("created graph: %+v %v", created, err)
	}
	start := time.Unix(100, 0).UTC()
	outcome := domain.ExitOutcome(0, domain.EvidenceFalse, start, start.Add(time.Second), time.Second)
	pair.ContainerAttempt.Attempt.Phase = domain.AttemptStopped
	pair.ContainerAttempt.Container.Status.Phase = domain.AttemptStopped
	pair.ContainerAttempt.Attempt.Outcome = outcome
	pair.ContainerAttempt.Container.Status.Outcome = outcome.Clone()
	legacy, err := read()
	if err != nil || legacy.SchemaVersion != 1 || legacy.Claims[0].OOMBaseline != nil {
		t.Fatalf("baseline-free history must retain the original v1 comparison: %+v %v", legacy, err)
	}
	if err := legacy.Claims[0].verifyTerminalOutcome(outcome, nil); err != nil {
		t.Fatalf("identical captured original requires no attribution: %v", err)
	}
	unattributed := outcome.Clone()
	unattributed.OOM = domain.EvidenceUnknown
	if err := legacy.Claims[0].verifyTerminalOutcome(unattributed, nil); err == nil {
		t.Fatal("legacy wire inferred a missing OOM classification")
	}
	snapshot := func(receipt ownership.Receipt) providerapi.OOMSnapshot {
		t.Helper()
		s, err := providerapi.NewOOMSnapshot(providerapi.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt}, 3, 2, 0)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	baseline := snapshot(group)
	create.OOMBaseline = &baseline
	claim, err := read()
	if err != nil || claim.SchemaVersion != 2 || claim.Claims[0].OOMBaseline == &baseline || *claim.Claims[0].OOMBaseline != baseline {
		t.Fatalf("stopped graph does not retain its original baseline: %+v %v", claim, err)
	}
	wrong := group.Clone()
	wrong.EvidenceSHA256 = strings.Repeat("1", 64)
	other := snapshot(wrong)
	create.OOMBaseline = &other
	if _, err := read(); err == nil {
		t.Fatal("another signed cgroup snapshot accepted")
	}
	foreign := snapshot(nextRecoveryGenerationReceipt(t, group))
	create.OOMBaseline = &foreign
	if _, err := read(); err == nil {
		t.Fatal("another signed owner generation accepted")
	}
	create.OOMBaseline = &baseline
	baseline.OOMKill++
	if _, err := read(); err == nil {
		t.Fatal("changed counters accepted with stale digest")
	}
}

// TestStorageActorRecoveryTerminalReconstructsOriginalOOM verifies both
// independent counter outcomes; any change to the original wait, wall clock,
// signal, wall-time evidence, cgroup owner or baseline remains a rejection.
func TestStorageActorRecoveryTerminalReconstructsOriginalOOM(t *testing.T) {
	client, create, pair := storageActorRecoveryStoreFixture(t)
	claim, err := client.recoveryClaim(create, pair, state.OperationRecord{}, false)
	if err != nil {
		t.Fatal(err)
	}
	group := create.Receipts[0]
	bound := func(r ownership.Receipt, oom, killed, groupKilled uint64) providerapi.OOMSnapshot {
		t.Helper()
		s, err := providerapi.NewOOMSnapshot(providerapi.OwnedReceiptRequest{Owner: r.Owner, Receipt: r}, oom, killed, groupKilled)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	base := bound(group, 5, 2, 1)
	now := time.Unix(100, 0).UTC()
	ordinary := domain.ExitOutcome(0, domain.EvidenceUnknown, now, now.Add(time.Second), time.Second)
	signal := domain.SignalOutcome("SIGKILL", domain.EvidenceUnknown, now, now.Add(time.Second), time.Second)
	signal.WallTime = &domain.WallTimeResult{SchemaVersion: 1, LimitMilliseconds: 30000, State: domain.WallTimeReached}
	var tests = []struct {
		name    string
		raw     domain.Outcome
		current providerapi.OOMSnapshot
		want    domain.EvidenceState
	}{
		{"exit without local kill", ordinary, base, domain.EvidenceFalse},
		{"signal with local kill", signal, bound(group, 6, 3, 1), domain.EvidenceTrue},
		{"group kill", signal, bound(group, 6, 2, 2), domain.EvidenceTrue},
		{"oom without kill", ordinary, bound(group, 6, 2, 1), domain.EvidenceFalse},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			stored := test.raw.Clone()
			stored.OOM = test.want
			claim.OOMBaseline = &base
			claim.OutcomeSHA256, err = storageActorRecoveryHash(stored)
			if err != nil {
				t.Fatal(err)
			}
			sample := func() (providerapi.OOMSnapshot, error) { return test.current, nil }
			if err := claim.verifyTerminalOutcome(test.raw, sample); err != nil {
				t.Fatal(err)
			}
			if test.raw.OOM != domain.EvidenceUnknown {
				t.Fatal("immutable terminal was mutated")
			}
			known := test.raw.Clone()
			known.OOM = test.want
			if err := claim.verifyTerminalOutcome(known, nil); err != nil {
				t.Fatalf("original known wrapper classification lost: %v", err)
			}
			other := domain.EvidenceTrue
			if test.want == domain.EvidenceTrue {
				other = domain.EvidenceFalse
			}
			known.OOM = other
			if err := claim.verifyTerminalOutcome(known, sample); err == nil {
				t.Fatal("conflicting original wrapper OOM accepted")
			}
			for name, change := range map[string]func(*domain.Outcome){
				"oom": func(o *domain.Outcome) { o.OOM = other },
				"exit or signal": func(o *domain.Outcome) {
					if o.ExitCode != nil {
						*o.ExitCode = 13
					} else {
						o.Signal = "SIGTERM"
					}
				},
				"started":  func(o *domain.Outcome) { v := o.StartedAt.Add(time.Nanosecond); o.StartedAt = &v },
				"finished": func(o *domain.Outcome) { v := o.FinishedAt.Add(time.Nanosecond); o.FinishedAt = &v },
				"duration": func(o *domain.Outcome) { *o.RunningDuration += time.Nanosecond },
				"wall time": func(o *domain.Outcome) {
					if o.WallTime == nil {
						o.WallTime = &domain.WallTimeResult{SchemaVersion: 1, LimitMilliseconds: 30000, State: domain.WallTimeNotReached}
					} else {
						o.WallTime.State = domain.WallTimeNotReached
					}
				},
			} {
				t.Run("reject changed "+name, func(t *testing.T) {
					changed := stored.Clone()
					change(&changed)
					bad := claim
					bad.OutcomeSHA256, err = storageActorRecoveryHash(changed)
					if err != nil {
						t.Fatal(err)
					}
					if err := bad.verifyTerminalOutcome(test.raw, sample); err == nil {
						t.Fatal("crossed terminal approved")
					}
				})
			}
		})
	}
	claim.OOMBaseline = &base
	want := ordinary.Clone()
	want.OOM = domain.EvidenceFalse
	claim.OutcomeSHA256, err = storageActorRecoveryHash(want)
	if err != nil {
		t.Fatal(err)
	}
	foreign := nextRecoveryGenerationReceipt(t, group)
	wrongGroup := group.Clone()
	wrongGroup.EvidenceSHA256 = strings.Repeat("1", 64)
	corrupt := base
	corrupt.OOM++
	for name, bad := range map[string]providerapi.OOMSnapshot{
		"foreign generation": bound(foreign, 5, 2, 1), "foreign cgroup": bound(wrongGroup, 5, 2, 1), "tampered counters": corrupt,
		"oom regressed": bound(group, 4, 2, 1), "oom_kill regressed": bound(group, 5, 1, 1), "oom_group_kill regressed": bound(group, 5, 2, 0),
	} {
		t.Run(name, func(t *testing.T) {
			if err := claim.verifyTerminalOutcome(ordinary, func() (providerapi.OOMSnapshot, error) { return bad, nil }); err == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
	var missing *storageActorKernelInputs
	if err := claim.verifyTerminalOutcome(ordinary, missing.recoveryOOMSnapshot); err == nil {
		t.Fatal("unavailable original descriptor accepted")
	}
	unknown := domain.UnknownOutcome(domain.EvidenceUnknown)
	claim.OutcomeSHA256, err = storageActorRecoveryHash(unknown)
	if err != nil {
		t.Fatal(err)
	}
	if err := claim.verifyTerminalOutcome(unknown, nil); err == nil {
		t.Fatal("uncaptured outcome accepted with counters")
	}
	claim.OOMBaseline = nil
	if err := claim.verifyTerminalOutcome(unknown, nil); err != nil {
		t.Fatal(err)
	}
	if err := claim.verifyTerminalOutcome(ordinary, nil); err == nil {
		t.Fatal("legacy graph approved different wait evidence")
	}
	claim.OutcomeSHA256, err = storageActorRecoveryHash(ordinary)
	if err != nil {
		t.Fatal(err)
	}
	if err := claim.verifyTerminalOutcome(ordinary, nil); err != nil {
		t.Fatalf("v1 exact captured unknown OOM should stay unknown: %v", err)
	}
}
