package lifecycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
)

// workspaceSourceFixture constructs explicit backend readback without creating any directory, mount, namespace or process.
func workspaceSourceFixture(record state.WorkspaceRecord) ownership.WorkspaceSourceAuthority {
	return ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: record.Workspace.ID, Owner: record.Owner, UID: record.Workspace.Spec.UID, GID: record.Workspace.Spec.GID, StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 10, Generation: 0}, Parent: ownership.WorkspaceDirectoryIdentity{Inode: 11, Generation: ^uint32(0)}, Data: ownership.WorkspaceDirectoryIdentity{Inode: 12, Generation: 7}, FilesystemUUID: strings.Repeat("ab", 16), FilesystemType: "ext4"}
}

// readyWorkspaceFixture drives actual create/confirm transactions while supplying deterministic independent backend evidence.
func readyWorkspaceFixture(t *testing.T, c *Coordinator, sandbox domain.SandboxID, id domain.WorkspaceID) WorkspaceResult {
	t.Helper()
	request := WorkspaceCreateRequest{OperationID: operation.OperationID("workspace-create-" + id), WorkspaceID: id, Spec: domain.WorkspaceSpec{SandboxID: sandbox, UID: 1000, GID: 1001}}
	begin, err := c.BeginWorkspaceCreate(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	result, err := c.ConfirmWorkspaceCreate(context.Background(), WorkspaceConfirmCreateRequest{OperationID: request.OperationID, WorkspaceID: id, Fingerprint: begin.Fingerprint, Source: workspaceSourceFixture(*begin.Workspace)})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// workspaceContainerFixture builds explicit image-backed restricted attachment intent with no host side effect.
func workspaceContainerFixture(sandbox domain.SandboxID, workspace domain.WorkspaceID, suffix string, mode domain.WorkspaceMode) ContainerCreateRequest {
	return ContainerCreateRequest{OperationID: operation.OperationID("container-create-" + suffix), SandboxID: sandbox, ContainerID: domain.ContainerID("container-" + suffix), AttemptID: domain.AttemptID("attempt-" + suffix), ImageDigest: "sha256:" + strings.Repeat("a", 64), Process: domain.ProcessSpec{Argv: []string{"/bin/work"}, Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1001}}, Workspace: &domain.WorkspaceAttachmentSpec{WorkspaceID: workspace, Mode: mode}}
}

// readWorkspaceLeaseFixture retrieves a cloned lease through the callback-scoped public store boundary.
func readWorkspaceLeaseFixture(t *testing.T, store state.Store, id domain.AttemptID) state.WorkspaceAttachmentRecord {
	t.Helper()
	var lease state.WorkspaceAttachmentRecord
	err := store.View(context.Background(), func(reader state.Reader) error {
		var err error
		lease, err = reader.GetWorkspaceAttachment(id)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return lease
}

// checkpointWorkspaceLeaseFixture persists exactly one CAS step and returns its new revision for subsequent simulated backend facts.
func checkpointWorkspaceLeaseFixture(t *testing.T, c *Coordinator, lease state.WorkspaceAttachmentRecord) state.WorkspaceAttachmentRecord {
	t.Helper()
	result, err := c.CheckpointWorkspaceAttachment(context.Background(), WorkspaceAttachmentUpdate{Record: lease, ExpectedRevision: lease.Revision})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// workspaceReceiptFixture binds one simulated kernel role to the complete immutable lease digest, preserving provider-private evidence separation.
func workspaceReceiptFixture(t *testing.T, lease state.WorkspaceAttachmentRecord, kind ownership.Kind) *ownership.Receipt {
	t.Helper()
	digest, err := lease.BindingDigest()
	if err != nil {
		t.Fatal(err)
	}
	receipt := ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderLinux, Kind: kind, LocalID: string(kind) + "-" + lease.Owner.Token, Owner: lease.Owner, EvidenceSHA256: strings.Repeat("c", 64), Attributes: map[string]string{"workspace_binding_sha256": digest, "workspace_id": string(lease.WorkspaceID), "attempt_id": string(lease.AttemptID), "workspace_generation": strconv.FormatUint(uint64(lease.WorkspaceGeneration), 10), "target": lease.Target, "mode": string(lease.Mode)}}
	if lease.Kernel != nil {
		if kind == ownership.KindWorkspaceNamespacePin {
			receipt.Attributes["pin_intent_sha256"], _ = lease.Kernel.PinIntent.EvidenceDigest()
		}
		if kind == ownership.KindWorkspaceMount && lease.Kernel.MountIntent != nil {
			receipt.Attributes["mount_intent_sha256"], _ = lease.Kernel.MountIntent.EvidenceDigest()
		}
	}
	if err := receipt.Validate(); err != nil {
		t.Fatal(err)
	}
	return &receipt
}

// attachWorkspaceLeaseFixture simulates persisted effect intent, pin acquisition, then final mount readback as separate crash boundaries.
func attachWorkspaceLeaseFixture(t *testing.T, c *Coordinator, lease state.WorkspaceAttachmentRecord) state.WorkspaceAttachmentRecord {
	t.Helper()
	lease = beginWorkspacePinFixture(t, c, lease)
	lease.Pin = workspaceReceiptFixture(t, lease, ownership.KindWorkspaceNamespacePin)
	lease = checkpointWorkspaceLeaseFixture(t, c, lease)
	lease.Kernel.MountIntent = workspaceMountIntentFixture(t, lease)
	lease = checkpointWorkspaceLeaseFixture(t, c, lease)
	lease.Mount = workspaceReceiptFixture(t, lease, ownership.KindWorkspaceMount)
	lease.State = state.WorkspaceLeaseAttached
	return checkpointWorkspaceLeaseFixture(t, c, lease)
}

// releaseWorkspaceLeaseFixture simulates exact independent mount/pin absence after persisted release intent, never inferring it from process state.
func releaseWorkspaceLeaseFixture(t *testing.T, c *Coordinator, lease state.WorkspaceAttachmentRecord, op operation.OperationID) state.WorkspaceAttachmentRecord {
	t.Helper()
	lease = beginWorkspaceCleanupFixture(t, c, lease, op)
	if lease.Kernel != nil {
		lease.Kernel.MountAbsent = workspaceMountAbsentFixture(t, lease)
		lease = checkpointWorkspaceLeaseFixture(t, c, lease)
		lease.Kernel.PinAbsent = workspacePinAbsentFixture(t, lease)
		lease = checkpointWorkspaceLeaseFixture(t, c, lease)
	}
	digest, err := lease.BindingDigest()
	if err != nil {
		t.Fatal(err)
	}
	lease.State = state.WorkspaceLeaseReleased
	lease.Release = &state.WorkspaceAttachmentReleaseProof{OperationID: op, BindingSHA256: digest}
	if lease.EffectsStarted {
		lease.Release.MountAbsentSHA256, _ = lease.Kernel.MountAbsent.EvidenceDigest()
		lease.Release.PinAbsentSHA256, _ = lease.Kernel.PinAbsent.EvidenceDigest()
	}
	return checkpointWorkspaceLeaseFixture(t, c, lease)
}

// TestWorkspaceCreateReplayIdentityAndQueries checks first-class Workspace ownership, mismatched requests, exact resume/replay and independent read-only clones.
func TestWorkspaceCreateReplayIdentityAndQueries(t *testing.T) {
	c, store := testCoordinator(t)
	sandbox := createReadySandbox(t, c, "sandbox-workspace")
	request := WorkspaceCreateRequest{OperationID: "workspace-op", WorkspaceID: "workspace", Spec: domain.WorkspaceSpec{SandboxID: sandbox.ID, UID: 1000, GID: 1001}}
	begin, err := c.BeginWorkspaceCreate(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	resume, err := c.BeginWorkspaceCreate(context.Background(), request)
	if err != nil || resume.Resolution != operation.ResolutionResume || !reflect.DeepEqual(begin.Workspace, resume.Workspace) {
		t.Fatalf("resume=%+v %v", resume, err)
	}
	changed := request
	changed.Spec.UID++
	if _, err := c.BeginWorkspaceCreate(context.Background(), changed); !errors.Is(err, operation.ErrBindingMismatch) {
		t.Fatalf("changed replay=%v", err)
	}
	source := workspaceSourceFixture(*begin.Workspace)
	bad := source
	bad.UID++
	if _, err := c.ConfirmWorkspaceCreate(context.Background(), WorkspaceConfirmCreateRequest{OperationID: request.OperationID, WorkspaceID: request.WorkspaceID, Fingerprint: begin.Fingerprint, Source: bad}); err == nil {
		t.Fatal("foreign source accepted")
	}
	ready, err := c.ConfirmWorkspaceCreate(context.Background(), WorkspaceConfirmCreateRequest{OperationID: request.OperationID, WorkspaceID: request.WorkspaceID, Fingerprint: begin.Fingerprint, Source: source})
	if err != nil {
		t.Fatal(err)
	}
	replay, err := c.BeginWorkspaceCreate(context.Background(), request)
	if err != nil || replay.Resolution != operation.ResolutionReplay || !reflect.DeepEqual(ready.Workspace, replay.Workspace) {
		t.Fatalf("replay=%+v %v", replay, err)
	}
	replay.Workspace.Source.Data.Inode++
	queried, err := c.GetWorkspace(context.Background(), request.WorkspaceID)
	if err != nil || queried.Source.Data.Inode != source.Data.Inode {
		t.Fatalf("query aliased: %+v %v", queried, err)
	}
	other := request
	other.OperationID = "other-create"
	other.WorkspaceID = "other"
	if _, err := c.BeginWorkspaceCreate(context.Background(), other); err == nil {
		t.Fatal("second Workspace in Sandbox accepted")
	}
	if err := store.View(context.Background(), func(reader state.Reader) error {
		records, err := reader.ListWorkspaces("")
		if err == nil && len(records) != 1 {
			t.Fatal("wrong Workspace count")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// TestWorkspaceLeaseCreateCompletionDeleteAndRetention proves the full pure lifecycle, exclusive RO/RW reservation, exact kernel-proof gates and cross-Attempt source retention.
func TestWorkspaceLeaseCreateCompletionDeleteAndRetention(t *testing.T) {
	for _, mode := range []domain.WorkspaceMode{domain.WorkspaceReadWrite, domain.WorkspaceReadOnly} {
		t.Run(string(mode), func(t *testing.T) {
			c, store := testCoordinator(t)
			sandbox := createReadySandbox(t, c, "sandbox-leases")
			workspace := readyWorkspaceFixture(t, c, sandbox.ID, "workspace-leases")
			request := workspaceContainerFixture(sandbox.ID, workspace.Workspace.Workspace.ID, "one", mode)
			begin, err := c.BeginContainerCreate(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			lease := readWorkspaceLeaseFixture(t, store, request.AttemptID)
			if lease.Owner.OperationID != request.OperationID || lease.Fingerprint != begin.Fingerprint || lease.Source != *workspace.Workspace.Source {
				t.Fatal("reservation not bound to original create")
			}
			confirm := ContainerConfirmRequest{OperationID: request.OperationID, ContainerID: request.ContainerID, Fingerprint: begin.Fingerprint, Verification: testVerification(VerificationAttemptCreated, nil)}
			if _, err := c.ConfirmContainerCreate(context.Background(), confirm); err == nil {
				t.Fatal("Created before mount readback")
			}
			changed := request
			changed.Workspace = &domain.WorkspaceAttachmentSpec{WorkspaceID: request.Workspace.WorkspaceID, Mode: domain.WorkspaceReadOnly}
			if mode == domain.WorkspaceReadOnly {
				changed.Workspace.Mode = domain.WorkspaceReadWrite
			}
			if _, err := c.BeginContainerCreate(context.Background(), changed); !errors.Is(err, operation.ErrBindingMismatch) {
				t.Fatalf("mode changed fingerprint: %v", err)
			}
			lease = attachWorkspaceLeaseFixture(t, c, lease)
			if _, err := c.ConfirmContainerCreate(context.Background(), confirm); err != nil {
				t.Fatal(err)
			}
			deleteRequest := ContainerActionRequest{OperationID: "delete-one", ContainerID: request.ContainerID}
			deleting, err := c.BeginContainerDelete(context.Background(), deleteRequest)
			if err != nil {
				t.Fatal(err)
			}
			deleteConfirm := ContainerConfirmRequest{OperationID: deleteRequest.OperationID, ContainerID: request.ContainerID, Fingerprint: deleting.Fingerprint, Verification: testVerification(VerificationAttemptAbsent, nil)}
			if _, err := c.ConfirmContainerDelete(context.Background(), deleteConfirm); err == nil {
				t.Fatal("Container deletion erased occupied Workspace lease")
			}
			second := workspaceContainerFixture(sandbox.ID, workspace.Workspace.Workspace.ID, "two", domain.WorkspaceReadOnly)
			if _, err := c.BeginContainerCreate(context.Background(), second); err == nil {
				t.Fatal("Stopped Attempt released lease without proof")
			}
			if _, err := c.BeginWorkspaceDelete(context.Background(), WorkspaceDeleteRequest{OperationID: "delete-workspace", WorkspaceID: workspace.Workspace.Workspace.ID}); err == nil {
				t.Fatal("Workspace delete ignored occupied lease")
			}
			lease = releaseWorkspaceLeaseFixture(t, c, lease, deleteRequest.OperationID)
			if _, err := c.ConfirmContainerDelete(context.Background(), deleteConfirm); err != nil {
				t.Fatal(err)
			}
			retained, err := c.GetWorkspace(context.Background(), workspace.Workspace.Workspace.ID)
			if err != nil || *retained.Source != *workspace.Workspace.Source {
				t.Fatal("Attempt cleanup altered persistent source")
			}
			if _, err := c.BeginContainerCreate(context.Background(), second); err != nil {
				t.Fatal(err)
			}
			next := readWorkspaceLeaseFixture(t, store, second.AttemptID)
			if next.Source != lease.Source || next.Owner == lease.Owner {
				t.Fatal("next Attempt must reuse only source, not original attachment ownership")
			}
		})
	}
}

// TestWorkspacePartialAcquisitionCannotReleaseUnknown proves effect intent without pin/readback stays occupied and forged or incomplete absence never unlocks it.
func TestWorkspacePartialAcquisitionCannotReleaseUnknown(t *testing.T) {
	c, store := testCoordinator(t)
	sandbox := createReadySandbox(t, c, "sandbox-partial-workspace")
	workspace := readyWorkspaceFixture(t, c, sandbox.ID, "workspace-partial")
	request := workspaceContainerFixture(sandbox.ID, workspace.Workspace.Workspace.ID, "partial", domain.WorkspaceReadWrite)
	if _, err := c.BeginContainerCreate(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	lease := readWorkspaceLeaseFixture(t, store, request.AttemptID)
	lease = beginWorkspacePinFixture(t, c, lease)
	lease = beginWorkspaceCleanupFixture(t, c, lease, request.OperationID)
	for _, kind := range []string{"no-pin", "missing-mount-absence", "wrong-binding", "wrong-operation"} {
		t.Run(kind, func(t *testing.T) {
			bad := lease.Clone()
			bad.State = state.WorkspaceLeaseReleased
			digest, _ := bad.BindingDigest()
			bad.Release = &state.WorkspaceAttachmentReleaseProof{OperationID: request.OperationID, BindingSHA256: digest, MountAbsentSHA256: strings.Repeat("d", 64), PinAbsentSHA256: strings.Repeat("e", 64)}
			if kind != "no-pin" {
				bad.Pin = workspaceReceiptFixture(t, bad, ownership.KindWorkspaceNamespacePin)
			}
			if kind == "missing-mount-absence" {
				bad.Release.MountAbsentSHA256 = ""
			}
			if kind == "wrong-binding" {
				bad.Release.BindingSHA256 = strings.Repeat("f", 64)
			}
			if kind == "wrong-operation" {
				bad.Release.OperationID = "unrelated"
			}
			if _, err := c.CheckpointWorkspaceAttachment(context.Background(), WorkspaceAttachmentUpdate{Record: bad, ExpectedRevision: lease.Revision}); err == nil {
				t.Fatal("incomplete/foreign release accepted")
			}
		})
	}
	current := readWorkspaceLeaseFixture(t, store, request.AttemptID)
	if !reflect.DeepEqual(current, lease) {
		t.Fatal("failed release mutated state")
	}
}

// TestWorkspaceUIDBindingAndConcurrentDeleteReservation verifies no partial Container intent survives invalid identity and same-Tx exclusion decides attach/delete races.
func TestWorkspaceUIDBindingAndConcurrentDeleteReservation(t *testing.T) {
	for round := 0; round < 12; round++ {
		c, store := testCoordinator(t)
		sandbox := createReadySandbox(t, c, "sandbox-race-workspace")
		workspace := readyWorkspaceFixture(t, c, sandbox.ID, "workspace-race")
		request := workspaceContainerFixture(sandbox.ID, workspace.Workspace.Workspace.ID, "race", domain.WorkspaceReadWrite)
		bad := request
		bad.Process = bad.Process.Clone()
		bad.Process.Security.UID++
		if _, err := c.BeginContainerCreate(context.Background(), bad); err == nil {
			t.Fatal("mismatched data identity accepted")
		}
		if err := store.View(context.Background(), func(reader state.Reader) error {
			_, err := reader.GetOperation(request.OperationID)
			if !errors.Is(err, state.ErrNotFound) {
				return fmt.Errorf("aborted create operation retained: %v", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		results := make(chan error, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, err := c.BeginContainerCreate(context.Background(), request)
			results <- err
		}()
		go func() {
			defer wg.Done()
			<-start
			_, err := c.BeginWorkspaceDelete(context.Background(), WorkspaceDeleteRequest{OperationID: "race-delete", WorkspaceID: workspace.Workspace.Workspace.ID})
			results <- err
		}()
		close(start)
		wg.Wait()
		close(results)
		success := 0
		for err := range results {
			if err == nil {
				success++
			}
		}
		if success != 1 {
			t.Fatalf("attach/delete successes=%d", success)
		}
	}
}

// TestWorkspaceFileReopenAndExactDeleteFence retains real durable source/lease journals, read-only query bytes, and old-owner deletion proof across reopen.
func TestWorkspaceFileReopenAndExactDeleteFence(t *testing.T) {
	ctx := context.Background()
	path := secureLifecycleStatePath(t)
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	c := testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
	sandbox := createReadySandbox(t, c, "sandbox-persist-workspace")
	workspace := readyWorkspaceFixture(t, c, sandbox.ID, "workspace-persist")
	request := workspaceContainerFixture(sandbox.ID, workspace.Workspace.Workspace.ID, "persist", domain.WorkspaceReadOnly)
	if _, err := c.BeginContainerCreate(ctx, request); err != nil {
		t.Fatal(err)
	}
	lease := readWorkspaceLeaseFixture(t, store, request.AttemptID)
	lease = releaseWorkspaceLeaseFixture(t, c, lease, request.OperationID)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetWorkspace(ctx, workspace.Workspace.Workspace.ID); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("query changed FileStore")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	c = testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
	reopened := readWorkspaceLeaseFixture(t, store, request.AttemptID)
	if !reflect.DeepEqual(lease, reopened) {
		t.Fatal("reopen changed released journal")
	}
	deleting, err := c.BeginWorkspaceDelete(ctx, WorkspaceDeleteRequest{OperationID: "persistent-delete", WorkspaceID: workspace.Workspace.Workspace.ID})
	if err != nil {
		t.Fatal(err)
	}
	proof := ownership.WorkspaceSourceAbsenceProof{Authority: *deleting.DeleteAuthority, EvidenceSHA256: strings.Repeat("f", 64)}
	bad := proof
	bad.Authority.StateRevision++
	if _, err := c.ConfirmWorkspaceDelete(ctx, WorkspaceConfirmDeleteRequest{Fingerprint: deleting.Fingerprint, Proof: bad}); err == nil {
		t.Fatal("foreign deletion fence accepted")
	}
	removed, err := c.ConfirmWorkspaceDelete(ctx, WorkspaceConfirmDeleteRequest{Fingerprint: deleting.Fingerprint, Proof: proof})
	if err != nil || !removed.Removed {
		t.Fatalf("remove=%+v %v", removed, err)
	}
	replay, err := c.BeginWorkspaceDelete(ctx, WorkspaceDeleteRequest{OperationID: "persistent-delete", WorkspaceID: workspace.Workspace.Workspace.ID})
	if err != nil || replay.Resolution != operation.ResolutionReplay || !replay.Removed {
		t.Fatalf("delete replay=%+v %v", replay, err)
	}
	if _, err := c.GetWorkspace(ctx, workspace.Workspace.Workspace.ID); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("deleted query=%v", err)
	}
}

// TestWorkspaceNilFingerprintKeepsLegacyBytes ensures the optional attachment cannot change any pre-C1 canonical create request.
func TestWorkspaceNilFingerprintKeepsLegacyBytes(t *testing.T) {
	semantic := containerCreateSemantic{SandboxID: "s", ContainerID: "c", AttemptID: "a", RootFS: "root", Process: domain.ProcessSpec{Argv: []string{"/bin/sh"}}}
	encoded, err := operation.CanonicalRequestJSON(semantic)
	want := `{"attempt_id":"a","container_id":"c","process":{"argv":["/bin/sh"],"termination":{}},"rootfs":"root","sandbox_id":"s"}`
	if err != nil || string(encoded) != want {
		t.Fatalf("legacy bytes=%s %v", encoded, err)
	}
	payload, err := json.Marshal(semantic)
	if err != nil || strings.Contains(string(payload), "workspace") {
		t.Fatal("nil workspace vocabulary leaked")
	}
}

// TestWorkspaceCreateRollbackReopenAndReplay closes original failed creation only after typed absence, for both unknown partial publication and a known prepared source whose Confirm never committed.
func TestWorkspaceCreateRollbackReopenAndReplay(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		t.Run(fmt.Sprintf("prepared=%v", prepared), func(t *testing.T) {
			ctx := context.Background()
			path := secureLifecycleStatePath(t)
			store, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			c := testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
			sandbox := createReadySandbox(t, c, "sandbox-create-rollback")
			request := WorkspaceCreateRequest{OperationID: "workspace-original-create", WorkspaceID: "workspace-rollback", Spec: domain.WorkspaceSpec{SandboxID: sandbox.ID, UID: 1000, GID: 1001}}
			begin, err := c.BeginWorkspaceCreate(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.BeginWorkspaceDelete(ctx, WorkspaceDeleteRequest{OperationID: "wrong-new-delete", WorkspaceID: request.WorkspaceID}); err == nil {
				t.Fatal("new delete bypassed active original create")
			}
			cause, err := rollback.NewCause(operation.ReasonInternal, "backend preparation interrupted")
			if err != nil {
				t.Fatal(err)
			}
			rollbackRequest := WorkspaceCreateRollbackRequest{OperationID: request.OperationID, WorkspaceID: request.WorkspaceID, Fingerprint: begin.Fingerprint, Cause: cause}
			if prepared {
				source := workspaceSourceFixture(*begin.Workspace)
				rollbackRequest.PreparedSource = &source
			}
			cleanup, err := c.BeginWorkspaceCreateRollback(ctx, rollbackRequest)
			if err != nil {
				t.Fatal(err)
			}
			if cleanup.DeleteAuthority.DeleteOperationID != request.OperationID || (cleanup.DeleteAuthority.SourceSHA256 != "") != prepared {
				t.Fatal("cleanup authority changed original create/source scope")
			}
			if _, err := c.ConfirmWorkspaceCreate(ctx, WorkspaceConfirmCreateRequest{OperationID: request.OperationID, WorkspaceID: request.WorkspaceID, Fingerprint: begin.Fingerprint, Source: workspaceSourceFixture(*begin.Workspace)}); err == nil {
				t.Fatal("rollback intent reopened acquisition")
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			c = testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
			resumed, err := c.BeginWorkspaceCreateRollback(ctx, rollbackRequest)
			if err != nil || resumed.DeleteAuthority == nil || *resumed.DeleteAuthority != *cleanup.DeleteAuthority {
				t.Fatalf("rollback resume=%+v %v", resumed, err)
			}
			proof := ownership.WorkspaceSourceAbsenceProof{Authority: *cleanup.DeleteAuthority, EvidenceSHA256: strings.Repeat("f", 64)}
			bad := proof
			bad.Authority.Owner.Token = strings.Repeat("e", 64)
			if _, err := c.ConfirmWorkspaceCreateRollback(ctx, WorkspaceConfirmCreateRollbackRequest{Fingerprint: begin.Fingerprint, Proof: bad}); err == nil {
				t.Fatal("foreign source absence accepted")
			}
			retained, err := c.GetWorkspace(ctx, request.WorkspaceID)
			if err != nil || retained.Workspace.Phase != domain.WorkspaceDeleting {
				t.Fatal("failed cleanup lost occupied data intent")
			}
			if len(before) == 0 {
				t.Fatal("empty durable fixture")
			}
			result, err := c.ConfirmWorkspaceCreateRollback(ctx, WorkspaceConfirmCreateRollbackRequest{Fingerprint: begin.Fingerprint, Proof: proof})
			if err != nil || !result.Removed || result.Operation.State != operation.StateFailed || result.Operation.Reason != cause.Reason {
				t.Fatalf("failed create completion=%+v %v", result, err)
			}
			replay, err := c.BeginWorkspaceCreate(ctx, request)
			if err != nil || replay.Resolution != operation.ResolutionReplay || replay.Operation.State != operation.StateFailed || !replay.Removed {
				t.Fatalf("failed exact replay=%+v %v", replay, err)
			}
			if _, err := c.GetWorkspace(ctx, request.WorkspaceID); !errors.Is(err, state.ErrNotFound) {
				t.Fatal("failed creation metadata not removed after exact absence")
			}
			newRequest := request
			newRequest.OperationID = "new-workspace-create"
			replacement, err := c.BeginWorkspaceCreate(ctx, newRequest)
			if err != nil {
				t.Fatal(err)
			}
			if replacement.Workspace.Owner == cleanup.Workspace.Owner {
				t.Fatal("new incarnation reused failed owner")
			}
			if _, err := c.ConfirmWorkspaceCreateRollback(ctx, WorkspaceConfirmCreateRollbackRequest{Fingerprint: begin.Fingerprint, Proof: proof}); err != nil {
				t.Fatal(err)
			}
			current, err := c.GetWorkspace(ctx, request.WorkspaceID)
			if err != nil || current.Owner != replacement.Workspace.Owner {
				t.Fatal("old exact rollback replay deleted replacement")
			}
		})
	}
}

// TestWorkspaceRollbackFencesLateAcquisition commits the real original-create rollback first, then rejects delayed effect-intent, pin and mount callbacks without releasing the occupied lease.
func TestWorkspaceRollbackFencesLateAcquisition(t *testing.T) {
	ctx := context.Background()
	c, store := testCoordinator(t)
	sandbox := createReadySandbox(t, c, "sandbox-late-workspace")
	workspace := readyWorkspaceFixture(t, c, sandbox.ID, "workspace-late")
	request := workspaceContainerFixture(sandbox.ID, workspace.Workspace.Workspace.ID, "late", domain.WorkspaceReadWrite)
	begin, err := c.BeginContainerCreate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	lease := readWorkspaceLeaseFixture(t, store, request.AttemptID)
	cause, _ := rollback.NewCause(operation.ReasonInternal, "create was cancelled before attachment")
	if _, err := c.CheckpointOperation(ctx, CheckpointRequest{OperationID: request.OperationID, Target: lease.Owner.Target, Fingerprint: begin.Fingerprint, Stage: operation.StageRollback, RollbackCause: &cause}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"effect-intent", "pin", "mount"} {
		t.Run(step, func(t *testing.T) {
			late := lease.Clone()
			late.EffectsStarted = true
			if step != "effect-intent" {
				late.Pin = workspaceReceiptFixture(t, late, ownership.KindWorkspaceNamespacePin)
			}
			if step == "mount" {
				late.Mount = workspaceReceiptFixture(t, late, ownership.KindWorkspaceMount)
				late.State = state.WorkspaceLeaseAttached
			}
			if _, err := c.CheckpointWorkspaceAttachment(ctx, WorkspaceAttachmentUpdate{Record: late, ExpectedRevision: lease.Revision}); err == nil {
				t.Fatal("late backend callback escaped rollback fence")
			}
			if err := store.Update(ctx, func(tx state.Tx) error { _, err := tx.PutWorkspaceAttachment(late, lease.Revision); return err }); err == nil {
				t.Fatal("direct state transaction escaped rollback fence")
			}
		})
	}
	if current := readWorkspaceLeaseFixture(t, store, request.AttemptID); !reflect.DeepEqual(current, lease) {
		t.Fatal("rejected late acquisition changed lease")
	}
	releaseWorkspaceLeaseFixture(t, c, lease, request.OperationID)
}

// rewriteWorkspaceFileFixture changes one exact serialized record while retaining real FileStore field order and recomputing its checksum, so rejection must come from semantic recovery checks.
func rewriteWorkspaceFileFixture(t *testing.T, path string, before, after any) []byte {
	t.Helper()
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		SchemaVersion uint32          `json:"schema_version"`
		Payload       json.RawMessage `json:"payload"`
		PayloadSHA256 string          `json:"payload_sha256"`
	}
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	old, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := json.Marshal(after)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(envelope.Payload, old) != 1 {
		t.Fatal("fixture replacement must select exactly one actual record")
	}
	envelope.Payload = bytes.Replace(envelope.Payload, old, updated, 1)
	envelope.PayloadSHA256 = fmt.Sprintf("%x", sha256.Sum256(envelope.Payload))
	encoded, err = json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	return encoded
}

// assertWorkspaceFileRejectedFixture requires semantic rejection of a checksum-valid fixture and proves failed recovery does not rewrite the evidence.
func assertWorkspaceFileRejectedFixture(t *testing.T, path string, encoded []byte) {
	t.Helper()
	store, err := state.NewFileStore(path)
	if err == nil {
		_ = store.Close()
		t.Fatal("inconsistent Workspace FileStore reopened")
	}
	if strings.Contains(err.Error(), "checksum") || !strings.Contains(strings.ToLower(err.Error()), "workspace") {
		t.Fatalf("expected Workspace semantic rejection, got %v", err)
	}
	retained, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(retained, encoded) {
		t.Fatalf("failed recovery changed evidence: %v", err)
	}
}

// TestWorkspaceHistoricalReplayBindsOriginalOperation rejects foreign but individually valid terminal payloads after resource deletion and preserves exact old replay across same-ID reuse.
func TestWorkspaceHistoricalReplayBindsOriginalOperation(t *testing.T) {
	ctx := context.Background()
	path := secureLifecycleStatePath(t)
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	c := testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
	sandbox := createReadySandbox(t, c, "sandbox-history")
	foreignSandbox := createReadySandbox(t, c, "sandbox-foreign-history")
	original := readyWorkspaceFixture(t, c, sandbox.ID, "workspace-history")
	foreign := readyWorkspaceFixture(t, c, foreignSandbox.ID, "workspace-foreign-history")
	deleting, err := c.BeginWorkspaceDelete(ctx, WorkspaceDeleteRequest{OperationID: "history-delete", WorkspaceID: original.Workspace.Workspace.ID})
	if err != nil {
		t.Fatal(err)
	}
	proof := ownership.WorkspaceSourceAbsenceProof{Authority: *deleting.DeleteAuthority, EvidenceSHA256: strings.Repeat("f", 64)}
	if _, err := c.ConfirmWorkspaceDelete(ctx, WorkspaceConfirmDeleteRequest{Fingerprint: deleting.Fingerprint, Proof: proof}); err != nil {
		t.Fatal(err)
	}
	var createOp, deleteOp state.OperationRecord
	if err := store.View(ctx, func(reader state.Reader) error {
		var err error
		createOp, err = reader.GetOperation(original.Operation.ID)
		if err != nil {
			return err
		}
		deleteOp, err = reader.GetOperation(deleting.Operation.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	originalBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"foreign-create", "foreign-delete", "mixed-null", "wrong-owner", "wrong-fingerprint"} {
		t.Run(scenario, func(t *testing.T) {
			if err := os.WriteFile(path, originalBytes, 0600); err != nil {
				t.Fatal(err)
			}
			before, after := createOp.Clone(), createOp.Clone()
			switch scenario {
			case "foreign-create":
				after.Operation.Response, _ = json.Marshal(workspaceResponse{Workspace: foreign.Workspace})
			case "foreign-delete":
				before, after = deleteOp.Clone(), deleteOp.Clone()
				bad := proof
				bad.Authority.WorkspaceID = foreign.Workspace.Workspace.ID
				bad.Authority.Owner = foreign.Workspace.Owner
				if err := bad.Validate(); err != nil {
					t.Fatal(err)
				}
				after.Operation.Response, _ = json.Marshal(workspaceResponse{Removed: true, Absence: &bad})
			case "mixed-null":
				after.Operation.Response = append(bytes.TrimSuffix(after.Operation.Response, []byte("}")), []byte(`,"absence":null}`)...)
			case "wrong-owner":
				wrong := original.Workspace.Clone()
				wrong.Owner, err = ownership.NewOwnerKey("foreign-operation", wrong.Owner.Target, wrong.Owner.Generation)
				if err != nil {
					t.Fatal(err)
				}
				wrong.Source.Owner = wrong.Owner
				if err := wrong.Validate(); err != nil {
					t.Fatal(err)
				}
				after.Operation.Response, _ = json.Marshal(workspaceResponse{Workspace: &wrong})
			case "wrong-fingerprint":
				wrong := original.Workspace.Clone()
				wrong.Workspace.Spec.UID++
				wrong.Source.UID++
				wrong.Fingerprint, _ = operation.CanonicalRequestFingerprint(workspaceCreateSemantic{wrong.Workspace.ID, wrong.Workspace.Spec})
				if err := wrong.Validate(); err != nil {
					t.Fatal(err)
				}
				after.Operation.Response, _ = json.Marshal(workspaceResponse{Workspace: &wrong})
			}
			if _, err := workspaceResultFromRecord(operation.ResolutionReplay, after); err == nil {
				t.Fatal("lifecycle decoded a foreign Workspace replay")
			}
			encoded := rewriteWorkspaceFileFixture(t, path, before, after)
			assertWorkspaceFileRejectedFixture(t, path, encoded)
		})
	}
	if err := os.WriteFile(path, originalBytes, 0600); err != nil {
		t.Fatal(err)
	}
	store, err = state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	c = testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
	newRequest := WorkspaceCreateRequest{OperationID: "new-history-create", WorkspaceID: original.Workspace.Workspace.ID, Spec: original.Workspace.Workspace.Spec}
	newer, err := c.BeginWorkspaceCreate(ctx, newRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ConfirmWorkspaceCreate(ctx, WorkspaceConfirmCreateRequest{OperationID: newRequest.OperationID, WorkspaceID: newRequest.WorkspaceID, Fingerprint: newer.Fingerprint, Source: workspaceSourceFixture(*newer.Workspace)}); err != nil {
		t.Fatal(err)
	}
	replay, err := c.BeginWorkspaceCreate(ctx, WorkspaceCreateRequest{OperationID: original.Operation.ID, WorkspaceID: newRequest.WorkspaceID, Spec: newRequest.Spec})
	if err != nil || replay.Workspace.Owner != original.Workspace.Owner {
		t.Fatalf("old response lost original owner: %+v %v", replay, err)
	}
	current, err := c.GetWorkspace(ctx, newRequest.WorkspaceID)
	if err != nil || current.Owner != newer.Workspace.Owner {
		t.Fatalf("old replay changed new incarnation: %+v %v", current, err)
	}
	noopRequest := newRequest
	noopRequest.OperationID = "history-noop-create"
	noop, err := c.BeginWorkspaceCreate(ctx, noopRequest)
	if err != nil || noop.Operation.Result != operation.ResultNoop || noop.Workspace.Owner != current.Owner {
		t.Fatalf("legitimate original-owner no-op rejected: %+v %v", noop, err)
	}
}

// TestWorkspaceAttemptPhaseAndActiveDeleteGraph preserves legal phase edges and event generations inside rejected transactions, so the Workspace lease graph itself must reject premature Created/Running publication; it also fences old delete authority and inconsistent reopen data.
func TestWorkspaceAttemptPhaseAndActiveDeleteGraph(t *testing.T) {
	ctx := context.Background()
	path := secureLifecycleStatePath(t)
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	c := testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
	sandbox := createReadySandbox(t, c, "sandbox-graph")
	workspace := readyWorkspaceFixture(t, c, sandbox.ID, "workspace-graph")
	oldDelete, err := c.BeginWorkspaceDelete(ctx, WorkspaceDeleteRequest{OperationID: "graph-old-delete", WorkspaceID: workspace.Workspace.Workspace.ID})
	if err != nil {
		t.Fatal(err)
	}
	oldProof := ownership.WorkspaceSourceAbsenceProof{Authority: *oldDelete.DeleteAuthority, EvidenceSHA256: strings.Repeat("e", 64)}
	if err := store.Update(ctx, func(tx state.Tx) error {
		return tx.DeleteWorkspace(workspace.Workspace.Workspace.ID, oldDelete.Workspace.Revision, oldProof)
	}); err == nil {
		t.Fatal("resource deletion left active operation dangling")
	}
	if _, err := c.ConfirmWorkspaceDelete(ctx, WorkspaceConfirmDeleteRequest{Fingerprint: oldDelete.Fingerprint, Proof: oldProof}); err != nil {
		t.Fatal(err)
	}
	newRequest := WorkspaceCreateRequest{OperationID: "graph-new-create", WorkspaceID: workspace.Workspace.Workspace.ID, Spec: workspace.Workspace.Workspace.Spec}
	fresh, err := c.BeginWorkspaceCreate(ctx, newRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ConfirmWorkspaceCreate(ctx, WorkspaceConfirmCreateRequest{OperationID: newRequest.OperationID, WorkspaceID: newRequest.WorkspaceID, Fingerprint: fresh.Fingerprint, Source: workspaceSourceFixture(*fresh.Workspace)}); err != nil {
		t.Fatal(err)
	}
	deleting, err := c.BeginWorkspaceDelete(ctx, WorkspaceDeleteRequest{OperationID: "graph-new-delete", WorkspaceID: newRequest.WorkspaceID})
	if err != nil {
		t.Fatal(err)
	}
	stale := *deleting.DeleteAuthority
	stale.DeleteOperationID = oldDelete.Operation.ID
	staleProof := ownership.WorkspaceSourceAbsenceProof{Authority: stale, EvidenceSHA256: strings.Repeat("e", 64)}
	if err := store.Update(ctx, func(tx state.Tx) error {
		return tx.DeleteWorkspace(newRequest.WorkspaceID, deleting.Workspace.Revision, staleProof)
	}); err == nil {
		t.Fatal("completed old delete operation acquired current incarnation")
	}
	proof := ownership.WorkspaceSourceAbsenceProof{Authority: *deleting.DeleteAuthority, EvidenceSHA256: strings.Repeat("e", 64)}
	if _, err := c.ConfirmWorkspaceDelete(ctx, WorkspaceConfirmDeleteRequest{Fingerprint: deleting.Fingerprint, Proof: proof}); err != nil {
		t.Fatal(err)
	}
	workspace = readyWorkspaceFixture(t, c, sandbox.ID, "workspace-phase")
	request := workspaceContainerFixture(sandbox.ID, workspace.Workspace.Workspace.ID, "phase", domain.WorkspaceReadOnly)
	begin, err := c.BeginContainerCreate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	beforeRejectedTransactions, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []domain.AttemptPhase{domain.AttemptCreated, domain.AttemptRunning} {
		err := store.Update(ctx, func(tx state.Tx) error {
			pair, err := tx.GetContainerAttempt(request.ContainerID)
			if err != nil {
				return err
			}
			if err := pair.ContainerAttempt.Transition(domain.AttemptCreated, pair.ContainerAttempt.Attempt.Outcome); err != nil {
				t.Fatal(err)
			}
			// Each legal edge must reach the transaction view before its next edge or generation-bound event.
			pair, err = tx.PutContainerAttempt(pair, pair.Revision)
			if err != nil {
				t.Fatal(err)
			}
			if phase == domain.AttemptRunning {
				if err := pair.ContainerAttempt.SetProcessIdentity(testIdentity()); err != nil {
					t.Fatal(err)
				}
				if err := pair.ContainerAttempt.Transition(phase, pair.ContainerAttempt.Attempt.Outcome); err != nil {
					t.Fatal(err)
				}
				pair, err = tx.PutContainerAttempt(pair, pair.Revision)
				if err != nil {
					t.Fatal(err)
				}
			}
			event, err := appendOperationEvent(tx, begin.Operation, operation.StagePersistIntent, operation.ResultPending, c.clock.Now(), nil, domain.InitialGeneration, domain.InitialGeneration, nil, containerEventResources(pair.ContainerAttempt)...)
			if err != nil {
				t.Fatal(err)
			}
			if err := pair.ContainerAttempt.SetLastObservation(domain.LifecycleObservation{OperationID: string(event.OperationID), EventSequence: uint64(event.Sequence), Reason: string(event.Reason)}); err != nil {
				t.Fatal(err)
			}
			_, err = tx.PutContainerAttempt(pair, pair.Revision)
			return err
		})
		if !errors.Is(err, state.ErrInvariantViolation) || !strings.Contains(err.Error(), "created or running Attempt lacks attached workspace") {
			t.Fatalf("direct transaction %s attachment gate: %v", phase, err)
		}
		afterRejectedTransaction, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(beforeRejectedTransactions, afterRejectedTransaction) {
			t.Fatalf("rejected %s transaction changed durable state: %v", phase, err)
		}
	}
	lease := attachWorkspaceLeaseFixture(t, c, readWorkspaceLeaseFixture(t, store, request.AttemptID))
	if _, err := c.ConfirmContainerCreate(ctx, ContainerConfirmRequest{OperationID: request.OperationID, ContainerID: request.ContainerID, Fingerprint: begin.Fingerprint, Verification: testVerification(VerificationAttemptCreated, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	bad := lease.Clone()
	bad.State, bad.EffectsStarted, bad.Pin, bad.Mount, bad.Kernel = state.WorkspaceLeaseReserved, false, nil, nil, nil
	if err := bad.Validate(); err != nil {
		t.Fatal(err)
	}
	encoded := rewriteWorkspaceFileFixture(t, path, lease, bad)
	assertWorkspaceFileRejectedFixture(t, path, encoded)
}

// TestWorkspaceConflictReplayRemainsDurable preserves the common operation conflict contract without treating its envelope as a successful Workspace result.
func TestWorkspaceConflictReplayRemainsDurable(t *testing.T) {
	c, store := testCoordinator(t)
	sandbox := createReadySandbox(t, c, "sandbox-conflict-workspace")
	request := WorkspaceCreateRequest{OperationID: "workspace-active", WorkspaceID: "workspace-conflict", Spec: domain.WorkspaceSpec{SandboxID: sandbox.ID, UID: 1000, GID: 1001}}
	if _, err := c.BeginWorkspaceCreate(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	request.OperationID = "workspace-conflict"
	for replay := 0; replay < 2; replay++ {
		result, err := c.BeginWorkspaceCreate(context.Background(), request)
		if err == nil || result.Operation.State != operation.StateFailed || result.Operation.Reason != operation.ReasonConflict || result.Workspace != nil {
			t.Fatalf("conflict lost committed result: %+v %v", result, err)
		}
	}
	if err := store.View(context.Background(), func(reader state.Reader) error {
		op, err := reader.GetOperation(request.OperationID)
		if err == nil && op.Operation.State != operation.StateFailed {
			t.Fatal("conflict response was not durable")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
