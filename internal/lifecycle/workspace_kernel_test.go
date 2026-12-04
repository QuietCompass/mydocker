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
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
)

// TestWorkspaceKernelCleanupPersistsEveryBoundary exercises real FileStore reopen after each permission/readback/cleanup CAS, including failure before a pin ever existed.
func TestWorkspaceKernelCleanupPersistsEveryBoundary(t *testing.T) {
	for _, mounted := range []bool{false, true} {
		name := "pin_not_created"
		if mounted {
			name = "mount_acquired"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			path := secureLifecycleStatePath(t)
			store, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = store.Close() }()
			c := testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
			sandbox := createReadySandbox(t, c, "sandbox-kernel")
			workspace := readyWorkspaceFixture(t, c, sandbox.ID, "workspace-kernel")
			request := workspaceContainerFixture(sandbox.ID, workspace.Workspace.Workspace.ID, "kernel", domain.WorkspaceReadOnly)
			if _, err := c.BeginContainerCreate(ctx, request); err != nil {
				t.Fatal(err)
			}
			lease := readWorkspaceLeaseFixture(t, store, request.AttemptID)
			binding, _ := lease.BindingDigest()
			if _, err := c.RediscoverWorkspaceAttachment(ctx, WorkspaceAttachmentUpdate{Record: lease, ExpectedRevision: lease.Revision}); err == nil {
				t.Fatal("read-only rediscovery advanced an unused reservation")
			}
			coalesced := lease.Clone()
			coalesced.EffectsStarted = true
			coalesced.Kernel = &state.WorkspaceAttachmentKernelJournal{SchemaVersion: 1, PinIntent: workspacePinIntentFixture(t, coalesced)}
			coalesced.Pin = workspaceReceiptFixture(t, coalesced, ownership.KindWorkspaceNamespacePin)
			if _, err := c.CheckpointWorkspaceAttachment(ctx, WorkspaceAttachmentUpdate{Record: coalesced, ExpectedRevision: lease.Revision}); err == nil {
				t.Fatal("pin acquisition did not require a separately durable permission")
			}
			reopen := func() {
				t.Helper()
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				store, err = state.NewFileStore(path)
				if err != nil {
					t.Fatal(err)
				}
				c = testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
				got := readWorkspaceLeaseFixture(t, store, request.AttemptID)
				actual, _ := got.BindingDigest()
				if !reflect.DeepEqual(got, lease) || actual != binding {
					t.Fatal("reopen changed immutable binding or kernel journal")
				}
			}
			lease = beginWorkspacePinFixture(t, c, lease)
			reopen()
			if mounted {
				lease.Pin = workspaceReceiptFixture(t, lease, ownership.KindWorkspaceNamespacePin)
				lease = checkpointWorkspaceLeaseFixture(t, c, lease)
				reopen()
				lease.Kernel.MountIntent = workspaceMountIntentFixture(t, lease)
				coalesced = lease.Clone()
				coalesced.Mount = workspaceReceiptFixture(t, coalesced, ownership.KindWorkspaceMount)
				if _, err := c.CheckpointWorkspaceAttachment(ctx, WorkspaceAttachmentUpdate{Record: coalesced, ExpectedRevision: lease.Revision}); err == nil {
					t.Fatal("mount acquisition did not require a separately durable permission")
				}
				lease = checkpointWorkspaceLeaseFixture(t, c, lease)
				reopen()
				lease.Mount = workspaceReceiptFixture(t, lease, ownership.KindWorkspaceMount)
				lease.State = state.WorkspaceLeaseAttached
				lease = checkpointWorkspaceLeaseFixture(t, c, lease)
				reopen()
			}
			cleanupRequest := WorkspaceAttachmentCleanupRequest{OperationID: request.OperationID, ContainerID: request.ContainerID, AttemptID: request.AttemptID}
			if _, err := c.BeginWorkspaceAttachmentCleanup(ctx, cleanupRequest); err == nil {
				t.Fatal("cleanup authorized before original rollback")
			}
			lease = beginWorkspaceCleanupFixture(t, c, lease, request.OperationID)
			reopen()
			before, _ := os.ReadFile(path)
			replay, err := c.BeginWorkspaceAttachmentCleanup(ctx, cleanupRequest)
			if err != nil || !reflect.DeepEqual(replay, lease) {
				t.Fatalf("cleanup resume changed fence: %v", err)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("cleanup resume rewrote state")
			}
			bad := cleanupRequest
			bad.AttemptID = "attempt-other"
			if _, err := c.BeginWorkspaceAttachmentCleanup(ctx, bad); err == nil {
				t.Fatal("foreign Attempt cleanup accepted")
			}
			combined := lease.Clone()
			combined.Kernel.MountAbsent = workspaceMountAbsentFixture(t, combined)
			combined.Kernel.PinAbsent = workspacePinAbsentFixture(t, combined)
			if _, err := c.CheckpointWorkspaceAttachment(ctx, WorkspaceAttachmentUpdate{Record: combined, ExpectedRevision: lease.Revision}); err == nil {
				t.Fatal("unpin authorized without separately durable mount absence")
			}
			lease.Kernel.MountAbsent = workspaceMountAbsentFixture(t, lease)
			for _, mutate := range []func(*ownership.WorkspaceMountAbsenceProof){
				func(p *ownership.WorkspaceMountAbsenceProof) { p.CleanupIntentSHA256 = strings.Repeat("f", 64) },
				func(p *ownership.WorkspaceMountAbsenceProof) { p.SourceSHA256 = strings.Repeat("f", 64) },
				func(p *ownership.WorkspaceMountAbsenceProof) { p.TargetMountNamespace.Inode++ },
				func(p *ownership.WorkspaceMountAbsenceProof) { p.HostMountNamespace.Inode++ },
				func(p *ownership.WorkspaceMountAbsenceProof) {
					p.ObservationBootID = "33333333-2222-3333-4444-555555555555"
				},
			} {
				bad := lease.Clone()
				mutate(bad.Kernel.MountAbsent)
				if _, err := c.CheckpointWorkspaceAttachment(ctx, WorkspaceAttachmentUpdate{Record: bad, ExpectedRevision: lease.Revision}); err == nil {
					t.Fatal("mount absence accepted changed cleanup/source/namespace authority")
				}
			}
			if mounted {
				bad := lease.Clone()
				bad.Kernel.MountAbsent.Method = ownership.WorkspaceMountNeverAuthorized
				bad.Kernel.MountAbsent.MountTableComplete, bad.Kernel.MountAbsent.TargetAbsent, bad.Kernel.MountAbsent.SourceMountsAbsent = false, false, false
				if _, err := c.CheckpointWorkspaceAttachment(ctx, WorkspaceAttachmentUpdate{Record: bad, ExpectedRevision: lease.Revision}); err == nil {
					t.Fatal("authorized mount replaced by a never-authorized claim")
				}
			}
			lease = checkpointWorkspaceLeaseFixture(t, c, lease)
			reopen()
			if !mounted && (lease.Pin != nil || lease.Mount != nil || lease.Kernel.MountAbsent.Method != ownership.WorkspaceMountNeverAuthorized) {
				t.Fatal("failure before pin invented an acquisition receipt")
			}
			combined = lease.Clone()
			combined.Kernel.PinAbsent = workspacePinAbsentFixture(t, combined)
			combined.State = state.WorkspaceLeaseReleased
			m, _ := combined.Kernel.MountAbsent.EvidenceDigest()
			p, _ := combined.Kernel.PinAbsent.EvidenceDigest()
			combined.Release = &state.WorkspaceAttachmentReleaseProof{OperationID: request.OperationID, BindingSHA256: binding, MountAbsentSHA256: m, PinAbsentSHA256: p}
			if _, err := c.CheckpointWorkspaceAttachment(ctx, WorkspaceAttachmentUpdate{Record: combined, ExpectedRevision: lease.Revision}); err == nil {
				t.Fatal("release bypassed durable pin absence")
			}
			lease.Kernel.PinAbsent = workspacePinAbsentFixture(t, lease)
			lease = checkpointWorkspaceLeaseFixture(t, c, lease)
			reopen()
			lease.State, lease.Release = combined.State, combined.Release
			lease = checkpointWorkspaceLeaseFixture(t, c, lease)
			reopen()
			if lease.State != state.WorkspaceLeaseReleased {
				t.Fatal("complete cleanup kept lease occupied")
			}
		})
	}
}

// TestWorkspaceKernelRediscoveryDoesNotAuthorizeLateEffects separates recovery of a lost existing receipt from new mount permission after rollback.
func TestWorkspaceKernelRediscoveryDoesNotAuthorizeLateEffects(t *testing.T) {
	for _, mountAuthorized := range []bool{false, true} {
		name := "lost_pin_receipt"
		if mountAuthorized {
			name = "lost_mount_receipt"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			c, store := testCoordinator(t)
			sandbox := createReadySandbox(t, c, "sandbox-rediscover")
			workspace := readyWorkspaceFixture(t, c, sandbox.ID, "workspace-rediscover")
			request := workspaceContainerFixture(sandbox.ID, workspace.Workspace.Workspace.ID, "rediscover", domain.WorkspaceReadWrite)
			if _, err := c.BeginContainerCreate(ctx, request); err != nil {
				t.Fatal(err)
			}
			lease := beginWorkspacePinFixture(t, c, readWorkspaceLeaseFixture(t, store, request.AttemptID))
			if mountAuthorized {
				lease.Pin = workspaceReceiptFixture(t, lease, ownership.KindWorkspaceNamespacePin)
				lease = checkpointWorkspaceLeaseFixture(t, c, lease)
				lease.Kernel.MountIntent = workspaceMountIntentFixture(t, lease)
				lease = checkpointWorkspaceLeaseFixture(t, c, lease)
			}
			lease = beginWorkspaceCleanupFixture(t, c, lease, request.OperationID)
			observed := lease.Clone()
			if mountAuthorized {
				observed.Mount = workspaceReceiptFixture(t, observed, ownership.KindWorkspaceMount)
			} else {
				observed.Pin = workspaceReceiptFixture(t, observed, ownership.KindWorkspaceNamespacePin)
			}
			update := WorkspaceAttachmentUpdate{Record: observed, ExpectedRevision: lease.Revision}
			if _, err := c.CheckpointWorkspaceAttachment(ctx, update); err == nil {
				t.Fatal("ordinary acquisition callback ran after cleanup fence")
			}
			recovered, err := c.RediscoverWorkspaceAttachment(ctx, update)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(recovered.Kernel, lease.Kernel) || recovered.State != state.WorkspaceLeaseReleasePending {
				t.Fatal("rediscovery changed acquisition authority")
			}
			if !mountAuthorized {
				bad := recovered.Clone()
				bad.Kernel.MountIntent = workspaceMountIntentFixture(t, bad)
				for _, checkpoint := range []func(context.Context, WorkspaceAttachmentUpdate) (state.WorkspaceAttachmentRecord, error){c.CheckpointWorkspaceAttachment, c.RediscoverWorkspaceAttachment} {
					if _, err := checkpoint(ctx, WorkspaceAttachmentUpdate{Record: bad, ExpectedRevision: recovered.Revision}); err == nil {
						t.Fatal("cleanup invented a new mount permission")
					}
				}
			}
			if _, err := c.RediscoverWorkspaceAttachment(ctx, update); !errors.Is(err, state.ErrRevisionConflict) {
				t.Fatalf("stale rediscovery CAS=%v", err)
			}
			clone := recovered.Clone()
			clone.Kernel.PinIntent.PinKey = "changed"
			if reflect.DeepEqual(clone.Kernel.PinIntent, readWorkspaceLeaseFixture(t, store, request.AttemptID).Kernel.PinIntent) {
				t.Fatal("query cloned journal aliased store")
			}
			_ = releaseWorkspaceLeaseFixture(t, c, recovered, request.OperationID)
		})
	}
}

// TestWorkspaceV11EffectsRemainUnknownAfterMigration loads real v11 checksum
// bytes through current FileStore migration without inventing intents or Executor leases;
// only unused reservations may begin the v12 acquisition protocol.
func TestWorkspaceV11EffectsRemainUnknownAfterMigration(t *testing.T) {
	for _, effects := range []bool{false, true} {
		name := "unused"
		if effects {
			name = "effects_unknown"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			path := secureLifecycleStatePath(t)
			store, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			c := testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
			sandbox := createReadySandbox(t, c, "sandbox-migrate")
			workspace := readyWorkspaceFixture(t, c, sandbox.ID, "workspace-migrate")
			request := workspaceContainerFixture(sandbox.ID, workspace.Workspace.Workspace.ID, "migrate", domain.WorkspaceReadOnly)
			begin, err := c.BeginContainerCreate(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			lease := readWorkspaceLeaseFixture(t, store, request.AttemptID)
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			legacy := lease.Clone()
			legacy.EffectsStarted = effects
			encoded := rewriteWorkspaceFileFixture(t, path, lease, legacy)
			encoded = workspaceV11EnvelopeFixture(t, encoded)
			if err := os.WriteFile(path, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			store, err = state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var envelope struct {
				SchemaVersion uint32 `json:"schema_version"`
			}
			if err := json.Unmarshal(raw, &envelope); err != nil || envelope.SchemaVersion != state.CurrentFileSchemaVersion {
				t.Fatalf("migrated schema=%d, want %d: %v", envelope.SchemaVersion, state.CurrentFileSchemaVersion, err)
			}
			c = testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
			got := readWorkspaceLeaseFixture(t, store, request.AttemptID)
			if !reflect.DeepEqual(got, legacy) || got.Kernel != nil {
				t.Fatal("migration fabricated namespace authority")
			}
			resumed, err := c.BeginContainerCreate(ctx, request)
			if err != nil || resumed.Fingerprint != begin.Fingerprint || resumed.Resolution != operation.ResolutionResume {
				t.Fatalf("migration changed original binding: %v", err)
			}
			if !effects {
				_ = beginWorkspacePinFixture(t, c, got)
				return
			}
			bad := got.Clone()
			bad.Kernel = &state.WorkspaceAttachmentKernelJournal{SchemaVersion: 1, PinIntent: workspacePinIntentFixture(t, bad)}
			if _, err := c.CheckpointWorkspaceAttachment(ctx, WorkspaceAttachmentUpdate{Record: bad, ExpectedRevision: got.Revision}); !errors.Is(err, state.ErrWorkspaceKernelUnknown) {
				t.Fatalf("legacy adoption=%v", err)
			}
			cause, _ := rollback.NewCause(operation.ReasonInternal, "legacy effects require external recovery")
			if _, err := c.CheckpointOperation(ctx, CheckpointRequest{OperationID: request.OperationID, Target: got.Owner.Target, Fingerprint: got.Fingerprint, Stage: operation.StageRollback, RollbackCause: &cause}); err != nil {
				t.Fatal(err)
			}
			if _, err := c.BeginWorkspaceAttachmentCleanup(ctx, WorkspaceAttachmentCleanupRequest{OperationID: request.OperationID, ContainerID: request.ContainerID, AttemptID: request.AttemptID}); !errors.Is(err, state.ErrWorkspaceKernelUnknown) {
				t.Fatalf("legacy absence inferred=%v", err)
			}
			if _, err := c.BeginWorkspaceDelete(ctx, WorkspaceDeleteRequest{OperationID: "delete-unknown", WorkspaceID: got.WorkspaceID}); err == nil {
				t.Fatal("unknown lease did not block Workspace deletion")
			}

		})
	}
}

// workspaceV11EnvelopeFixture removes only the empty v17 reservation field,
// preserving historical payload ordering and hashing the actual v11 bytes.
func workspaceV11EnvelopeFixture(t *testing.T, raw []byte) []byte {
	t.Helper()
	var envelope struct {
		SchemaVersion uint32          `json:"schema_version"`
		Payload       json.RawMessage `json:"payload"`
		PayloadSHA256 string          `json:"payload_sha256"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.SchemaVersion != state.CurrentFileSchemaVersion {
		t.Fatalf("fixture schema=%d, want %d: %v", envelope.SchemaVersion, state.CurrentFileSchemaVersion, err)
	}
	prefix := []byte(`{"executor_identity_leases":[],`)
	if !bytes.HasPrefix(envelope.Payload, prefix) {
		t.Fatal("fixture did not contain exactly empty Executor history")
	}
	envelope.Payload = append([]byte("{"), envelope.Payload[len(prefix):]...)
	envelope.SchemaVersion = 11
	envelope.PayloadSHA256 = fmt.Sprintf("%x", sha256.Sum256(envelope.Payload))
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// workspacePinIntentFixture supplies explicit simulated namespace readback to the abstract lifecycle profile without opening a namespace or treating its digests as real kernel evidence.
func workspacePinIntentFixture(t *testing.T, lease state.WorkspaceAttachmentRecord) *ownership.WorkspacePinIntent {
	t.Helper()
	binding, err := lease.BindingDigest()
	if err != nil {
		t.Fatal(err)
	}
	return &ownership.WorkspacePinIntent{SchemaVersion: 1, BindingSHA256: binding, Owner: lease.Owner, AttemptID: lease.AttemptID, BootID: "11111111-2222-3333-4444-555555555555", HostMountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 4, Inode: 100}, TargetMountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 4, Inode: 101}, InitReceiptSHA256: strings.Repeat("a", 64), MountNamespaceReceiptSHA256: strings.Repeat("b", 64), PinRoot: ownership.WorkspacePathIdentity{Device: 10, Inode: 200, MountID: 3}, PinKey: "workspace-pin-" + binding}
}

// beginWorkspacePinFixture commits pre-effect permission separately from any simulated successful pin receipt.
func beginWorkspacePinFixture(t *testing.T, c *Coordinator, lease state.WorkspaceAttachmentRecord) state.WorkspaceAttachmentRecord {
	t.Helper()
	lease.EffectsStarted = true
	lease.Kernel = &state.WorkspaceAttachmentKernelJournal{SchemaVersion: 1, PinIntent: workspacePinIntentFixture(t, lease)}
	return checkpointWorkspaceLeaseFixture(t, c, lease)
}

// workspaceMountIntentFixture binds one simulated fixed-target attachment to its already committed pin and immutable data source.
func workspaceMountIntentFixture(t *testing.T, lease state.WorkspaceAttachmentRecord) *ownership.WorkspaceMountIntent {
	t.Helper()
	binding, _ := lease.BindingDigest()
	pinSHA, err := lease.Kernel.PinIntent.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	receiptSHA, err := ownership.EvidenceDigest(*lease.Pin)
	if err != nil {
		t.Fatal(err)
	}
	sourceSHA, err := lease.Source.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	return &ownership.WorkspaceMountIntent{SchemaVersion: 1, BindingSHA256: binding, PinIntentSHA256: pinSHA, PinReceiptSHA256: receiptSHA, SourceSHA256: sourceSHA, RootfsReceiptSHA256: strings.Repeat("c", 64), Root: ownership.WorkspacePathIdentity{Device: 11, Inode: 300, MountID: 4}, TargetDirectory: ownership.WorkspacePathIdentity{Device: 11, Inode: 301, MountID: 4}, Target: lease.Target, Mode: lease.Mode}
}

// beginWorkspaceCleanupFixture records the real original-create rollback when necessary, then commits the exact cleanup high-watermark before any absence observation.
func beginWorkspaceCleanupFixture(t *testing.T, c *Coordinator, lease state.WorkspaceAttachmentRecord, op operation.OperationID) state.WorkspaceAttachmentRecord {
	t.Helper()
	progress, err := c.GetOperationProgress(context.Background(), op)
	if err != nil {
		t.Fatal(err)
	}
	if progress.Operation.Type == operation.TypeCreate && progress.Operation.Stage != operation.StageRollback {
		cause, err := rollback.NewCause(operation.ReasonInternal, "controlled Workspace creation cancellation")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.CheckpointOperation(context.Background(), CheckpointRequest{OperationID: op, Target: lease.Owner.Target, Fingerprint: lease.Fingerprint, Stage: operation.StageRollback, RollbackCause: &cause, Receipts: progress.Receipts, Rollback: progress.Rollback}); err != nil {
			t.Fatal(err)
		}
	}
	result, err := c.BeginWorkspaceAttachmentCleanup(context.Background(), WorkspaceAttachmentCleanupRequest{OperationID: op, ContainerID: lease.ContainerID, AttemptID: lease.AttemptID})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// workspaceMountAbsentFixture distinguishes a closed never-authorized path from actual complete mount-table readback; all observations are deterministic injected facts.
func workspaceMountAbsentFixture(t *testing.T, lease state.WorkspaceAttachmentRecord) *ownership.WorkspaceMountAbsenceProof {
	t.Helper()
	cleanupSHA, err := lease.Kernel.CleanupIntent.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	sourceSHA, err := lease.Source.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	pin := lease.Kernel.PinIntent
	proof := &ownership.WorkspaceMountAbsenceProof{SchemaVersion: 1, CleanupIntentSHA256: cleanupSHA, Method: ownership.WorkspaceMountNeverAuthorized, ObservationBootID: pin.BootID, HostMountNamespace: pin.HostMountNamespace, TargetMountNamespace: pin.TargetMountNamespace, SourceSHA256: sourceSHA, SourceVerified: true, EvidenceSHA256: strings.Repeat("d", 64)}
	if lease.Kernel.MountIntent != nil {
		proof.Method = ownership.WorkspaceMountNamespaceReadback
		proof.MountTableComplete = true
		proof.TargetAbsent = true
		proof.SourceMountsAbsent = true
	}
	return proof
}

// workspacePinAbsentFixture acknowledges exact closed pin/helper scope only after its corresponding typed mount proof has been constructed.
func workspacePinAbsentFixture(t *testing.T, lease state.WorkspaceAttachmentRecord) *ownership.WorkspacePinAbsenceProof {
	t.Helper()
	cleanupSHA, err := lease.Kernel.CleanupIntent.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	mountSHA, err := lease.Kernel.MountAbsent.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	sourceSHA, err := lease.Source.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	pin := lease.Kernel.PinIntent
	return &ownership.WorkspacePinAbsenceProof{SchemaVersion: 1, Method: ownership.WorkspacePinInventoryReadback, CleanupIntentSHA256: cleanupSHA, MountAbsenceSHA256: mountSHA, ObservationBootID: lease.Kernel.MountAbsent.ObservationBootID, HostMountNamespace: lease.Kernel.MountAbsent.HostMountNamespace, PinRoot: pin.PinRoot, PinKey: pin.PinKey, SourceSHA256: sourceSHA, SourceVerified: true, InventoryComplete: true, PinMountAbsent: true, TargetEntryAbsent: true, HelpersClosed: true, ReferencesClosed: true, EvidenceSHA256: strings.Repeat("e", 64)}
}

// TestWorkspaceKernelCleanupAcrossBoots preserves immutable mount absence through a crash/reopen and a later independently observed boot, including consecutive reboot recovery.
func TestWorkspaceKernelCleanupAcrossBoots(t *testing.T) {
	for _, mountAfterReboot := range []bool{false, true} {
		name := "mount_a_pin_b"
		if mountAfterReboot {
			name = "mount_b_pin_c"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			path := secureLifecycleStatePath(t)
			store, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = store.Close() }()
			c := testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
			sandbox := createReadySandbox(t, c, "sandbox-reboot")
			workspace := readyWorkspaceFixture(t, c, sandbox.ID, "workspace-reboot")
			request := workspaceContainerFixture(sandbox.ID, workspace.Workspace.Workspace.ID, "reboot", domain.WorkspaceReadWrite)
			if _, err := c.BeginContainerCreate(ctx, request); err != nil {
				t.Fatal(err)
			}
			lease := attachWorkspaceLeaseFixture(t, c, readWorkspaceLeaseFixture(t, store, request.AttemptID))
			lease = beginWorkspaceCleanupFixture(t, c, lease, request.OperationID)
			lease.Kernel.MountAbsent = workspaceMountAbsentFixture(t, lease)
			if mountAfterReboot {
				lease.Kernel.MountAbsent.Method = ownership.WorkspaceKernelBootChanged
				lease.Kernel.MountAbsent.ObservationBootID = "22222222-2222-3333-4444-555555555555"
				lease.Kernel.MountAbsent.HostMountNamespace.Inode++
			}
			lease = checkpointWorkspaceLeaseFixture(t, c, lease)
			mountBefore, _ := json.Marshal(lease.Kernel.MountAbsent)
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			c = testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
			lease = readWorkspaceLeaseFixture(t, store, request.AttemptID)
			proof := workspacePinAbsentFixture(t, lease)
			proof.Method = ownership.WorkspaceKernelBootChanged
			proof.ObservationBootID = "33333333-2222-3333-4444-555555555555"
			proof.HostMountNamespace.Inode += 10
			proof.PinRoot.Device += 20
			proof.PinRoot.MountID += 30
			for _, mutate := range []func(*ownership.WorkspacePinAbsenceProof){
				func(p *ownership.WorkspacePinAbsenceProof) { p.Method = ownership.WorkspacePinInventoryReadback },
				func(p *ownership.WorkspacePinAbsenceProof) { p.ObservationBootID = lease.Kernel.PinIntent.BootID },
				func(p *ownership.WorkspacePinAbsenceProof) {
					p.ObservationBootID = lease.Kernel.MountAbsent.ObservationBootID
				},
				func(p *ownership.WorkspacePinAbsenceProof) { p.MountAbsenceSHA256 = strings.Repeat("f", 64) },
				func(p *ownership.WorkspacePinAbsenceProof) { p.SourceVerified = false },
				func(p *ownership.WorkspacePinAbsenceProof) { p.InventoryComplete = false },
			} {
				bad := lease.Clone()
				p := *proof
				mutate(&p)
				bad.Kernel.PinAbsent = &p
				if _, err := c.CheckpointWorkspaceAttachment(ctx, WorkspaceAttachmentUpdate{Record: bad, ExpectedRevision: lease.Revision}); err == nil {
					t.Fatal("cross-boot proof lost its independent scope")
				}
			}
			lease.Kernel.PinAbsent = proof
			lease = checkpointWorkspaceLeaseFixture(t, c, lease)
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			c = testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
			lease = readWorkspaceLeaseFixture(t, store, request.AttemptID)
			mountAfter, _ := json.Marshal(lease.Kernel.MountAbsent)
			if !bytes.Equal(mountBefore, mountAfter) {
				t.Fatal("reboot rewrote original durable mount absence")
			}
			binding, _ := lease.BindingDigest()
			mountSHA, _ := lease.Kernel.MountAbsent.EvidenceDigest()
			pinSHA, _ := lease.Kernel.PinAbsent.EvidenceDigest()
			lease.State = state.WorkspaceLeaseReleased
			lease.Release = &state.WorkspaceAttachmentReleaseProof{OperationID: request.OperationID, BindingSHA256: binding, MountAbsentSHA256: mountSHA, PinAbsentSHA256: pinSHA}
			_ = checkpointWorkspaceLeaseFixture(t, c, lease)
		})
	}
}
