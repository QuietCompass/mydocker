package provider

import (
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/storagepolicy"
)

// executorActorWorkspaceFixture builds a structurally complete historical
// source for wire-join tests only; it grants no live quota/attachment authority.
func executorActorWorkspaceFixture(t *testing.T) (ExecutorNewbornRequest, ExecutorBundleRequest) {
	t.Helper()
	birth, request := executorActorBundleFixture(t)
	birth.WorkspaceIntent = &domain.WorkspaceAttachmentSpec{WorkspaceID: "actor-workspace", Mode: domain.WorkspaceReadWrite}
	policy, err := storagepolicy.Resolve(storagepolicy.WorkspaceData, storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128})
	if err != nil {
		t.Fatal(err)
	}
	birth.Limits.WorkspaceStorage = &policy
	request.Request.Limits = birth.Limits.Clone()
	owner, err := ownership.NewOwnerKey("op-actor-workspace", operation.Target{Kind: operation.TargetWorkspace, ID: "actor-workspace"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	request.Request.Workspace = &ownership.WorkspaceAttachmentBinding{WorkspaceID: "actor-workspace", WorkspaceGeneration: 1, SandboxID: birth.SandboxID, ContainerID: domain.ContainerID(birth.Owner.Target.ID), AttemptID: birth.AttemptID, Owner: birth.Owner, Fingerprint: birth.CreateBinding.RequestFingerprint, Source: ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: "actor-workspace", Owner: owner, UID: birth.Executor.UID, GID: birth.Executor.GID, StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 10, Generation: 1}, Parent: ownership.WorkspaceDirectoryIdentity{Inode: 11, Generation: 2}, Data: ownership.WorkspaceDirectoryIdentity{Inode: 12, Generation: 3}, FilesystemUUID: strings.Repeat("a", 32), FilesystemType: "ext4"}, Mode: domain.WorkspaceReadWrite, Target: domain.WorkspaceTarget}
	digest, err := birth.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	request.Reference.BirthSHA256 = digest
	for _, receipt := range []*ownership.Receipt{&request.Pin, &request.Request.Snapshot, &request.Request.Overlay, &request.Request.PID, &request.Request.Mount} {
		receipt.Attributes["actor_birth_sha256"] = digest
	}
	if err := request.ValidateFor(request.Reference.Incarnation, birth); err != nil {
		t.Fatal(err)
	}
	return birth, request
}

// TestExecutorActorWorkspaceJoinRejectsValidForeignLease distinguishes a valid
// lease in isolation from the exact immutable Workspace requested at birth.
func TestExecutorActorWorkspaceJoinRejectsValidForeignLease(t *testing.T) {
	for _, fault := range []string{"unrequested", "missing", "other-id", "other-mode", "fingerprint", "sandbox", "attempt", "uid", "gid", "target"} {
		t.Run(fault, func(t *testing.T) {
			birth, request := executorActorWorkspaceFixture(t)
			switch fault {
			case "unrequested":
				birth.WorkspaceIntent = nil
				digest, err := birth.EvidenceDigest()
				if err != nil {
					t.Fatal(err)
				}
				request.Reference.BirthSHA256 = digest
				for _, r := range []*ownership.Receipt{&request.Pin, &request.Request.Snapshot, &request.Request.Overlay, &request.Request.PID, &request.Request.Mount} {
					r.Attributes["actor_birth_sha256"] = digest
				}
			case "missing":
				request.Request.Workspace = nil
			case "other-id":
				binding := request.Request.Workspace
				binding.WorkspaceID = "other-workspace"
				binding.Source.WorkspaceID = binding.WorkspaceID
				owner, err := ownership.NewOwnerKey("op-other-workspace", operation.Target{Kind: operation.TargetWorkspace, ID: string(binding.WorkspaceID)}, 1)
				if err != nil {
					t.Fatal(err)
				}
				binding.Source.Owner = owner
			case "other-mode":
				request.Request.Workspace.Mode = domain.WorkspaceReadOnly
			case "fingerprint":
				request.Request.Workspace.Fingerprint.SHA256 = strings.Repeat("f", 64)
			case "sandbox":
				request.Request.Workspace.SandboxID = "other-sandbox"
			case "attempt":
				request.Request.Workspace.AttemptID = "other-attempt"
			case "uid":
				request.Request.Workspace.Source.UID++
			case "gid":
				request.Request.Workspace.Source.GID++
			case "target":
				request.Request.Workspace.Target = "/other"
			}
			if fault == "other-id" || fault == "other-mode" || fault == "unrequested" {
				if err := request.Request.Workspace.Validate(); err != nil {
					t.Fatal("counterexample must remain a valid isolated lease", err)
				}
			}
			if err := request.ValidateFor(request.Reference.Incarnation, birth); err == nil {
				t.Fatal("foreign Workspace lease changed original birth")
			}
		})
	}
}

// TestActorIOWorkspaceUsesOriginalRootAndData checks the adoption boundary and
// the ext4 identity behind a quota lease independently of kernel operations.
func TestActorIOWorkspaceUsesOriginalRootAndData(t *testing.T) {
	birth, stage := executorActorWorkspaceFixture(t)
	b := stage.Request.Workspace.Clone()
	b.Source.SchemaVersion = 2
	b.Source.QuotaSHA256 = strings.Repeat("a", 64)
	hash, err := b.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	makeReceipt := func(kind ownership.Kind, owner ownership.Provider, profile string) ownership.Receipt {
		return executorActorStageReceipt(t, stage.Reference, owner, kind, profile)
	}
	bundle := makeReceipt(ownership.KindBundle, ownership.ProviderFilesystem, "bundle")
	bundle.Attributes = map[string]string{"attempt_id": string(b.AttemptID), "image_digest": birth.ImageDigest, "chain_id": "parent", "snapshot_key": birth.Owner.Token, "workspace_binding_sha256": hash}
	root := makeReceipt(ownership.KindRootfsMount, ownership.ProviderLinux, "namespace-executor-v1")
	mount := &WorkspaceMountObservationRequest{Pin: WorkspacePinRequest{Plan: WorkspacePinPlanRequest{Binding: *b}}, Rootfs: root.Clone()}
	q := IOAdmissionRequest{Executor: &ExecutorIOBinding{Reference: stage.Reference, Binding: birth.Executor, Pin: stage.Pin, Bundle: bundle}, Init: makeReceipt(ownership.KindInitProcess, ownership.ProviderLinux, "executor-newborn-v1"), MountNamespace: stage.Request.Mount, Rootfs: root, Storage: IOStorageRequest{Snapshot: stage.Request.Snapshot, Overlay: stage.Request.Overlay}, Owner: birth.Owner, AttemptID: birth.AttemptID, SandboxID: birth.SandboxID, Workspace: mount}
	q.Storage.Snapshot.Attributes["parent_chain_id"] = "parent"
	for _, adopted := range []bool{false, true} {
		q.Rootfs.Adopted = adopted
		if err := validateExecutorIO(q); err != nil {
			t.Fatal("original acquisition lost during adoption", err)
		}
	}
	q.Rootfs.LocalID += "-other"
	if err := validateExecutorIO(q); err == nil {
		t.Fatal("different adopted root was accepted")
	}
	data := ownership.IOSourceIdentity{Role: "workspace", Object: ownership.IOObjectIdentity{Inode: b.Source.Data.Inode, UID: b.Source.UID, GID: b.Source.GID}, Generation: b.Source.Data.Generation, FilesystemUUID: b.Source.FilesystemUUID}
	intent := ownership.IOIntent{Actor: &ownership.IOActorBinding{}, WorkspaceBindingSHA256: hash, Owner: b.Owner, AttemptID: b.AttemptID, SandboxID: b.SandboxID, Sources: []ownership.IOSourceIdentity{data}}
	if err := intent.ValidateActorWorkspaceBinding(b); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*ownership.IOSourceIdentity){
		func(d *ownership.IOSourceIdentity) { d.Object.Inode++ },
		func(d *ownership.IOSourceIdentity) { d.Generation++ },
		func(d *ownership.IOSourceIdentity) { d.Object.UID++ },
		func(d *ownership.IOSourceIdentity) { d.FilesystemUUID = strings.Repeat("f", 32) },
	} {
		intent.Sources[0] = data
		change(&intent.Sources[0])
		if err := intent.ValidateActorWorkspaceBinding(b); err == nil {
			t.Fatal("foreign data passed the original lease digest")
		}
	}
}
