package lifecycle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
)

// testCheckpointIOIntent constructs synthetic complete source facts to exercise
// atomic persistence; it makes no assertion about live kernel enforcement.
func testCheckpointIOIntent(t *testing.T, sandboxID domain.SandboxID, attemptID domain.AttemptID, policy domain.IOPolicy, receipts []ownership.Receipt) ownership.IOIntent {
	t.Helper()
	owner := receipts[0].Owner
	directory := ownership.IOObjectIdentity{Device: 1, Inode: 2, MountID: 3, UniqueMountID: 4, Mode: 0o40700}
	source := directory
	source.Inode = 5
	source.Mode = 0o100600
	target := source
	target.MountID = 6
	target.UniqueMountID = 7
	rawMount := "1 0 8:0 / / rw - ext4 /dev/test rw\n"
	mountHash := sha256.Sum256([]byte(rawMount))
	hash := hex.EncodeToString(mountHash[:])
	policyHash, err := policy.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	initHash, err := ownership.OriginalReceiptDigest(receipts[5])
	if err != nil {
		t.Fatal(err)
	}
	cgroupHash, err := ownership.OriginalReceiptDigest(receipts[0])
	if err != nil {
		t.Fatal(err)
	}
	rootfsHash, err := ownership.OriginalReceiptDigest(receipts[9])
	if err != nil {
		t.Fatal(err)
	}
	intent := ownership.IOIntent{SchemaVersion: 1, Owner: owner, SandboxID: sandboxID, AttemptID: attemptID, Policy: policy, PolicySHA256: policyHash, BootID: "11111111-1111-4111-8111-111111111111", InitReceiptSHA256: initHash, CgroupReceiptSHA256: cgroupHash, RootfsReceiptSHA256: rootfsHash, RootfsPreparationSHA256: strings.Repeat("a", 64), Cgroup: directory, HostMountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 1, Inode: 8}, OverlayRoot: ownership.IOObjectIdentity{Device: 40, Inode: 42, MountID: 40, UniqueMountID: 4040, Mode: 0o40755}, Root: ownership.IOObjectIdentity{Device: 40, Inode: 42, MountID: 41, UniqueMountID: 4141, Mode: 0o40755}, MountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 1, Inode: 9}, MountInfo: rawMount, MountInfoSHA256: hash, DNS: ownership.IODNSOrigin{RuntimeDirectory: directory, Source: source, Target: target}}
	for _, role := range []string{"lower", "runtime", "upper", "work"} {
		intent.Sources = append(intent.Sources, ownership.IOSourceIdentity{Role: role, Object: directory, FilesystemUUID: strings.Repeat("a", 32), MountSHA256: hash, DiskMajor: 8, DiskMinor: 0, DiskSequence: 1, SysfsDevice: 1, SysfsInode: 1, SysfsPath: "/sys/devices/pci/test"})
	}
	if err := intent.Validate(); err != nil {
		t.Fatal(err)
	}
	return intent
}

// TestIOCheckpointAtomicIntentAndNilReplay checks first persistence, failed
// append rollback, caller isolation and nil-preserving replay before admission.
func TestIOCheckpointAtomicIntentAndNilReplay(t *testing.T) {
	ctx := context.Background()
	abstract, store := testCoordinator(t)
	policy := domain.IOPolicy{Profile: domain.ProfileManagedOCIIOV1, ReadBytesPerSecond: domain.IOScalar{Value: 1 << 20}, WriteBytesPerSecond: domain.IOScalar{Unlimited: true}, ReadIOPS: domain.IOScalar{Value: 128}, WriteIOPS: domain.IOScalar{Unlimited: true}}
	spec := testSandboxSpec()
	spec.Resources.Limits.IO = policy.Clone()
	sb, err := abstract.BeginSandboxCreate(ctx, SandboxCreateRequest{OperationID: "op-io-sandbox", SandboxID: "io-sandbox", Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	_, err = abstract.ConfirmSandboxCreate(ctx, SandboxConfirmRequest{OperationID: "op-io-sandbox", SandboxID: "io-sandbox", Fingerprint: sb.Fingerprint, Verification: testVerification(VerificationSandboxReady, nil)})
	if err != nil {
		t.Fatal(err)
	}
	coordinator := testCoordinatorForStoreProfile(t, store, state.HostProfileLinuxM2)
	begin, err := coordinator.BeginContainerCreate(ctx, ContainerCreateRequest{OperationID: "op-io-create", SandboxID: "io-sandbox", ContainerID: "io-container", AttemptID: "io-attempt", ImageDigest: "sha256:" + strings.Repeat("a", 64), Process: domain.ProcessSpec{Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}, RootfsView: &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}})
	if err != nil {
		t.Fatal(err)
	}
	target := operation.Target{Kind: operation.TargetContainer, ID: "io-container"}
	checkpoint := CheckpointRequest{OperationID: "op-io-create", Target: target, Fingerprint: begin.Fingerprint}
	for i, kind := range []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams, ownership.KindSnapshot, ownership.KindOverlayMount, ownership.KindInitProcess, ownership.KindPIDNamespace, ownership.KindMountNamespace, ownership.KindBundle, ownership.KindRootfsMount} {
		backend := ownership.ProviderLinux
		var action ownership.Action
		stage := testReceiptCheckpointStage(kind)
		switch kind {
		case ownership.KindAttemptCgroup:
			backend = ownership.ProviderCgroupV2
			action = ownership.ActionRemoveCgroup
		case ownership.KindStartGate:
			action = ownership.ActionCloseGate
		case ownership.KindStreams:
			action = ownership.ActionCloseStreams
		case ownership.KindSnapshot:
			backend = ownership.ProviderFilesystem
			action = ownership.ActionRemoveSnapshot
			stage = operation.StageSnapshotPrepare
		case ownership.KindOverlayMount:
			backend = ownership.ProviderFilesystem
			action = ownership.ActionUnmountOverlay
			stage = operation.StageOverlayMount
		case ownership.KindInitProcess:
			action = ownership.ActionStopProcess
		case ownership.KindBundle:
			backend = ownership.ProviderFilesystem
			action = ownership.ActionRemoveBundle
			stage = operation.StageBundlePrepare
		case ownership.KindRootfsMount:
			action = ownership.ActionUnmountRoot
		}
		receipt := testCheckpointReceipt(t, checkpoint.OperationID, target, backend, kind, fmt.Sprintf("io-%d", i))
		checkpoint.Receipts = append(checkpoint.Receipts, receipt)
		if action != "" {
			descriptor, err := ownership.InverseDescriptor(receipt, action)
			if err != nil {
				t.Fatal(err)
			}
			checkpoint.Rollback = append(checkpoint.Rollback, rollback.Record{Descriptor: descriptor})
		}
		checkpoint.Stage = stage
		if _, err := coordinator.CheckpointOperation(ctx, checkpoint); err != nil {
			t.Fatalf("receipt %s: %v", kind, err)
		}
	}
	baseline, err := provider.NewOOMSnapshot(provider.OwnedReceiptRequest{Owner: checkpoint.Receipts[0].Owner, Receipt: checkpoint.Receipts[0]}, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	intent := testCheckpointIOIntent(t, "io-sandbox", "io-attempt", policy, checkpoint.Receipts)
	checkpoint.Stage = operation.StageAttachCgroup
	checkpoint.OOMBaseline = &baseline
	checkpoint.IOIntent = &intent
	invalid := intent.Clone()
	invalid.RootfsReceiptSHA256 = strings.Repeat("f", 64)
	checkpoint.IOIntent = &invalid
	if _, err := coordinator.CheckpointOperation(ctx, checkpoint); err == nil {
		t.Fatal("foreign original receipt accepted")
	}
	if err := store.View(ctx, func(r state.Reader) error {
		pair, err := r.GetContainerAttempt("io-container")
		if err == nil && pair.IOIntent != nil {
			t.Fatal("failed transaction persisted pair intent")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	checkpoint.IOIntent = &intent
	checkpoint.Stage = operation.StageAdmitIO
	if _, err := coordinator.CheckpointOperation(ctx, checkpoint); err == nil {
		t.Fatal("final I/O stage injected first baseline/intent")
	}
	checkpoint.Stage = operation.StageAttachCgroup
	result, err := coordinator.CheckpointOperation(ctx, checkpoint)
	if err != nil || !result.Changed {
		t.Fatal(result, err)
	}
	checkpoint.IOIntent = nil
	result, err = coordinator.CheckpointOperation(ctx, checkpoint)
	if err != nil || result.Changed {
		t.Fatal("nil replay changed durable intent", result, err)
	}
	progress, err := coordinator.GetOperationProgress(ctx, checkpoint.OperationID)
	if err != nil || !reflect.DeepEqual(progress.IOIntent, &intent) {
		t.Fatal("progress lost intent", err)
	}
	progress.IOIntent.Sources[0].DiskSequence++
	again, err := coordinator.GetOperationProgress(ctx, checkpoint.OperationID)
	if err != nil || !reflect.DeepEqual(again.IOIntent, &intent) {
		t.Fatal("progress sources alias", err)
	}
	invalid = intent.Clone()
	invalid.Sources[0].DiskSequence++
	checkpoint.IOIntent = &invalid
	if _, err := coordinator.CheckpointOperation(ctx, checkpoint); err == nil {
		t.Fatal("replacement allowed")
	}
	if _, err := coordinator.ConfirmContainerCreate(ctx, ContainerConfirmRequest{OperationID: checkpoint.OperationID, ContainerID: "io-container", Fingerprint: begin.Fingerprint, Verification: testVerification(VerificationAttemptCreated, nil)}); err == nil {
		t.Fatal("unsealed intent became Created")
	}
	checkpoint.IOIntent = nil
	checkpoint.Stage = operation.StageAdmitIO
	receipt, err := provider.NewIOAdmissionReceipt(intent)
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := ownership.InverseDescriptor(receipt, ownership.ActionReleaseIO)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint.Receipts = append(checkpoint.Receipts, receipt)
	checkpoint.Rollback = append(checkpoint.Rollback, rollback.Record{Descriptor: descriptor})
	original := *checkpoint.OOMBaseline
	for _, mutation := range []string{"missing", "replacement"} {
		t.Run(mutation, func(t *testing.T) {
			next, err := provider.NewOOMSnapshot(provider.OwnedReceiptRequest{Owner: checkpoint.Receipts[0].Owner, Receipt: checkpoint.Receipts[0]}, original.OOM+1, original.OOMKill, original.OOMGroupKill)
			if err != nil {
				t.Fatal(err)
			}
			if mutation == "missing" {
				checkpoint.OOMBaseline = nil
			} else {
				checkpoint.OOMBaseline = &next
			}
			if _, err := coordinator.CheckpointOperation(ctx, checkpoint); err == nil {
				t.Fatal("final admission changed original baseline")
			}
		})
	}
	checkpoint.OOMBaseline = &original
	result, err = coordinator.CheckpointOperation(ctx, checkpoint)
	if err != nil || !result.Changed {
		t.Fatal("original baseline did not survive final admission", result, err)
	}
	result, err = coordinator.CheckpointOperation(ctx, checkpoint)
	if err != nil || result.Changed {
		t.Fatal("exact final admission replay changed originals", result, err)
	}
}
