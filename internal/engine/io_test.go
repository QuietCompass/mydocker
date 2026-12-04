package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// ioEngineHost adds real receipt-scope vocabulary to the existing deterministic
// engine host; it remains a protocol test double, never native source proof.
type ioEngineHost struct {
	*fakeHost
	sandbox   domain.SandboxID
	attemptID domain.AttemptID
}

// scoped copies immutable receipt fields so the public I/O graph can join scopes.
func (host *ioEngineHost) scoped(receipt ownership.Receipt, err error) (ownership.Receipt, error) {
	if err != nil {
		return receipt, err
	}
	receipt.Attributes["attempt_id"] = string(host.attemptID)
	receipt.Attributes["sandbox_id"] = string(host.sandbox)
	host.mu.Lock()
	host.receipts[receipt.Kind] = receipt.Clone()
	host.mu.Unlock()
	return receipt, nil
}

// EnsureAttemptCgroup preserves the fake controller operation and adds its actual request scope.
func (host *ioEngineHost) EnsureAttemptCgroup(ctx context.Context, request provider.AttemptCgroupRequest) (ownership.Receipt, error) {
	return host.scoped(host.fakeHost.EnsureAttemptCgroup(ctx, request))
}

// EnsureInitProcess preserves the existing Prepared wrapper fixture and records copied IO policy.
func (host *ioEngineHost) EnsureInitProcess(ctx context.Context, request provider.InitProcessRequest) (ownership.Receipt, error) {
	return host.scoped(host.fakeHost.EnsureInitProcess(ctx, request))
}

// EnsureNamespace supplies the complete Attempt scope expected by final admission.
func (host *ioEngineHost) EnsureNamespace(ctx context.Context, request provider.NamespaceRequest) (ownership.Receipt, error) {
	receipt, err := host.fakeHost.EnsureNamespace(ctx, request)
	if request.Owner.Target.Kind == operation.TargetContainer {
		return host.scoped(receipt, err)
	}
	return receipt, err
}

// EnsureRootfs preserves the existing rootfs protocol fixture without claiming mount execution.
func (host *ioEngineHost) EnsureRootfs(ctx context.Context, request provider.RootfsRequest) (ownership.Receipt, error) {
	return host.scoped(host.fakeHost.EnsureRootfs(ctx, request))
}

// ioEngineAdmission models only effect/response-loss sequencing; production
// admission uses guarded FDs and the kernel predicates tested separately.
type ioEngineAdmission struct {
	t                *testing.T
	store            state.Store
	host             *ioEngineHost
	cgroupErr        error
	writes           int
	sealed           bool
	failAfterWrite   bool
	loseSealResponse bool
	verifyErr        error
}

// AdmitIO refuses restored write authority and checks the durable record before
// its sole simulated effect, including the real original receipt digest joins.
func (admission *ioEngineAdmission) AdmitIO(ctx context.Context, request provider.IOAdmissionRequest, persist func(ownership.IOIntent) error) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	if request.Existing != nil {
		if err := admission.VerifyIO(ctx, request); err != nil {
			return ownership.Receipt{}, err
		}
		return provider.NewIOAdmissionReceipt(*request.Existing)
	}
	intent := ioEngineIntent(admission.t, request)
	if err := persist(intent); err != nil {
		return ownership.Receipt{}, err
	}
	if err := admission.store.View(ctx, func(reader state.Reader) error {
		pair, err := reader.GetContainerAttempt(domain.ContainerID(request.Owner.Target.ID))
		if err != nil {
			return err
		}
		if pair.IOIntent == nil {
			return errors.New("effect preceded durable intent")
		}
		return nil
	}); err != nil {
		return ownership.Receipt{}, err
	}
	admission.writes++
	if admission.failAfterWrite {
		return ownership.Receipt{}, errors.New("partial IO effect")
	}
	admission.sealed = true
	if admission.loseSealResponse {
		admission.loseSealResponse = false
		return ownership.Receipt{}, errors.New("seal response lost")
	}
	return provider.NewIOAdmissionReceipt(intent)
}

// VerifyIO can report only an already sealed original; it never repairs a partial effect.
func (admission *ioEngineAdmission) VerifyIO(_ context.Context, request provider.IOAdmissionRequest) error {
	if admission.verifyErr != nil {
		return admission.verifyErr
	}
	if request.Existing == nil || !admission.sealed {
		return errors.New("original seal unknown")
	}
	return nil
}

// ioEngineIntent creates a complete synthetic record for persistence/control
// sequencing, not for any native syscall or kernel ownership assertion.
func ioEngineIntent(t *testing.T, request provider.IOAdmissionRequest) ownership.IOIntent {
	t.Helper()
	directory := ownership.IOObjectIdentity{Device: 1, Inode: 2, MountID: 3, UniqueMountID: 4, Mode: 0o40700}
	source := directory
	source.Inode = 5
	source.Mode = 0o100600
	target := source
	target.MountID = 6
	target.UniqueMountID = 7
	raw := "20 1 0:40 / / rw - overlay overlay rw\n"
	hash := sha256.Sum256([]byte(raw))
	policyHash, _ := request.Policy.EvidenceDigest()
	initHash, _ := ownership.OriginalReceiptDigest(request.Init)
	cgroupHash, _ := ownership.OriginalReceiptDigest(request.Cgroup)
	rootHash, _ := ownership.OriginalReceiptDigest(request.Rootfs)
	value := ownership.IOIntent{SchemaVersion: 1, Owner: request.Owner, SandboxID: request.SandboxID, AttemptID: request.AttemptID, Policy: request.Policy, PolicySHA256: policyHash, BootID: "11111111-1111-4111-8111-111111111111", InitReceiptSHA256: initHash, CgroupReceiptSHA256: cgroupHash, RootfsReceiptSHA256: rootHash, RootfsPreparationSHA256: strings.Repeat("a", 64), Cgroup: directory, HostMountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 1, Inode: 8}, MountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 1, Inode: 9}, OverlayRoot: ownership.IOObjectIdentity{Device: 40, Inode: 42, MountID: 40, UniqueMountID: 4040, Mode: 0o40755}, Root: ownership.IOObjectIdentity{Device: 40, Inode: 42, MountID: 41, UniqueMountID: 4141, Mode: 0o40755}, MountInfo: raw, MountInfoSHA256: hex.EncodeToString(hash[:]), DNS: ownership.IODNSOrigin{RuntimeDirectory: directory, Source: source, Target: target}}
	for _, role := range []string{"lower", "runtime", "upper", "work"} {
		value.Sources = append(value.Sources, ownership.IOSourceIdentity{Role: role, Object: directory, FilesystemUUID: strings.Repeat("a", 32), MountSHA256: hex.EncodeToString(hash[:]), DiskMajor: 8, DiskSequence: 1, SysfsDevice: 1, SysfsInode: 2, SysfsPath: "/sys/devices/pci/test"})
	}
	if request.Workspace != nil {
		value.WorkspaceBindingSHA256, _ = request.Workspace.Pin.Plan.Binding.EvidenceDigest()
		source := value.Sources[len(value.Sources)-1]
		source.Role = "workspace"
		value.Sources = append(value.Sources, source)
	}
	if err := value.Validate(); err != nil {
		t.Fatal(err)
	}
	return value
}

// ioEngineFixture creates the actual public Sandbox request with the new typed
// policy, then uses real engine/lifecycle/state code around protocol doubles.
func ioEngineFixture(t *testing.T, suffix string) (*Engine, *ioEngineHost, *ioEngineAdmission, lifecycle.ContainerCreateRequest) {
	t.Helper()
	host := newFakeHost()
	engine, store := testEngine(t, host)
	request := rootfsViewContainerRequest(suffix)
	wrapped := &ioEngineHost{fakeHost: host, sandbox: request.SandboxID, attemptID: request.AttemptID}
	engine.providers.Isolation = wrapped
	engine.providers.Cgroup = wrapped
	admission := &ioEngineAdmission{t: t, store: store, host: wrapped}
	engine.providers.IO = admission
	policy := domain.IOPolicy{Profile: domain.ProfileManagedOCIIOV1, ReadBytesPerSecond: domain.IOScalar{Value: 1024}, WriteBytesPerSecond: domain.IOScalar{Value: 2048}, ReadIOPS: domain.IOScalar{Value: 4}, WriteIOPS: domain.IOScalar{Value: 8}}
	_, err := engine.CreateSandbox(context.Background(), lifecycle.SandboxCreateRequest{OperationID: operation.OperationID("op-create-" + string(request.SandboxID)), SandboxID: request.SandboxID, Spec: domain.SandboxSpec{Hostname: string(request.SandboxID), Network: domain.NetworkIntent{Mode: "none"}, Resources: domain.Resources{Limits: domain.ResourceLimits{IO: &policy}}}})
	if err != nil {
		t.Fatal(err)
	}
	return engine, wrapped, admission, request
}

// TestIOPublicCreateStartInspectDelete checks the public vertical sequence,
// durable final receipt, live Start verification and cgroup-last release proof.
func TestIOPublicCreateStartInspectDelete(t *testing.T) {
	engine, host, admission, request := ioEngineFixture(t, "io-public")
	created, err := engine.CreateContainer(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if created.ContainerAttempt == nil || created.ContainerAttempt.Attempt.Phase != domain.AttemptCreated || admission.writes != 1 {
		t.Fatal("I/O create incomplete")
	}
	progress, progressErr := engine.lifecycle.GetOperationProgress(context.Background(), request.OperationID)
	if progressErr != nil || progress.OOMBaseline == nil || progress.IOIntent == nil {
		t.Fatal("final IO checkpoint lost baseline/intent", progressErr)
	}
	inventory, err := engine.containerInventory(context.Background(), request.ContainerID)
	if err != nil || len(inventory) != 11 || inventory[10].Kind != ownership.KindIOAdmission {
		t.Fatal(inventory, err)
	}
	if _, err := engine.CreateContainer(context.Background(), request); err != nil || admission.writes != 1 {
		t.Fatal("exact replay wrote", err)
	}
	inspected, err := engine.Coordinator().GetContainer(context.Background(), request.ContainerID)
	if err != nil || inspected.Container.Spec.Limits.IO == nil {
		t.Fatal("public Inspect lost copied policy", err)
	}
	if _, err := engine.cleanupIOReceipt(context.Background(), inventory[10]); err == nil {
		t.Fatal("I/O released while cgroup still present")
	}
	admission.cgroupErr = errors.New("original cgroup inode replaced")
	if _, err := engine.removeAttemptCgroup(context.Background(), inventory[0], "io-public-delete", nil); err == nil {
		t.Fatal("removed replacement cgroup")
	}
	admission.cgroupErr = nil

	admission.verifyErr = errors.New("source changed")
	observed, inspectErr := engine.inspectIOReceipt(context.Background(), inventory[10])
	if inspectErr != nil || observed.Presence != provider.PresenceUnknown || observed.Verified {
		t.Fatal("source drift was not non-authorizing unknown", observed, inspectErr)
	}
	if _, err := engine.StartContainer(context.Background(), lifecycle.ContainerActionRequest{OperationID: "io-public-start", ContainerID: request.ContainerID}); err == nil {
		t.Fatal("Start ignored changed I/O source")
	}
	host.mu.Lock()
	released := host.releaseCalls
	host.mu.Unlock()
	if released != 0 {
		t.Fatal("gate opened despite I/O failure")
	}
	admission.verifyErr = nil
	if _, err := engine.StartContainer(context.Background(), lifecycle.ContainerActionRequest{OperationID: "io-public-start", ContainerID: request.ContainerID}); err != nil {
		t.Fatal(err)
	}
	start := fixedClock{}.Now()
	host.mu.Lock()
	host.attempt = AttemptObservation{Terminal: true, Evidence: "io-terminal", Outcome: domain.ExitOutcome(0, domain.EvidenceFalse, start, start.Add(time.Second), time.Second)}
	host.mu.Unlock()
	if _, err := engine.RecordTerminal(context.Background(), "io-public-terminal", request.ContainerID); err != nil {
		t.Fatal(err)
	}
	deleted, err := engine.DeleteContainer(context.Background(), lifecycle.ContainerActionRequest{OperationID: "io-public-delete", ContainerID: request.ContainerID})
	if err != nil || !deleted.Removed {
		t.Fatal(deleted, err)
	}
	if admission.writes != 1 {
		t.Fatal("Start/Delete rewrote controllers")
	}
}

// TestIOPublicPartialAndLostResponse distinguishes unknown partial effects from
// complete preexisting seals, without changing old failure evidence or writing twice.
func TestIOPublicPartialAndLostResponse(t *testing.T) {
	for _, partial := range []bool{true, false} {
		name := "io-lost-seal"
		if partial {
			name = "io-partial"
		}
		t.Run(name, func(t *testing.T) {
			engine, _, admission, request := ioEngineFixture(t, name)
			admission.failAfterWrite = partial
			admission.loseSealResponse = !partial
			if _, err := engine.CreateContainer(context.Background(), request); err == nil {
				t.Fatal("lost/partial response reported successful")
			}
			if partial {
				if _, err := engine.Reconcile(context.Background()); err != nil {
					t.Fatal("partial observation aborted recovery", err)
				}
				if admission.writes != 1 {
					t.Fatal("recovery repaired partial I/O")
				}
				progress, err := engine.lifecycle.GetOperationProgress(context.Background(), request.OperationID)
				if err != nil || progress.IOIntent == nil || progress.OOMBaseline == nil || !progress.Operation.State.Active() {
					t.Fatal("recovery discarded irreversible intent", err)
				}
			}
			result, err := engine.CreateContainer(context.Background(), request)
			if partial && err == nil {
				t.Fatal("partial effect was repaired")
			}
			if !partial && (err != nil || result.ContainerAttempt == nil || result.ContainerAttempt.Attempt.Phase != domain.AttemptCreated) {
				t.Fatal("exact complete seal not recovered", err)
			}
			if admission.writes != 1 {
				t.Fatal("restored request wrote again")
			}
		})
	}
}

// TestIOExplicitRollbackRetainsLimitsUntilCgroupAbsent exercises real inverse
// ordering after a sticky partial effect, without issuing kernel operations.
func TestIOExplicitRollbackRetainsLimitsUntilCgroupAbsent(t *testing.T) {
	engine, host, admission, request := ioEngineFixture(t, "io-rollback")
	admission.failAfterWrite = true
	if _, err := engine.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("partial create passed")
	}
	if _, err := engine.RollbackCreate(context.Background(), request.OperationID, lifecycle.Failure{Reason: operation.ReasonCleanup, Message: "explicit cleanup of partial I/O"}); err != nil {
		t.Fatal(err)
	}
	progress, err := engine.lifecycle.GetOperationProgress(context.Background(), request.OperationID)
	if err != nil || progress.IOIntent == nil || progress.OOMBaseline == nil || progress.Operation.State != operation.StateFailed {
		t.Fatal("cleanup erased original intent", progress, err)
	}
	host.mu.Lock()
	present := host.present[ownership.KindAttemptCgroup]
	host.mu.Unlock()
	if present || admission.writes != 1 {
		t.Fatal("cleanup did not end at original cgroup absence")
	}
}

// ObserveIOCgroup is a protocol-only original-owner double; identity failures
// remain unknown even if the fake logical directory is still present.
func (admission *ioEngineAdmission) ObserveIOCgroup(ctx context.Context, request provider.IOCgroupRequest) (provider.ResourceObservation, error) {
	if err := request.Validate(); err != nil {
		return provider.ResourceObservation{}, err
	}
	if admission.cgroupErr != nil {
		return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "original inode replaced"}, nil
	}
	return admission.host.InspectAttemptCgroup(ctx, provider.OwnedReceiptRequest{Owner: request.Cgroup.Owner, Receipt: request.Cgroup})
}

// RemoveIOCgroup models only original-guard ordering and refuses removal when
// the independent original identity fails, never weakens controller values.
func (admission *ioEngineAdmission) RemoveIOCgroup(ctx context.Context, request provider.IOCgroupRequest) (provider.CleanupObservation, error) {
	if err := request.Validate(); err != nil {
		return provider.CleanupObservation{}, err
	}
	if admission.cgroupErr != nil {
		return provider.CleanupObservation{}, admission.cgroupErr
	}
	return admission.host.RemoveAttemptCgroup(ctx, provider.OwnedReceiptRequest{Owner: request.Cgroup.Owner, Receipt: request.Cgroup})
}

// TestIOReplayObservationLossStaysUnknown exercises a real retry after the
// durable effect fence. Old generic failure handling must not auto-clean it.
func TestIOReplayObservationLossStaysUnknown(t *testing.T) {
	engine, host, admission, request := ioEngineFixture(t, "io-observation-loss")
	admission.failAfterWrite = true
	if _, err := engine.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("partial effect passed")
	}
	host.mu.Lock()
	host.observeErr = errors.New("original Prepared observation lost")
	host.mu.Unlock()
	if _, err := engine.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("unknown wrapper passed")
	}
	progress, err := engine.lifecycle.GetOperationProgress(context.Background(), request.OperationID)
	if err != nil || !progress.Operation.State.Active() || progress.RollbackCause != nil || progress.IOIntent == nil {
		t.Fatal("read failure chose rollback after IO effect", err)
	}
	host.mu.Lock()
	cleanups := len(host.cleanupOrder)
	present := host.present[ownership.KindAttemptCgroup]
	host.mu.Unlock()
	if cleanups != 0 || !present || admission.writes != 1 {
		t.Fatal("retry mutated a sticky unknown I/O effect")
	}
}

// ioConfirmFaultStore loses one final Created transaction after the complete
// admission receipt already exists; it never fabricates a successful state write.
type ioConfirmFaultStore struct {
	state.Store
	container domain.ContainerID
	failed    bool
}

// Update uses the underlying atomic transaction to reject only publication of
// Created, preserving the separately committed original I/O and Workspace facts.
func (store *ioConfirmFaultStore) Update(ctx context.Context, apply func(state.Tx) error) error {
	return store.Store.Update(ctx, func(tx state.Tx) error {
		if err := apply(tx); err != nil {
			return err
		}
		pair, err := tx.GetContainerAttempt(store.container)
		if err == nil && !store.failed && pair.ContainerAttempt.Attempt.Phase == domain.AttemptCreated {
			store.failed = true
			return errors.New("final Created response lost")
		}
		return nil
	})
}

// TestIOWorkspaceReplayAfterFinalReceipt proves an eleven-receipt retry does
// not reacquire a Workspace mount or repeat its pre-pivot ACK protocol. All
// kernel facts are controlled protocol doubles, not native mount evidence.
func TestIOWorkspaceReplayAfterFinalReceipt(t *testing.T) {
	engine, host, admission, request := ioEngineFixture(t, "io-workspace-replay")
	store := &ioConfirmFaultStore{Store: admission.store, container: request.ContainerID}
	var err error
	engine, err = NewWithClock(store, engine.providers, fixedClock{})
	if err != nil {
		t.Fatal(err)
	}
	request.Workspace = &domain.WorkspaceAttachmentSpec{WorkspaceID: "io-replay-workspace", Mode: domain.WorkspaceReadWrite}
	create := lifecycle.WorkspaceCreateRequest{OperationID: "io-replay-workspace-create", WorkspaceID: request.Workspace.WorkspaceID, Spec: domain.WorkspaceSpec{SandboxID: request.SandboxID, UID: 1000, GID: 1000}}
	begin, err := engine.lifecycle.BeginWorkspaceCreate(context.Background(), create)
	if err != nil {
		t.Fatal(err)
	}
	source := ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: create.WorkspaceID, Owner: begin.Workspace.Owner, UID: 1000, GID: 1000, StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 11}, Parent: ownership.WorkspaceDirectoryIdentity{Inode: 12}, Data: ownership.WorkspaceDirectoryIdentity{Inode: 13}, FilesystemUUID: strings.Repeat("a", 32), FilesystemType: "ext4"}
	if _, err := engine.lifecycle.ConfirmWorkspaceCreate(context.Background(), lifecycle.WorkspaceConfirmCreateRequest{OperationID: create.OperationID, WorkspaceID: create.WorkspaceID, Fingerprint: begin.Fingerprint, Source: source}); err != nil {
		t.Fatal(err)
	}
	wrapped := &workspaceEngineHost{fakeHost: host.fakeHost, store: store}
	kernel := &workspaceEngineKernel{store: store, host: host.fakeHost}
	engine.providers.Cgroup, engine.providers.Isolation, engine.providers.Filesystem, engine.providers.WorkspaceAttachments = wrapped, wrapped, wrapped, kernel
	engine.providers.WorkspaceSources = kernel
	if _, err := engine.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("lost final transaction passed")
	}
	progress, err := engine.lifecycle.GetOperationProgress(context.Background(), request.OperationID)
	if err != nil || !store.failed || len(progress.Receipts) != 11 || progress.IOIntent == nil || !progress.Operation.State.Active() {
		t.Fatal("fault did not retain complete original admission", err)
	}
	calls := len(kernel.calls)
	result, err := engine.CreateContainer(context.Background(), request)
	if err != nil || result.ContainerAttempt == nil || result.ContainerAttempt.Attempt.Phase != domain.AttemptCreated {
		t.Fatal("original final receipt replay failed", err)
	}
	if len(kernel.calls) != calls || admission.writes != 1 {
		t.Fatal("final replay repeated Workspace or I/O effects")
	}
}
