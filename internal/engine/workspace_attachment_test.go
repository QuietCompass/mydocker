package engine

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// workspaceEngineHost adds actual-shaped readback metadata to the existing
// entirely fake host. None of these methods opens a namespace or a cgroup.
type workspaceEngineHost struct {
	*fakeHost
	store   state.Store
	binding *ownership.WorkspaceAttachmentBinding
}

// EnsureBundle retains the exact lease in the fake realized bundle instead of
// weakening the production bundle consistency check for this fixture.
func (host *workspaceEngineHost) EnsureBundle(ctx context.Context, request provider.BundleRequest) (ownership.Receipt, error) {
	receipt, err := host.fakeHost.EnsureBundle(ctx, request)
	if err != nil {
		return receipt, err
	}
	host.binding = request.Workspace.Clone()
	receipt.Attributes["workspace_binding_sha256"], err = request.Workspace.EvidenceDigest()
	if err != nil {
		return ownership.Receipt{}, err
	}
	receipt.Attributes["image_digest"] = request.ImageDigest
	receipt.Attributes["rootfs_source_id"] = "m4b-rootfs-source"
	return host.workspaceReceipt(receipt, nil, request.SandboxID, request.AttemptID)
}

// ResolveBundle supplies the separately retained immutable binding and applies
// the real projection validator before returning the fake image process.
func (host *workspaceEngineHost) ResolveBundle(_ context.Context, request provider.OwnedReceiptRequest) (provider.ResolvedBundle, error) {
	if err := request.ValidateFor(ownership.ProviderFilesystem, ownership.KindBundle); err != nil {
		return provider.ResolvedBundle{}, err
	}
	host.mu.Lock()
	result := provider.ResolvedBundle{Process: host.resolvedBundleProcess.Clone(), RootfsSourceID: "m4b-rootfs-source", BundleEvidenceSHA256: request.Receipt.EvidenceSHA256, RootfsView: host.resolvedBundleRootfsView.Clone(), Workspace: host.binding.Clone()}
	host.mu.Unlock()
	return result, result.ValidateFor(request)
}

// workspaceReceipt fixes the receipt scope before the fake effect is returned
// and keeps the retained fake inventory identical to the checkpoint input.
func (host *workspaceEngineHost) workspaceReceipt(receipt ownership.Receipt, err error, sandbox domain.SandboxID, attempt domain.AttemptID) (ownership.Receipt, error) {
	if err != nil {
		return receipt, err
	}
	receipt.Attributes["sandbox_id"] = string(sandbox)
	receipt.Attributes["attempt_id"] = string(attempt)
	host.mu.Lock()
	host.receipts[receipt.Kind] = receipt.Clone()
	host.mu.Unlock()
	return receipt, nil
}

// EnsureAttemptCgroup supplies the original scoped cgroup receipt required for pin planning.
func (host *workspaceEngineHost) EnsureAttemptCgroup(ctx context.Context, request provider.AttemptCgroupRequest) (ownership.Receipt, error) {
	r, err := host.fakeHost.EnsureAttemptCgroup(ctx, request)
	return host.workspaceReceipt(r, err, request.SandboxID, request.AttemptID)
}

// EnsureInitProcess preserves the same create-bound identity and immutable Workspace input.
func (host *workspaceEngineHost) EnsureInitProcess(ctx context.Context, request provider.InitProcessRequest) (ownership.Receipt, error) {
	r, err := host.fakeHost.EnsureInitProcess(ctx, request)
	return host.workspaceReceipt(r, err, request.SandboxID, request.AttemptID)
}

// EnsureNamespace copies only the original init receipt's scope into fake kernel evidence.
func (host *workspaceEngineHost) EnsureNamespace(ctx context.Context, request provider.NamespaceRequest) (ownership.Receipt, error) {
	r, err := host.fakeHost.EnsureNamespace(ctx, request)
	return host.workspaceReceipt(r, err, domain.SandboxID(request.Process.Attributes["sandbox_id"]), domain.AttemptID(request.Process.Attributes["attempt_id"]))
}

// EnsureRootfs refuses pivot before the separately committed real pin and
// returns a stable synthetic ACK digest for the subsequent typed query.
func (host *workspaceEngineHost) EnsureRootfs(ctx context.Context, request provider.RootfsRequest) (ownership.Receipt, error) {
	var lease state.WorkspaceAttachmentRecord
	if err := host.store.View(ctx, func(reader state.Reader) error {
		var err error
		lease, err = reader.GetWorkspaceAttachment(request.AttemptID)
		return err
	}); err != nil {
		return ownership.Receipt{}, err
	}
	if lease.Pin == nil || lease.Kernel == nil || lease.Kernel.PinIntent == nil {
		return ownership.Receipt{}, errors.New("pivot preceded durable pin")
	}
	r, err := host.fakeHost.EnsureRootfs(ctx, request)
	if err != nil {
		return r, err
	}
	r.Attributes["source_id"] = string(request.SourceID)
	r.Attributes["launcher_evidence_sha256"] = strings.Repeat("f", 64)
	return host.workspaceReceipt(r, nil, request.Workspace.SandboxID, request.AttemptID)
}

// ObserveWorkspaceRootfs models independent PID1 facts after the complete
// original receipt checkpoint and rejects an observer called after init removal.
func (host *workspaceEngineHost) ObserveWorkspaceRootfs(ctx context.Context, request provider.WorkspaceRootfsObservationRequest) (provider.WorkspaceRootfsObservation, error) {
	if err := request.Validate(); err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	host.mu.Lock()
	live := host.present[ownership.KindInitProcess]
	host.mu.Unlock()
	if !live {
		return provider.WorkspaceRootfsObservation{}, errors.New("no live ACK authority")
	}
	if err := host.store.View(ctx, func(reader state.Reader) error {
		op, err := reader.GetOperation(request.Receipt.Owner.OperationID)
		if err != nil {
			return err
		}
		if len(op.Receipts) != 10 || !reflect.DeepEqual(op.Receipts[9], request.Receipt) {
			return errors.New("ACK query preceded rootfs checkpoint")
		}
		return nil
	}); err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	b, _ := request.Preparation.Workspace.EvidenceDigest()
	r, _ := ownership.EvidenceDigest(request.Receipt)
	root := isolation.RootfsViewObjectIdentity{MountID: 30, DeviceMinor: 30, Inode: 1, Mode: 0040755, FilesystemMagic: 0x794c7630}
	target := root
	target.Inode = 2
	actual := isolation.WorkspaceRootfsEvidence{SchemaVersion: 1, BindingSHA256: b, BootID: "11111111-2222-4333-8444-555555555555", MountNamespaceDevice: 2, MountNamespaceInode: 20, Root: root, Target: target, RootMount: isolation.RootfsViewMountIdentity{MountID: 30, ParentMountID: 1, DeviceMinor: 30, Root: "/", Target: "/", Filesystem: "overlay", Source: "overlay", MountOptions: []string{"nodev", "nosuid", "rw"}, SuperOptions: []string{"rw"}}, MountInfoSHA256: strings.Repeat("a", 64), TargetPath: "/workspace", TargetUnmounted: true}
	observation := provider.WorkspaceRootfsObservation{RootfsReceiptSHA256: r, RootfsPreparationSHA256: request.Receipt.Attributes["launcher_evidence_sha256"], Actual: actual}
	return observation, observation.ValidateFor(request)
}

// workspaceEngineKernel models independent kernel resources and retained
// backend proof, asserting state-before-effect ordering on every actual call.
type workspaceEngineKernel struct {
	store       state.Store
	host        *fakeHost
	pin, mount  *ownership.Receipt
	mountAbsent *ownership.WorkspaceMountAbsenceProof
	calls       []string
	fail        string
	failed      bool
}

// CaptureRecoverySnapshot retains detached metadata for the engine's final
// source barrier. This fixture has no filesystem evidence or native side effects.
func (k *workspaceEngineKernel) CaptureRecoverySnapshot(ctx context.Context, workspaces []state.WorkspaceRecord, operations []state.OperationRecord, leases []state.WorkspaceAttachmentRecord) (func(context.Context) error, error) {
	if err := k.VerifyRecoverySnapshot(ctx, workspaces, operations, leases); err != nil {
		return nil, err
	}
	if workspaces != nil {
		copies := make([]state.WorkspaceRecord, len(workspaces))
		for index, record := range workspaces {
			copies[index] = record.Clone()
		}
		workspaces = copies
	}
	if operations != nil {
		copies := make([]state.OperationRecord, len(operations))
		for index, record := range operations {
			copies[index] = record.Clone()
		}
		operations = copies
	}
	if leases != nil {
		copies := make([]state.WorkspaceAttachmentRecord, len(leases))
		for index, record := range leases {
			copies[index] = record.Clone()
		}
		leases = copies
	}
	return func(ctx context.Context) error {
		return k.VerifyRecoverySnapshot(ctx, workspaces, operations, leases)
	}, nil
}

// VerifyRecoverySnapshot models a separate source backend's read-only barrier
// and checks every object against this fixture's exact same store snapshot.
func (k *workspaceEngineKernel) VerifyRecoverySnapshot(ctx context.Context, workspaces []state.WorkspaceRecord, operations []state.OperationRecord, leases []state.WorkspaceAttachmentRecord) error {
	return k.store.View(ctx, func(reader state.Reader) error {
		actual, err := reader.ListWorkspaces("")
		if err != nil {
			return err
		}
		ops, err := reader.ListOperations()
		if err != nil {
			return err
		}
		attachments, err := reader.ListWorkspaceAttachments()
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(actual, workspaces) || !reflect.DeepEqual(ops, operations) || !reflect.DeepEqual(attachments, leases) {
			return errors.New("source barrier received stale metadata")
		}
		return nil
	})
}

// lease reads the actual transaction state used by the engine under test.
func (k *workspaceEngineKernel) lease(ctx context.Context, attempt domain.AttemptID) (record state.WorkspaceAttachmentRecord, err error) {
	err = k.store.View(ctx, func(reader state.Reader) error {
		var err error
		record, err = reader.GetWorkspaceAttachment(attempt)
		return err
	})
	return record, err
}

// fault models one response or observation failure without retrying an effect internally.
func (k *workspaceEngineKernel) fault(name string) error {
	k.calls = append(k.calls, name)
	if k.fail == name && !k.failed {
		k.failed = true
		return errors.New("injected Workspace " + name)
	}
	return nil
}

// PlanPin reports independent fake namespace facts and refuses a plan after effects started.
func (k *workspaceEngineKernel) PlanPin(ctx context.Context, request provider.WorkspacePinPlanRequest) (ownership.WorkspacePinIntent, error) {
	if err := request.Validate(); err != nil {
		return ownership.WorkspacePinIntent{}, err
	}
	lease, err := k.lease(ctx, request.Binding.AttemptID)
	if err != nil {
		return ownership.WorkspacePinIntent{}, err
	}
	if lease.EffectsStarted {
		return ownership.WorkspacePinIntent{}, errors.New("replanned durable intent")
	}
	if err := k.fault("plan"); err != nil {
		return ownership.WorkspacePinIntent{}, err
	}
	b, _ := request.Binding.EvidenceDigest()
	i, _ := ownership.EvidenceDigest(request.Init)
	n, _ := ownership.EvidenceDigest(request.MountNamespace)
	intent := ownership.WorkspacePinIntent{SchemaVersion: 1, BindingSHA256: b, Owner: request.Binding.Owner, AttemptID: request.Binding.AttemptID, BootID: "11111111-2222-4333-8444-555555555555", HostMountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 2, Inode: 10}, TargetMountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 2, Inode: 20}, InitReceiptSHA256: i, MountNamespaceReceiptSHA256: n, PinRoot: ownership.WorkspacePathIdentity{Device: 40, Inode: 41, MountID: 42}, PinKey: "workspace-pin-" + b}
	return intent, intent.Validate()
}

// workspaceKernelReceipt binds synthetic actual effects to the full state permission.
func workspaceKernelReceipt(pin provider.WorkspacePinRequest, kind ownership.Kind, mount *ownership.WorkspaceMountIntent) ownership.Receipt {
	b, _ := pin.Plan.Binding.EvidenceDigest()
	p, _ := pin.Intent.EvidenceDigest()
	attrs := map[string]string{"workspace_binding_sha256": b, "pin_intent_sha256": p, "workspace_id": string(pin.Plan.Binding.WorkspaceID), "workspace_generation": strconv.FormatUint(uint64(pin.Plan.Binding.WorkspaceGeneration), 10), "attempt_id": string(pin.Plan.Binding.AttemptID), "mode": string(pin.Plan.Binding.Mode), "target": pin.Plan.Binding.Target}
	if mount != nil {
		attrs["mount_intent_sha256"], _ = mount.EvidenceDigest()
	}
	evidence, _ := ownership.EvidenceDigest(attrs)
	return ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderLinux, Kind: kind, Owner: pin.Plan.Binding.Owner, LocalID: pin.Intent.PinKey, EvidenceSHA256: evidence, Attributes: attrs}
}

// EnsurePin checks durable permission, then simulates a response-loss window after creation.
func (k *workspaceEngineKernel) EnsurePin(ctx context.Context, request provider.WorkspacePinRequest) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	lease, err := k.lease(ctx, request.Plan.Binding.AttemptID)
	if err != nil {
		return ownership.Receipt{}, err
	}
	if !lease.EffectsStarted || lease.Kernel == nil || lease.Kernel.CleanupIntent != nil || !reflect.DeepEqual(lease.Kernel.PinIntent, &request.Intent) {
		return ownership.Receipt{}, errors.New("pin preceded state intent or followed cleanup")
	}
	if k.pin == nil {
		r := workspaceKernelReceipt(request, ownership.KindWorkspaceNamespacePin, nil)
		k.pin = &r
	}
	if err := k.fault("pin"); err != nil {
		return ownership.Receipt{}, err
	}
	return k.pin.Clone(), nil
}

// InspectPin is purely observational even after the live init has exited.
func (k *workspaceEngineKernel) InspectPin(_ context.Context, request provider.WorkspacePinRequest) (provider.WorkspaceKernelObservation, error) {
	if err := request.Validate(); err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	if err := k.fault("inspect-pin"); err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	if k.pin == nil {
		return provider.WorkspaceKernelObservation{Presence: provider.PresenceAbsent}, nil
	}
	return provider.WorkspaceKernelObservation{Presence: provider.PresencePresent, Receipt: receiptPointer(*k.pin)}, nil
}

// EnsureMount verifies the actual ACK plus independently committed permission before an effect.
func (k *workspaceEngineKernel) EnsureMount(ctx context.Context, request provider.WorkspaceMountRequest) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	lease, err := k.lease(ctx, request.Pin.Plan.Binding.AttemptID)
	if err != nil {
		return ownership.Receipt{}, err
	}
	if lease.Pin == nil || lease.Kernel == nil || lease.Kernel.CleanupIntent != nil || !reflect.DeepEqual(lease.Kernel.MountIntent, &request.Intent) {
		return ownership.Receipt{}, errors.New("mount preceded state intent or followed cleanup")
	}
	if k.mount == nil {
		r := workspaceKernelReceipt(request.Pin, ownership.KindWorkspaceMount, &request.Intent)
		k.mount = &r
	}
	if err := k.fault("mount"); err != nil {
		return ownership.Receipt{}, err
	}
	return k.mount.Clone(), nil
}

// InspectMount retains the stricter actual-ACK request for active acquisition replay.
func (k *workspaceEngineKernel) InspectMount(ctx context.Context, request provider.WorkspaceMountRequest) (provider.WorkspaceKernelObservation, error) {
	if err := request.Validate(); err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	return k.InspectRetainedMount(ctx, request.Observation())
}

// InspectRetainedMount proves recovery does not need a dead shim's ACK or repeat a mount.
func (k *workspaceEngineKernel) InspectRetainedMount(_ context.Context, request provider.WorkspaceMountObservationRequest) (provider.WorkspaceKernelObservation, error) {
	if err := request.Validate(); err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	if err := k.fault("inspect-mount"); err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	if k.mount == nil {
		return provider.WorkspaceKernelObservation{Presence: provider.PresenceAbsent}, nil
	}
	return provider.WorkspaceKernelObservation{Presence: provider.PresencePresent, Receipt: receiptPointer(*k.mount)}, nil
}

// RemoveMount requires the durable fence and terminated init, then retains a
// complete independent proof even if the first response is lost.
func (k *workspaceEngineKernel) RemoveMount(ctx context.Context, request provider.WorkspaceCleanupRequest) (ownership.WorkspaceMountAbsenceProof, error) {
	if err := request.Validate(); err != nil {
		return ownership.WorkspaceMountAbsenceProof{}, err
	}
	lease, err := k.lease(ctx, request.Pin.Plan.Binding.AttemptID)
	if err != nil {
		return ownership.WorkspaceMountAbsenceProof{}, err
	}
	k.host.mu.Lock()
	live := k.host.present[ownership.KindInitProcess]
	k.host.mu.Unlock()
	if live || lease.Kernel == nil || !reflect.DeepEqual(lease.Kernel.CleanupIntent, &request.Intent) {
		return ownership.WorkspaceMountAbsenceProof{}, errors.New("unmount preceded cleanup fence or init termination")
	}
	if k.mountAbsent == nil {
		c, _ := request.Intent.EvidenceDigest()
		s, _ := request.Pin.Plan.Binding.Source.EvidenceDigest()
		p := ownership.WorkspaceMountAbsenceProof{SchemaVersion: 1, CleanupIntentSHA256: c, Method: ownership.WorkspaceMountNeverAuthorized, ObservationBootID: request.Pin.Intent.BootID, HostMountNamespace: request.Pin.Intent.HostMountNamespace, TargetMountNamespace: request.Pin.Intent.TargetMountNamespace, SourceSHA256: s, SourceVerified: true, EvidenceSHA256: strings.Repeat("c", 64)}
		if request.MountIntent != nil {
			p.Method = ownership.WorkspaceMountNamespaceReadback
			p.MountTableComplete = true
			p.TargetAbsent = true
			p.SourceMountsAbsent = true
		}
		k.mountAbsent = &p
	}
	k.mount = nil
	if err := k.fault("unmount"); err != nil {
		return ownership.WorkspaceMountAbsenceProof{}, err
	}
	return *k.mountAbsent, nil
}

// RemovePin requires both backend-durable and separately state-durable mount
// absence before simulating release of the last reference.
func (k *workspaceEngineKernel) RemovePin(ctx context.Context, request provider.WorkspaceUnpinRequest) (ownership.WorkspacePinAbsenceProof, error) {
	if err := request.Validate(); err != nil {
		return ownership.WorkspacePinAbsenceProof{}, err
	}
	lease, err := k.lease(ctx, request.Cleanup.Pin.Plan.Binding.AttemptID)
	if err != nil {
		return ownership.WorkspacePinAbsenceProof{}, err
	}
	if lease.Kernel == nil || !reflect.DeepEqual(lease.Kernel.MountAbsent, &request.MountAbsent) || !reflect.DeepEqual(k.mountAbsent, &request.MountAbsent) || k.mount != nil {
		return ownership.WorkspacePinAbsenceProof{}, errors.New("unpin preceded independently durable mount absence")
	}
	c, _ := request.Cleanup.Intent.EvidenceDigest()
	m, _ := request.MountAbsent.EvidenceDigest()
	s, _ := request.Cleanup.Pin.Plan.Binding.Source.EvidenceDigest()
	p := ownership.WorkspacePinAbsenceProof{SchemaVersion: 1, CleanupIntentSHA256: c, MountAbsenceSHA256: m, Method: ownership.WorkspacePinInventoryReadback, ObservationBootID: request.MountAbsent.ObservationBootID, HostMountNamespace: request.MountAbsent.HostMountNamespace, PinRoot: request.Cleanup.Pin.Intent.PinRoot, PinKey: request.Cleanup.Pin.Intent.PinKey, SourceSHA256: s, SourceVerified: true, InventoryComplete: true, PinMountAbsent: true, TargetEntryAbsent: true, HelpersClosed: true, ReferencesClosed: true, EvidenceSHA256: strings.Repeat("d", 64)}
	k.pin = nil
	if err := k.fault("unpin"); err != nil {
		return ownership.WorkspacePinAbsenceProof{}, err
	}
	return p, p.Validate()
}

// workspaceKernelFixture composes the real engine and transaction coordinator
// with separately held fake host, kernel resources and backend evidence.
func workspaceKernelFixture(t *testing.T, suffix string) (*Engine, *state.MemoryStore, *workspaceEngineKernel, lifecycle.ContainerCreateRequest) {
	t.Helper()
	host := newFakeHost()
	e, store := testEngine(t, host)
	kernel, request := wireWorkspaceKernelFixture(t, e, store, host, suffix)
	return e, store, kernel, request
}

// wireWorkspaceKernelFixture shares exact state and owner authority across
// independently injectable storage, host and kernel boundaries.
func wireWorkspaceKernelFixture(t *testing.T, e *Engine, store state.Store, host *fakeHost, suffix string) (*workspaceEngineKernel, lifecycle.ContainerCreateRequest) {
	t.Helper()
	r := workspaceEngineRequest(t, e, host, suffix)
	wrapped := &workspaceEngineHost{fakeHost: host, store: store}
	kernel := &workspaceEngineKernel{store: store, host: host}
	e.providers.Cgroup, e.providers.Isolation, e.providers.Filesystem, e.providers.WorkspaceAttachments = wrapped, wrapped, wrapped, kernel
	e.providers.WorkspaceSources = kernel
	return kernel, r
}

// workspaceCheckpointStore injects one failed transaction before publication,
// retaining the real store's rollback and durable serialization behavior.
type workspaceCheckpointStore struct {
	state.Store
	attempt domain.AttemptID
	phase   string
	failed  bool
}

// Update rejects only the selected phase after it was validated in a real
// transaction; no fake successful checkpoint or partial store write is allowed.
func (store *workspaceCheckpointStore) Update(ctx context.Context, apply func(state.Tx) error) error {
	return store.Store.Update(ctx, func(tx state.Tx) error {
		if err := apply(tx); err != nil {
			return err
		}
		if store.failed || store.attempt == "" {
			return nil
		}
		lease, err := tx.GetWorkspaceAttachment(store.attempt)
		if err != nil {
			return nil
		}
		if lease.Kernel == nil {
			return nil
		}
		match := false
		switch store.phase {
		case "pin-intent":
			match = lease.Kernel.PinIntent != nil && lease.Pin == nil
		case "pin-receipt":
			match = lease.Pin != nil && lease.Kernel.MountIntent == nil
		case "mount-intent":
			match = lease.Kernel.MountIntent != nil && lease.Mount == nil
		case "mount-receipt":
			match = lease.Mount != nil
		case "mount-absence":
			match = lease.Kernel.MountAbsent != nil && lease.Kernel.PinAbsent == nil
		case "pin-absence":
			match = lease.Kernel.PinAbsent != nil && lease.State != state.WorkspaceLeaseReleased
		case "release":
			match = lease.State == state.WorkspaceLeaseReleased
		}
		if match {
			store.failed = true
			return errors.New("injected durable Workspace checkpoint failure: " + store.phase)
		}
		return nil
	})
}

// TestWorkspaceEngineFileReopenAcrossAcquisitionCheckpoints proves failed CAS
// never authorizes a later effect and real v12 files resume the same incarnation.
func TestWorkspaceEngineFileReopenAcrossAcquisitionCheckpoints(t *testing.T) {
	for _, phase := range []string{"pin-intent", "pin-receipt", "mount-intent", "mount-receipt"} {
		t.Run(phase, func(t *testing.T) {
			path := filepath.Join(secureEngineStateDirectory(t), "state.json")
			file, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = file.Close() })
			store := &workspaceCheckpointStore{Store: file, phase: phase}
			host := newFakeHost()
			e, err := NewWithClock(store, testProviders(t, host), fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			k, r := wireWorkspaceKernelFixture(t, e, store, host, "file-"+phase)
			store.attempt = r.AttemptID
			if _, err := e.CreateContainer(context.Background(), r); err == nil || !store.failed {
				t.Fatal("checkpoint fault was bypassed", err)
			}
			lease, _ := k.lease(context.Background(), r.AttemptID)
			if lease.State != state.WorkspaceLeaseReserved || lease.Release != nil {
				t.Fatal("failed checkpoint released or completed lease")
			}
			if phase == "pin-intent" && k.pin != nil {
				t.Fatal("pin mutation preceded permission publication")
			}
			if phase == "mount-intent" && k.mount != nil {
				t.Fatal("mount mutation preceded permission publication")
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal("v12 reopen", err)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			k.store = reopened
			e.providers.Isolation.(*workspaceEngineHost).store = reopened
			restarted, err := NewWithClock(reopened, e.providers, fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restarted.Reconcile(context.Background()); err != nil {
				t.Fatal("reconcile failed checkpoint", err)
			}
			result, err := restarted.CreateContainer(context.Background(), r)
			if err != nil || result.ContainerAttempt.Attempt.Phase != domain.AttemptCreated {
				t.Fatal("replayed create", err)
			}
			if err := reopened.Close(); err != nil {
				t.Fatal(err)
			}
			adopted, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal("adopted receipt broke persisted kernel authority", err)
			}
			if err := adopted.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestWorkspaceEngineCleanupCheckpointsFenceOldResources proves each typed
// proof and final release needs its own durable commit before legacy inverses.
func TestWorkspaceEngineCleanupCheckpointsFenceOldResources(t *testing.T) {
	for _, phase := range []string{"mount-absence", "pin-absence", "release"} {
		t.Run(phase, func(t *testing.T) {
			host := newFakeHost()
			memory := state.NewMemoryStore()
			store := &workspaceCheckpointStore{Store: memory, phase: phase}
			e, err := NewWithClock(store, testProviders(t, host), fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			k, r := wireWorkspaceKernelFixture(t, e, store, host, "proof-"+phase)
			if _, err := e.CreateContainer(context.Background(), r); err != nil {
				t.Fatal(err)
			}
			store.attempt = r.AttemptID
			request := lifecycle.ContainerActionRequest{OperationID: "delete-" + r.OperationID, ContainerID: r.ContainerID}
			if _, err := e.DeleteContainer(context.Background(), request); err == nil || !store.failed {
				t.Fatal("expected proof checkpoint fault", err)
			}
			host.mu.Lock()
			order := append([]ownership.Kind(nil), host.cleanupOrder...)
			host.mu.Unlock()
			if !reflect.DeepEqual(order, []ownership.Kind{ownership.KindInitProcess}) {
				t.Fatalf("uncommitted Workspace proof allowed old inverses: %v", order)
			}
			lease, _ := k.lease(context.Background(), r.AttemptID)
			if lease.State != state.WorkspaceLeaseReleasePending {
				t.Fatal("uncommitted proof freed lease")
			}
			if _, err := e.Reconcile(context.Background()); err != nil {
				t.Fatal("proof recovery", err)
			}
			if _, err := e.DeleteContainer(context.Background(), request); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestWorkspaceEngineStartRefusesForeignMount ensures an independently
// changed mount cannot reach the start gate despite a valid Created projection.
func TestWorkspaceEngineStartRefusesForeignMount(t *testing.T) {
	e, _, k, r := workspaceKernelFixture(t, "start-foreign")
	if _, err := e.CreateContainer(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	original := k.mount.Clone()
	k.mount.EvidenceSHA256 = strings.Repeat("0", 64)
	request := lifecycle.ContainerActionRequest{OperationID: "start-" + r.OperationID, ContainerID: r.ContainerID}
	if _, err := e.StartContainer(context.Background(), request); err == nil {
		t.Fatal("foreign mount released gate")
	}
	if k.host.releaseCalls != 0 {
		t.Fatal("gate was consumed before exact mount verification")
	}
	k.mount = &original
	if _, err := e.StartContainer(context.Background(), request); err != nil {
		t.Fatal("exact mount resume", err)
	}
	if k.host.releaseCalls != 1 {
		t.Fatal("exact resumed start did not consume exactly one gate")
	}
}

// TestWorkspaceEngineReusesSourceAfterRelease proves a new Attempt gets a
// distinct lease and mount while retaining the original immutable data source.
func TestWorkspaceEngineReusesSourceAfterRelease(t *testing.T) {
	e, store, first, request := workspaceKernelFixture(t, "reuse-source")
	if _, err := e.CreateContainer(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	old, _ := first.lease(context.Background(), request.AttemptID)
	if _, err := e.DeleteContainer(context.Background(), lifecycle.ContainerActionRequest{OperationID: "delete-" + request.OperationID, ContainerID: request.ContainerID}); err != nil {
		t.Fatal(err)
	}
	request.OperationID += "-next"
	request.ContainerID += "-next"
	request.AttemptID += "-next"
	request.Workspace.Mode = domain.WorkspaceReadOnly
	next := &workspaceEngineKernel{store: store, host: first.host}
	e.providers.WorkspaceAttachments, e.providers.WorkspaceSources = next, next
	if _, err := e.CreateContainer(context.Background(), request); err != nil {
		t.Fatal("next Attempt could not attach retained source", err)
	}
	lease, _ := next.lease(context.Background(), request.AttemptID)
	if lease.Source != old.Source || lease.Owner == old.Owner || lease.Pin.LocalID == old.Pin.LocalID || lease.Mode != domain.WorkspaceReadOnly {
		t.Fatal("new Attempt transferred an old mount or changed source authority")
	}
	if _, err := e.DeleteContainer(context.Background(), lifecycle.ContainerActionRequest{OperationID: "delete-" + request.OperationID, ContainerID: request.ContainerID}); err != nil {
		t.Fatal("next Attempt cleanup", err)
	}
}

// TestWorkspaceEngineDiscoveryFailureIsReadOnly proves an unavailable retained
// mount blocks reconciliation before conditions, cleanup or any new effect.
func TestWorkspaceEngineDiscoveryFailureIsReadOnly(t *testing.T) {
	e, _, k, request := workspaceKernelFixture(t, "discovery-barrier")
	if _, err := e.CreateContainer(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	before, err := e.recoverySnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	k.fail = "inspect-mount"
	if _, err := e.Reconcile(context.Background()); err == nil {
		t.Fatal("unavailable retained mount passed recovery barrier")
	}
	after, err := e.recoverySnapshot(context.Background())
	if err != nil || !reflect.DeepEqual(before, after) || len(k.host.cleanupOrder) != 0 || k.host.releaseCalls != 0 {
		t.Fatal("failed discovery modified metadata or host effects", err)
	}
}

// TestWorkspaceEngineLegacyEffectsRemainUnknown models a safely migrated v11
// record; its boolean effect flag never becomes a fabricated kernel intent.
func TestWorkspaceEngineLegacyEffectsRemainUnknown(t *testing.T) {
	e, _, k, request := workspaceKernelFixture(t, "legacy-unknown")
	if _, err := e.lifecycle.BeginContainerCreate(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	snapshot, err := e.recoverySnapshot(context.Background())
	if err != nil || len(snapshot.workspaceAttachments) != 1 {
		t.Fatal("legacy fixture snapshot", err)
	}
	snapshot.workspaceAttachments[0].EffectsStarted = true
	if err := snapshot.workspaceAttachments[0].Validate(); err != nil {
		t.Fatal("invalid historical fixture", err)
	}
	plan := RecoveryPlan{}
	if err := e.discoverWorkspaceAttachments(context.Background(), snapshot, &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.Issues) != 1 || plan.Issues[0].Presence != provider.PresenceUnknown || len(k.calls) != 0 || snapshot.workspaceAttachments[0].Kernel != nil {
		t.Fatal("historical effects were reinterpreted or inspected without authority")
	}
	if _, err := e.CreateContainer(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	lease, _ := k.lease(context.Background(), request.AttemptID)
	lease.Kernel = nil
	lease.State = state.WorkspaceLeaseReleased
	binding, _ := lease.BindingDigest()
	lease.Release = &state.WorkspaceAttachmentReleaseProof{OperationID: "historical-delete", BindingSHA256: binding, MountAbsentSHA256: strings.Repeat("c", 64), PinAbsentSHA256: strings.Repeat("d", 64)}
	if err := lease.Validate(); err != nil {
		t.Fatal("invalid historical released fixture", err)
	}
	snapshot.workspaceAttachments = []state.WorkspaceAttachmentRecord{lease}
	k.calls = nil
	plan = RecoveryPlan{}
	if err := e.discoverWorkspaceAttachments(context.Background(), snapshot, &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.Issues) != 1 || plan.Issues[0].Presence != provider.PresenceUnknown || len(k.calls) != 0 {
		t.Fatal("historical release digests were mistaken for typed kernel proof")
	}
}

// TestWorkspaceEngineAttachmentLifecycle proves both single-lease RW and RO
// reach Created only after real-shaped mount receipt and release before legacy cleanup.
func TestWorkspaceEngineAttachmentLifecycle(t *testing.T) {
	for _, mode := range []domain.WorkspaceMode{domain.WorkspaceReadWrite, domain.WorkspaceReadOnly} {
		t.Run(string(mode), func(t *testing.T) {
			e, _, k, r := workspaceKernelFixture(t, "attach-"+string(mode))
			r.Workspace.Mode = mode
			result, err := e.CreateContainer(context.Background(), r)
			if err != nil || result.ContainerAttempt == nil || result.ContainerAttempt.Attempt.Phase != domain.AttemptCreated {
				progress, _ := e.lifecycle.GetOperationProgress(context.Background(), r.OperationID)
				t.Fatalf("create: %+v %v cause=%+v", result, err, progress.RollbackCause)
			}
			lease, _ := k.lease(context.Background(), r.AttemptID)
			if lease.State != state.WorkspaceLeaseAttached || lease.Kernel.MountIntent.Mode != mode || lease.Pin == nil || lease.Mount == nil {
				t.Fatalf("incomplete attachment %+v", lease)
			}
			before := append([]string(nil), k.calls...)
			if _, err := e.CreateContainer(context.Background(), r); err != nil || !reflect.DeepEqual(before, k.calls) {
				t.Fatal("exact replay reacquired Workspace", err)
			}
			if _, err := e.DeleteContainer(context.Background(), lifecycle.ContainerActionRequest{OperationID: "delete-" + r.OperationID, ContainerID: r.ContainerID}); err != nil {
				t.Fatal(err)
			}
			if k.pin != nil || k.mount != nil {
				t.Fatal("legacy deletion left independent Workspace effects")
			}
			k.host.mu.Lock()
			order := append([]ownership.Kind(nil), k.host.cleanupOrder...)
			k.host.mu.Unlock()
			if len(order) < 2 || order[0] != ownership.KindInitProcess || order[1] != ownership.KindRootfsMount {
				t.Fatalf("cleanup did not quiesce before old inverse: %v", order)
			}
			data, err := e.lifecycle.GetWorkspace(context.Background(), r.Workspace.WorkspaceID)
			if err != nil || data.Workspace.Phase != domain.WorkspaceReady {
				t.Fatal("Attempt delete destroyed shared source", err)
			}
		})
	}
}

// TestWorkspaceEngineAcquisitionResponseLoss preserves the lease across both
// pre-receipt windows and retries the same state permission without replanning.
func TestWorkspaceEngineAcquisitionResponseLoss(t *testing.T) {
	for _, stage := range []string{"pin", "mount"} {
		t.Run(stage, func(t *testing.T) {
			e, _, k, r := workspaceKernelFixture(t, "lost-"+stage)
			k.fail = stage
			if _, err := e.CreateContainer(context.Background(), r); err == nil {
				t.Fatal("expected response loss")
			}
			lease, _ := k.lease(context.Background(), r.AttemptID)
			if !lease.EffectsStarted || lease.State != state.WorkspaceLeaseReserved {
				t.Fatal("lost response freed lease")
			}
			result, err := e.CreateContainer(context.Background(), r)
			if err != nil || result.ContainerAttempt.Attempt.Phase != domain.AttemptCreated {
				t.Fatal("exact resume", err)
			}
			plans := 0
			for _, call := range k.calls {
				if call == "plan" {
					plans++
				}
			}
			if plans != 1 {
				t.Fatalf("replanned %d times", plans)
			}
		})
	}
}

// TestWorkspaceEngineCleanupFailureBlocksLegacyInverse proves a response lost
// after unmount/unpin cannot trigger the old wrapper-absence shortcut and that
// restart resumes from independent durable proof without requiring a live ACK.
func TestWorkspaceEngineCleanupFailureBlocksLegacyInverse(t *testing.T) {
	for _, stage := range []string{"unmount", "unpin"} {
		t.Run(stage, func(t *testing.T) {
			e, store, k, r := workspaceKernelFixture(t, "cleanup-"+stage)
			if _, err := e.CreateContainer(context.Background(), r); err != nil {
				t.Fatal(err)
			}
			k.fail = stage
			request := lifecycle.ContainerActionRequest{OperationID: "delete-" + r.OperationID, ContainerID: r.ContainerID}
			if _, err := e.DeleteContainer(context.Background(), request); err == nil {
				t.Fatal("expected cleanup response loss")
			}
			lease, _ := k.lease(context.Background(), r.AttemptID)
			if lease.State != state.WorkspaceLeaseReleasePending || lease.Kernel.CleanupIntent == nil || lease.Release != nil {
				t.Fatal("uncertain cleanup released lease")
			}
			k.host.mu.Lock()
			order := append([]ownership.Kind(nil), k.host.cleanupOrder...)
			k.host.mu.Unlock()
			if !reflect.DeepEqual(order, []ownership.Kind{ownership.KindInitProcess}) {
				t.Fatalf("legacy inverse bypassed Workspace proof: %v", order)
			}
			reopened, err := NewWithClock(store, e.providers, fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := reopened.Reconcile(context.Background()); err != nil {
				t.Fatal("restart cleanup", err)
			}
			if _, err := reopened.DeleteContainer(context.Background(), request); err != nil {
				t.Fatal("exact delete replay", err)
			}
		})
	}
}

// TestWorkspaceEngineRollbackClosesPartialPin proves an authorized but
// uncheckpointed pin is cleaned under the original rollback and the source survives.
func TestWorkspaceEngineRollbackClosesPartialPin(t *testing.T) {
	e, _, k, r := workspaceKernelFixture(t, "rollback-pin")
	k.fail = "pin"
	if _, err := e.CreateContainer(context.Background(), r); err == nil {
		t.Fatal("expected pin response loss")
	}
	result, err := e.RollbackCreate(context.Background(), r.OperationID, lifecycle.Failure{Reason: operation.ReasonInternal, Message: "test original cancellation"})
	if err != nil || result.State != operation.StateFailed {
		t.Fatalf("rollback: %+v %v", result, err)
	}
	lease, _ := k.lease(context.Background(), r.AttemptID)
	if lease.State != state.WorkspaceLeaseReleased || lease.Pin != nil || lease.Kernel.MountAbsent.Method != ownership.WorkspaceMountNeverAuthorized || k.pin != nil {
		t.Fatalf("partial pin cleanup incomplete: %+v", lease)
	}
	if _, err := e.lifecycle.GetWorkspace(context.Background(), r.Workspace.WorkspaceID); err != nil {
		t.Fatal("rollback destroyed source", err)
	}
}

// TestExecutorWorkspaceDeleteRequiresOriginalInitRelease reuses a real Delete
// checkpoint on first inspection and retry. Changed custody or absence evidence
// cannot quiesce the Workspace, and checking the checkpoint never calls the actor.
func TestExecutorWorkspaceDeleteRequiresOriginalInitRelease(t *testing.T) {
	ctx := context.Background()
	store := state.NewMemoryStore()
	e, actor := NewIntegrationExecutorDelete(t, store, false)
	request := lifecycle.ContainerActionRequest{OperationID: "op-retry-delete", ContainerID: domain.ContainerID(actor.reference.Owner.Target.ID)}
	if _, err := e.DeleteContainer(ctx, request); !provider.IsNoEffect(err) {
		t.Fatalf("expected retained partial Delete: %v", err)
	}
	var op, create state.OperationRecord
	var pair state.ContainerAttemptRecord
	if err := store.View(ctx, func(r state.Reader) (err error) {
		if op, err = r.GetOperation(request.OperationID); err != nil {
			return err
		}
		if create, err = r.GetOperation(actor.reference.Owner.OperationID); err != nil {
			return err
		}
		pair, err = r.GetContainerAttempt(request.ContainerID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(op.Releases) != 10 || op.Releases[0].Resource.Kind != ownership.KindInitProcess {
		t.Fatal("missing actor's first init retirement")
	}
	init, err := ownership.WorkspaceAcquisitionReceipt(op.Releases[0].Resource)
	if err != nil {
		t.Fatal(err)
	}
	// The real Workspace I/O R5 checkpoint contains the canonical removed
	// observation. An idempotent already-absent reply is also sufficient.
	if op.Releases[0].EvidenceSHA256 != "08aede5edf57c10d572ef1d179a80239a5095fae2e39d9831550f305ce521194" {
		t.Fatal("fixture no longer matches the recorded R5 absence observation")
	}
	alreadyAbsent := op.Clone()
	observed := provider.CleanupObservation{Disposition: provider.CleanupAlreadyAbsent, After: provider.ResourceObservation{Presence: provider.PresenceAbsent, Verified: true}}
	alreadyAbsent.Releases[0], err = observed.Release(op.Operation.ID, op.Releases[0].Resource)
	if err != nil {
		t.Fatal(err)
	}
	if alreadyAbsent.Releases[0].EvidenceSHA256 == op.Releases[0].EvidenceSHA256 {
		t.Fatal("distinct cleanup observations produced identical evidence")
	}
	if err := verifyWorkspaceInitRelease(alreadyAbsent, create, pair, init); err != nil {
		t.Fatalf("replayed provider absence: %v", err)
	}
	calls, _ := actor.DeleteReadback()
	for i := 0; i < 2; i++ {
		if err := e.quiesceWorkspaceInit(ctx, request.OperationID, create, init, nil); err != nil {
			t.Fatalf("read original release: %v", err)
		}
	}
	after, _ := actor.DeleteReadback()
	if !reflect.DeepEqual(calls, after) || len(calls) == 0 || calls[0] != ownership.KindInitProcess {
		t.Fatal("release replay dispatched another init removal")
	}
	for _, name := range []string{"missing", "other-kinds", "other-delete", "other-owner", "other-generation", "other-digest", "unadopted", "bad-proof", "different-proof-digest", "blank-proof", "changed-acquisition", "changed-current-owner", "changed-create"} {
		t.Run(name, func(t *testing.T) {
			o, c, p, acquisition := op.Clone(), create.Clone(), pair.Clone(), init.Clone()
			release := &o.Releases[0]
			switch name {
			case "missing":
				o.Releases = nil
			case "other-kinds":
				o.Releases = o.Releases[1:]
			case "other-delete":
				release.CleanupOperationID = "op-foreign-delete"
			case "other-owner":
				release.Resource.Owner.OperationID = "op-foreign-create"
			case "other-generation":
				release.Resource.Owner.Generation++
			case "other-digest":
				release.Resource.EvidenceSHA256 = strings.Repeat("f", 64)
			case "unadopted":
				release.Resource.Adopted = false
			case "bad-proof":
				release.EvidenceSHA256 = ""
			case "different-proof-digest":
				release.EvidenceSHA256 = strings.Repeat("f", 64)
			case "blank-proof":
				release.EvidenceSHA256 = strings.Repeat(" ", 64)
			case "changed-acquisition":
				acquisition.LocalID = "other-init"
			case "changed-current-owner":
				p.HostResources = nil
			case "changed-create":
				c.ExecutorBinding = nil
			}
			if err := verifyWorkspaceInitRelease(o, c, p, acquisition); err == nil {
				t.Fatal("changed release or original accepted")
			}
		})
	}
}
