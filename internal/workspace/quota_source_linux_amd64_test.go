//go:build linux && amd64

package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/storagequota"
)

// quotaSourceTestManager replaces only ext4 quota ioctls. All source directory
// creation, chown, journal publication, unlink, close and state fences are real.
type quotaSourceTestManager struct {
	original    storagequota.ManagerOriginal
	reservation storagequota.Reservation
	authority   storagequota.DirectoryAuthority
	inspectErr  error
	reserveErr  error
	retires     int
}

// ObserveOriginal returns the same observed mount and manager through retries.
func (m *quotaSourceTestManager) ObserveOriginal(context.Context) (storagequota.ManagerOriginal, error) {
	return m.original, nil
}

// ReserveFresh admits one previously unused Workspace project of the same scope.
func (m *quotaSourceTestManager) ReserveFresh(_ context.Context, i storagequota.AllocationIntent, o storagequota.ManagerOriginal) (storagequota.Reservation, error) {
	if m.reserveErr != nil {
		return storagequota.Reservation{}, m.reserveErr
	}
	if o != m.original || m.reservation.ProjectID != 0 || i.Policy.Scope != storagequota.WorkspaceData {
		return storagequota.Reservation{}, ErrConflict
	}
	m.reservation = storagequota.Reservation{SchemaVersion: 3, Intent: i, Config: o.Config, Epoch: o.Epoch, Root: o.Root, ProjectID: o.Config.FirstProjectID}
	return m.reservation, m.reservation.Validate()
}

// PrepareLimits records only the actual reservation accepted by this fake manager.
func (m *quotaSourceTestManager) PrepareLimits(_ context.Context, r storagequota.Reservation) (storagequota.LimitObservation, error) {
	if r != m.reservation {
		return storagequota.LimitObservation{}, ErrConflict
	}
	return storagequota.LimitObservation{Reservation: r}, nil
}

// ReadFreshDirectories captures real unprivileged fstat identities before data
// ownership changes and checks the fixed single-leaf Workspace shape.
func (m *quotaSourceTestManager) ReadFreshDirectories(_ context.Context, r storagequota.Reservation, p *os.File, l []*os.File) (storagequota.FreshDirectoryObservation, error) {
	var fresh storagequota.FreshDirectoryObservation
	if len(l) != 1 || r != m.reservation {
		return fresh, ErrConflict
	}
	for i, f := range []*os.File{p, l[0]} {
		v, err := workspaceRemoveDirectoryIdentity(f)
		if err != nil {
			return fresh, err
		}
		facts := storagequota.FreshDirectoryFacts{FilesystemUUID: v.FilesystemUUID, Device: v.Device, MountID: v.MountID, Identity: storagequota.DirectoryIdentity(v.Stable), UID: v.UID, GID: v.GID, Mode: v.Mode}
		if i == 0 {
			fresh.Parent = facts
		} else {
			fresh.Leaves[0] = facts
		}
	}
	fresh.Reservation = r
	return fresh, nil
}

// PrepareDirectories checks the durable creator's real-inode binding and keeps
// the sole authority for the subsequent kernel-readback seam.
func (m *quotaSourceTestManager) PrepareDirectories(_ context.Context, r storagequota.Reservation, b storagequota.DirectoryBinding, p *os.File, l []*os.File) (storagequota.DirectoryAuthority, error) {
	if p == nil || len(l) != 1 || r != m.reservation {
		return storagequota.DirectoryAuthority{}, ErrConflict
	}
	m.authority = storagequota.DirectoryAuthority{SchemaVersion: 1, Reservation: r, Binding: b}
	return m.authority, m.authority.Validate()
}

// InspectDirectories permits injected failure independently of valid files and
// receipts, demonstrating that metadata alone can never publish a quota source.
func (m *quotaSourceTestManager) InspectDirectories(_ context.Context, a storagequota.DirectoryAuthority, p *os.File, l []*os.File) (storagequota.LimitObservation, error) {
	if m.inspectErr != nil || a != m.authority || p == nil || len(l) != 1 {
		return storagequota.LimitObservation{}, errors.Join(ErrUnknown, m.inspectErr)
	}
	return storagequota.LimitObservation{Reservation: a.Reservation}, nil
}

// Retire checks the exact original graph and cleanup operation; actual kernel
// zero limits/usage are covered separately by storagequota's native gate.
func (m *quotaSourceTestManager) Retire(_ context.Context, r storagequota.Reservation, p storagequota.RetirementProof) (storagequota.RetirementAuthority, error) {
	m.retires++
	if r != m.reservation || p.Directories != m.authority.Binding {
		return storagequota.RetirementAuthority{}, ErrConflict
	}
	a := storagequota.RetirementAuthority{SchemaVersion: 1, Reservation: r, Retirement: storagequota.RetirementCheckpoint{FromState: storagequota.AllocationDirectoriesPrepared, Proof: p}}
	return a, a.Validate()
}

type quotaLifecycleFixture struct {
	root        string
	manager     *quotaSourceTestManager
	store       state.Store
	coordinator *lifecycle.Coordinator
	sources     *UnattachedQuotaSources
	create      lifecycle.WorkspaceCreateRequest
	begin       lifecycle.WorkspaceResult
}

// newQuotaLifecycleFixture prepares the real state and original filesystem root
// for ordinary quota source and descriptor-lifetime tests.
func newQuotaLifecycleFixture(t *testing.T) quotaLifecycleFixture {
	t.Helper()
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "quota-workspaces")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	files := openWorkspaceRemoveStore(t, root)
	m := &quotaSourceTestManager{}
	m.original.SchemaVersion = 1
	m.original.Config = storagequota.ManagerConfig{ManagerID: strings.Repeat("ab", 32), FirstProjectID: 8192, LastProjectID: 8200}
	m.original.Root = storagequota.FilesystemRootIdentity{FilesystemUUID: files.identity.FilesystemUUID, Inode: 2, Generation: 7}
	m.original.Epoch.BootID = "12345678-1234-1234-1234-123456789abc"
	m.original.Epoch.Device, m.original.Epoch.MountID, m.original.Epoch.UniqueMountID = files.identity.Device, files.identity.MountID, 400
	store := state.NewMemoryStore()
	sbox, err := domain.NewSandbox("quota-sandbox", domain.SandboxSpec{Hostname: "quota", Network: domain.NetworkIntent{Mode: domain.NetworkModeNone}, Resources: domain.Resources{Limits: domain.ResourceLimits{WorkspaceStorage: &storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 2048}}}})
	if err != nil {
		t.Fatal(err)
	}
	sbox.Status.Phase, sbox.Status.ObservedGeneration = domain.SandboxReady, domain.InitialGeneration
	if err = store.Update(ctx, func(tx state.Tx) error { _, e := tx.PutSandbox(state.NewSandboxRecord(sbox), 0); return e }); err != nil {
		t.Fatal(err)
	}
	coordinator, err := lifecycle.NewCoordinator(store)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if uid == 0 {
		uid = 26000
	}
	if gid == 0 {
		gid = 26000
	}
	createRequest := lifecycle.WorkspaceCreateRequest{OperationID: "op-quota-source-create", WorkspaceID: "quota-workspace", Spec: domain.WorkspaceSpec{SandboxID: sbox.ID, UID: uid, GID: gid}}
	begin, err := coordinator.BeginWorkspaceCreate(ctx, createRequest)
	if err != nil || begin.Workspace == nil {
		t.Fatal("begin", err)
	}
	q, err := newUnattachedQuotaSources(ctx, files, m, store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := q.Close(); e != nil {
			t.Error(e)
		}
	})
	return quotaLifecycleFixture{root, m, store, coordinator, q, createRequest, begin}
}

// TestUnattachedWorkspaceQuotaLifecycle executes the source against a genuine
// committed Sandbox/Workspace create and delete. The allocator syscall seam
// cannot waive an unknown readback or a mismatching state deletion fence.
func TestUnattachedWorkspaceQuotaLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newQuotaLifecycleFixture(t)
	q, m, store, coordinator, createRequest, begin, root := f.sources, f.manager, f.store, f.coordinator, f.create, f.begin, f.root
	request := sourceRequest(*begin.Workspace)
	p, err := q.Prepare(ctx, request)
	if err != nil || p.Quota.Reservation.Intent.AttemptID != "" || p.Quota.Reservation.Intent.SandboxID != string(request.Spec.SandboxID) || p.Source.Owner != begin.Workspace.Owner {
		t.Fatal("prepare", err)
	}
	ledger := []storagequota.Allocation{{Intent: p.Quota.Reservation.Intent, ProjectID: p.Quota.Reservation.ProjectID, State: storagequota.AllocationDirectoriesPrepared, Directories: p.Quota.Binding}}
	if remaining, digest, err := q.MatchQuotaLedger(ctx, ledger); err != nil || len(remaining) != 0 || digest == "" {
		t.Fatal("unjoined source or allocator", err)
	}
	changedLedger := append([]storagequota.Allocation(nil), ledger...)
	changedLedger[0].State = storagequota.AllocationReserved
	if _, _, err = q.MatchQuotaLedger(ctx, changedLedger); err == nil {
		t.Fatal("other allocation state adopted")
	}
	if _, _, err = q.MatchQuotaLedger(ctx, nil); err == nil {
		t.Fatal("original project disappeared")
	}
	again, err := q.Prepare(ctx, request)
	if err != nil || again.Quota != p.Quota || again.Source != p.Source {
		t.Fatal("replay", err)
	}
	m.inspectErr = errors.New("quota readback unavailable")
	if _, err = q.Inspect(ctx, p); err == nil {
		t.Fatal("receipt bypassed kernel observation")
	}
	m.inspectErr = nil
	changed := p
	changed.Source.GID++
	if _, err = q.Inspect(ctx, changed); err == nil {
		t.Fatal("foreign source granted")
	}
	legacyRoot := filepath.Join(t.TempDir(), "legacy")
	if err = os.Mkdir(legacyRoot, 0700); err != nil {
		t.Fatal(err)
	}
	legacy := openWorkspaceTestStore(t, legacyRoot)
	service, err := NewServiceWithQuotaSources(store, legacy, q)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Create(ctx, createRequest); err != nil {
		t.Fatal("confirm", err)
	}
	deletion, err := coordinator.BeginWorkspaceDelete(ctx, lifecycle.WorkspaceDeleteRequest{OperationID: "op-quota-source-delete", WorkspaceID: request.WorkspaceID})
	if err != nil || deletion.DeleteAuthority == nil {
		t.Fatal("delete", err)
	}
	wrong := *deletion.DeleteAuthority
	wrong.StateRevision++
	if _, err = q.RetireUnused(ctx, p, wrong); err == nil || m.retires != 0 {
		t.Fatal("stale fence consumed project")
	}
	retired, err := q.RetireUnused(ctx, p, *deletion.DeleteAuthority)
	if err != nil || retired.Validate() != nil || m.retires != 1 {
		t.Fatal("retire", err)
	}
	if _, err = os.Lstat(filepath.Join(root, "quota-data-"+request.Owner.Token)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("source parent remains", err)
	}
	if _, err = q.Inspect(ctx, p); err == nil {
		t.Fatal("retired source appeared live")
	}
	if _, err = q.RetireUnused(ctx, p, *deletion.DeleteAuthority); err != nil {
		t.Fatal("retired replay", err)
	}
	completed, err := service.Delete(ctx, lifecycle.WorkspaceDeleteRequest{OperationID: "op-quota-source-delete", WorkspaceID: request.WorkspaceID})
	if err != nil || !completed.Removed {
		t.Fatal("public delete replay", err)
	}
	if _, err = service.Discover(ctx); err != nil {
		t.Fatal("retired historical inventory", err)
	}
}

// InspectRetired rejects reads without a completed original quota retirement.
func (m *quotaSourceTestManager) InspectRetired(_ context.Context, a storagequota.RetirementAuthority) error {
	if m.retires == 0 || a.Reservation != m.reservation {
		return ErrUnknown
	}
	return a.Validate()
}

// TestQuotaWorkspaceOriginalHolder checks short observation, exclusive acquisition,
// live FD and quota checks, and the fence protecting an unclosed original.
func TestQuotaWorkspaceOriginalHolder(t *testing.T) {
	ctx := context.Background()
	f := newQuotaLifecycleFixture(t)
	pub, err := f.sources.Prepare(ctx, sourceRequest(*f.begin.Workspace))
	if err != nil {
		t.Fatal(err)
	}
	op, err := ownership.NewOwnerKey("holder-create", operation.Target{Kind: operation.TargetContainer, ID: "holder"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	b := ownership.WorkspaceAttachmentBinding{WorkspaceID: pub.Request.WorkspaceID, WorkspaceGeneration: 1, SandboxID: pub.Request.Spec.SandboxID, AttemptID: "holder-attempt", ContainerID: "holder", Source: pub.Source, Owner: op, Fingerprint: pub.Request.Fingerprint, Target: domain.WorkspaceTarget, Mode: domain.WorkspaceReadWrite}
	check := func(file *os.File) error {
		id, err := workspaceTestDirectoryIdentity(file)
		if err != nil || id.Stable != pub.Source.Data {
			return errors.Join(ErrConflict, err)
		}
		return nil
	}
	if err = f.sources.WithQuotaWorkspaceSource(ctx, b, check); err != nil {
		t.Fatal("short borrow", err)
	}
	if n := len(f.sources.sources[pub.Source.Owner].holders); n != 0 {
		t.Fatal("short borrow published holder")
	}
	h, err := f.sources.AcquireQuotaWorkspaceData(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := f.sources.AcquireQuotaWorkspaceData(ctx, b)
	if err != nil || replay != h {
		t.Fatal("holder identity", err)
	}
	if err = h.WithData(ctx, check); err != nil {
		t.Fatal("original fd", err)
	}
	other := b
	other.AttemptID = "other-holder"
	if _, err = f.sources.AcquireQuotaWorkspaceData(ctx, other); err == nil {
		t.Fatal("competing holder")
	}
	f.manager.inspectErr = errors.New("quota unknown")
	if err = h.WithData(ctx, check); err == nil {
		t.Fatal("source receipt bypassed original quota")
	}
	f.manager.inspectErr = nil
	if err = h.CloseAfterReap(ctx, nil); err == nil {
		t.Fatal("unobserved release")
	}
	if err = f.sources.sources[pub.Source.Owner].verifyReleasedLeases(nil); err == nil {
		t.Fatal("deleted with unaccounted descriptor")
	}
	original := h.file
	if err = f.sources.Close(); err != nil {
		t.Fatal(err)
	}
	if descriptor := original.Fd(); descriptor != ^uintptr(0) {
		t.Fatalf("shutdown retained original data FD %d", descriptor)
	}
	if _, err := original.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("original data FD did not report closed on read: %v", err)
	}
	if h.file != nil {
		t.Fatal("shutdown retained the holder reference")
	}
	if h.closed != nil {
		t.Fatal("shutdown fabricated a holder return")
	}
	if _, err = os.Stat(filepath.Join(f.root, "quota-history-"+pub.Source.Owner.Token, "closed-"+h.key+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("shutdown published closure", err)
	}
	if err = f.sources.Close(); err != nil {
		t.Fatal("repeated shutdown", err)
	}
}

// TestQuotaSourceControlReplacement swaps a canonical file for identical bytes;
// the original quota owner must reject the new inode before publishing inventory.
func TestQuotaSourceControlReplacement(t *testing.T) {
	f := newQuotaLifecycleFixture(t)
	p, err := f.sources.Prepare(context.Background(), sourceRequest(*f.begin.Workspace))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.root, "quota-history-"+p.Source.Owner.Token, "ready.json")
	inventoryPeerReplaceControl(t, path)
	if got, err := f.sources.QuotaSourceInventory(context.Background()); err == nil || got.EvidenceSHA256 != "" {
		t.Fatal("substituted ready control")
	}
}

// List supplies an independent pre-reservation ledger read in the injected ABI.
func (m *quotaSourceTestManager) List(context.Context) ([]storagequota.Allocation, error) {
	if m.reservation.ProjectID == 0 {
		return []storagequota.Allocation{}, nil
	}
	return []storagequota.Allocation{{ProjectID: m.reservation.ProjectID, Intent: m.reservation.Intent}}, nil
}

// TestQuotaSourceUnreservedRollback exercises a real exhausted reservation
// following durable intent and verifies public failed-create cleanup and replay.
func TestQuotaSourceUnreservedRollback(t *testing.T) {
	f := newQuotaLifecycleFixture(t)
	f.manager.reserveErr = storagequota.ErrExhausted
	dir := filepath.Join(t.TempDir(), "legacy")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := NewServiceWithQuotaSources(f.store, openWorkspaceTestStore(t, dir), f.sources)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		result, err := s.Create(context.Background(), f.create)
		var failed *CreateFailure
		if !errors.As(err, &failed) || !result.Removed || result.Operation.State != operation.StateFailed {
			t.Fatal("rollback did not finish", i, result, err)
		}
	}
	inv, err := f.sources.QuotaSourceInventory(context.Background())
	if err != nil || len(inv.Entries) != 1 || inv.Entries[0].Observation.Presence != SourceRemoved || f.manager.retires != 0 {
		t.Fatal("fabricated or incomplete project retirement", err)
	}
}
