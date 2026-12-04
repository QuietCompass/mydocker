//go:build linux && amd64

package workspace

import (
	"context"
	"errors"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
	"mydocker/internal/storagequota"
)

// QuotaSourcePublication joins the Workspace's independent create/Sandbox
// identity to the actual prepared directory graph under the filesystem allocator.
type QuotaSourcePublication struct {
	Source  ownership.WorkspaceSourceAuthority `json:"source"`
	Request Request                            `json:"request"`
	Quota   storagequota.DirectoryAuthority    `json:"quota"`
}

// unusedWorkspaceQuotaManager is exactly the concrete allocator's capability
// surface needed before a Workspace can lend its first data reference.
type unusedWorkspaceQuotaManager interface {
	ObserveOriginal(context.Context) (storagequota.ManagerOriginal, error)
	List(context.Context) ([]storagequota.Allocation, error)
	ReserveFresh(context.Context, storagequota.AllocationIntent, storagequota.ManagerOriginal) (storagequota.Reservation, error)
	PrepareLimits(context.Context, storagequota.Reservation) (storagequota.LimitObservation, error)
	ReadFreshDirectories(context.Context, storagequota.Reservation, *os.File, []*os.File) (storagequota.FreshDirectoryObservation, error)
	PrepareDirectories(context.Context, storagequota.Reservation, storagequota.DirectoryBinding, *os.File, []*os.File) (storagequota.DirectoryAuthority, error)
	InspectDirectories(context.Context, storagequota.DirectoryAuthority, *os.File, []*os.File) (storagequota.LimitObservation, error)
	InspectRetired(context.Context, storagequota.RetirementAuthority) error
	Retire(context.Context, storagequota.Reservation, storagequota.RetirementProof) (storagequota.RetirementAuthority, error)
}

// UnattachedQuotaSources owns never-lent original data directories on one
// dedicated Workspace FileStore inside the quota filesystem. It returns no
// pathname or live FD to a workload. A new instance cannot adopt existing trees.
type UnattachedQuotaSources struct {
	files    *FileStore
	state    state.Store
	manager  unusedWorkspaceQuotaManager
	original storagequota.ManagerOriginal
	sources  map[ownership.OwnerKey]*unusedQuotaSource
}

type unusedQuotaSource struct {
	noProjectRemoval            *noProjectRemoval
	release                     *quotaSourceRelease
	removed                     *storagequota.RetirementProof
	controls                    map[string]inventoryControl
	holders                     []*QuotaWorkspaceData
	request                     Request
	parentName                  string
	historyName                 string
	parent, data, history       *os.File
	parentID, dataID, historyID directoryIdentity
	reservation                 storagequota.Reservation
	publication                 QuotaSourcePublication
	retired                     storagequota.RetirementAuthority
	deleteAuthority             ownership.WorkspaceDeleteAuthority
	unknown                     error
}

// NewUnattachedQuotaSources accepts only a live allocator and FileStore whose
// actual filesystem UUID, device and mount incarnation match. The FileStore
// remains the sole writer. This owner cannot reopen or attach a legacy source.
func NewUnattachedQuotaSources(ctx context.Context, files *FileStore, manager *storagequota.Manager, metadata state.Store) (*UnattachedQuotaSources, error) {
	if manager == nil || metadata == nil {
		return nil, ErrUnknown
	}
	return newUnattachedQuotaSources(ctx, files, manager, metadata)
}

// OpenActorQuotaSources admits a fresh, exclusive storage root under the actor's
// live allocator. Only daemon-supplied state fences may drive public effects.
func OpenActorQuotaSources(ctx context.Context, files *FileStore, manager *storagequota.Manager) (*UnattachedQuotaSources, error) {
	if manager == nil {
		return nil, ErrUnknown
	}
	return newUnattachedQuotaSources(ctx, files, manager, nil)
}

// newUnattachedQuotaSources performs the same checks with injected quota
// syscalls in ordinary tests. A nonempty root requires a separate recovery path.
func newUnattachedQuotaSources(ctx context.Context, files *FileStore, manager unusedWorkspaceQuotaManager, metadata state.Store) (*UnattachedQuotaSources, error) {
	if files == nil || manager == nil {
		return nil, ErrUnknown
	}
	files.mu.Lock()
	defer files.mu.Unlock()
	if err := files.verifyRoot(ctx); err != nil {
		return nil, err
	}
	m, err := manager.ObserveOriginal(ctx)
	if err != nil || m.Validate() != nil || m.Root.FilesystemUUID != files.identity.FilesystemUUID || m.Epoch.Device != files.identity.Device || m.Epoch.MountID != files.identity.MountID || files.identity.Stable.Inode == m.Root.Inode {
		return nil, errors.Join(ErrConflict, err)
	}
	names, err := listNames(files.root)
	if err != nil || len(names) != 0 {
		return nil, errors.Join(ErrConflict, err)
	}
	return &UnattachedQuotaSources{files: files, state: metadata, manager: manager, original: m, sources: make(map[ownership.OwnerKey]*unusedQuotaSource)}, nil
}

// workspaceQuotaIntent binds one stable Sandbox Workspace, independent of all
// subsequent Attempt identities and their upper/work project allocations.
func workspaceQuotaIntent(r Request) (storagequota.AllocationIntent, error) {
	if err := r.Validate(); err != nil {
		return storagequota.AllocationIntent{}, err
	}
	if r.Storage == nil {
		return storagequota.AllocationIntent{}, ErrConflict
	}
	intent := storagequota.AllocationIntent{OperationID: r.Owner.OperationID, Target: r.Owner.Target, Generation: uint64(r.Owner.Generation), OwnerToken: r.Owner.Token, RequestFingerprint: r.Fingerprint, SandboxID: string(r.Spec.SandboxID), Policy: *r.Storage}
	return intent, intent.Validate()
}

// Prepare creates the never-lent source while the authoritative Workspace
// create and inherited quota policy remain current. The original live owner
// may replay a completed request. Uncertain partial effects remain fenced.
func (q *UnattachedQuotaSources) Prepare(ctx context.Context, r Request) (pub QuotaSourcePublication, err error) {
	if q.state == nil {
		return pub, ErrUnknown
	}
	err = q.state.View(ctx, func(v state.Reader) error {
		current, err := v.GetWorkspace(r.WorkspaceID)
		if err != nil || !sourceRequest(current).Equal(r) {
			return errors.Join(ErrConflict, err)
		}
		op, err := v.GetOperation(r.Owner.OperationID)
		if err != nil {
			return err
		}
		fence, err := quotaSourceFence(v, current, op)
		if err != nil {
			return err
		}
		pub, err = q.prepareFenced(ctx, fence)
		return err
	})
	if err != nil {
		return QuotaSourcePublication{}, err
	}
	return pub, nil
}

// PrepareQuotaSource publishes the independently verified v2 source to the
// daemon after the original Workspace operation and all external readbacks match.
func (q *UnattachedQuotaSources) PrepareQuotaSource(ctx context.Context, f QuotaSourceFence) (ownership.WorkspaceSourceAuthority, error) {
	pub, err := q.prepareFenced(ctx, f)
	return pub.Source, err
}

// quotaRequest verifies the daemon's exact immutable source, Sandbox and
// operation; an active metadata fence alone never proves an external object.
func (f QuotaSourceFence) quotaRequest() (Request, error) {
	r := sourceRequest(f.Workspace)
	op := f.Operation.Operation
	if f.Workspace.Validate() != nil || f.Workspace.Revision == 0 || r.Validate() != nil || r.Storage == nil || f.Sandbox.Sandbox.Validate() != nil || f.Sandbox.Revision == 0 || f.Sandbox.Sandbox.ID != r.Spec.SandboxID || op.Target != r.Owner.Target || f.Operation.Revision == 0 || op.Fingerprint.Validate() != nil || state.ValidateWorkspaceOperationReplay(f.Operation) != nil {
		return Request{}, ErrConflict
	}
	limits, err := domain.ResolveResourceLimits(f.Sandbox.Sandbox.Spec.Resources)
	if err != nil || !reflect.DeepEqual(limits.WorkspaceStorage, r.Storage) {
		return Request{}, errors.Join(ErrConflict, err)
	}
	return r, nil
}

// prepareFenced exposes no path and admits one live source per stable
// Workspace ID while retaining obsolete owners for historical inventory.
func (q *UnattachedQuotaSources) prepareFenced(ctx context.Context, f QuotaSourceFence) (QuotaSourcePublication, error) {
	var zero QuotaSourcePublication
	r, err := f.quotaRequest()
	if err != nil {
		return zero, err
	}
	op := f.Operation.Operation
	if op.ID != r.Owner.OperationID || op.Fingerprint != r.Fingerprint || op.Type != operation.TypeCreate {
		return zero, ErrConflict
	}
	intent, err := workspaceQuotaIntent(r)
	if err != nil {
		return zero, err
	}
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	if q.original.Validate() != nil {
		return zero, ErrUnknown
	}
	if err = q.files.verifyRoot(ctx); err != nil {
		return zero, err
	}
	s := q.sources[r.Owner]
	if f.Workspace.Workspace.Phase == domain.WorkspaceReady && f.Workspace.Source != nil && s != nil && *f.Workspace.Source == s.publication.Source && s.request.Equal(r) {
		return q.inspect(ctx, s)
	}
	if !op.State.Active() || op.Stage != operation.StagePersistIntent || f.Operation.RollbackCause != nil || f.Workspace.Workspace.Phase != domain.WorkspaceCreating || f.Workspace.Source != nil || len(f.Attachments) != 0 {
		return zero, ErrConflict
	}
	if s != nil {
		if !s.request.Equal(r) {
			return zero, ErrConflict
		}
		return q.inspect(ctx, s)
	}
	for _, old := range q.sources {
		if old.request.WorkspaceID == r.WorkspaceID && old.retired.SchemaVersion == 0 && old.noProjectRemoval == nil {
			return zero, ErrConflict
		}
	}
	s = &unusedQuotaSource{request: r, parentName: "quota-data-" + r.Owner.Token, historyName: "quota-history-" + r.Owner.Token}
	q.sources[r.Owner] = s
	pub, err := q.create(ctx, s, intent)
	if err != nil {
		_, published := s.controls["ready.json"]
		_, intentOnly := s.controls["intent.json"]
		if !published && !(s.reservation.ProjectID == 0 && intentOnly) {
			s.unknown = err
		}
		return zero, err
	}
	return pub, nil
}

// quotaSourceCommitment binds the stable create, Sandbox and resolved policy to
// the complete allocator readback without narrowing kernel inode values to floats.
func quotaSourceCommitment(request Request, authority storagequota.DirectoryAuthority) (string, error) {
	return recordChecksum(struct {
		Request   Request                         `json:"request"`
		Authority storagequota.DirectoryAuthority `json:"authority"`
	}{request, authority})
}

// mkdirPrivate creates precisely one absent directory under an original root
// and checks its fresh private inode before returning the retained capability.
func (q *UnattachedQuotaSources) mkdirPrivate(parent *os.File, name string) (*os.File, directoryIdentity, error) {
	if err := unix.Mkdirat(int(parent.Fd()), name, 0700); err != nil {
		return nil, directoryIdentity{}, err
	}
	f, err := openChildDirectory(parent, name)
	if err != nil {
		return nil, directoryIdentity{}, err
	}
	id, err := q.files.readIdentity(f)
	if err != nil || privateControl(id) != nil || !q.files.sameFilesystem(id) {
		return nil, directoryIdentity{}, errors.Join(ErrUnknown, err, f.Close())
	}
	if err := q.files.syncFile(parent); err != nil {
		return nil, directoryIdentity{}, errors.Join(err, f.Close())
	}
	return f, id, nil
}

// create records the exact before-mkdir owner and new private leaf before the
// project is applied or ownership handed to the leased UID. All records remain
// outside the charged data tree and are written relative to the original FDs.
func (q *UnattachedQuotaSources) create(ctx context.Context, s *unusedQuotaSource, intent storagequota.AllocationIntent) (pub QuotaSourcePublication, err error) {
	r := s.request
	s.history, s.historyID, err = q.mkdirPrivate(q.files.root, s.historyName)
	if err != nil {
		return pub, err
	}
	if err = q.publishControl(s, "intent.json", intent); err != nil {
		return pub, err
	}
	s.reservation, err = q.manager.ReserveFresh(ctx, intent, q.original)
	if err != nil || s.reservation.Intent != intent {
		return pub, errors.Join(ErrConflict, err)
	}
	if err = q.publishControl(s, "reservation.json", s.reservation); err != nil {
		return pub, err
	}
	limits, err := q.manager.PrepareLimits(ctx, s.reservation)
	if err != nil || limits.Reservation != s.reservation {
		return pub, errors.Join(ErrConflict, err)
	}
	s.parent, s.parentID, err = q.mkdirPrivate(q.files.root, s.parentName)
	if err != nil {
		return pub, err
	}
	owner := ownerRecord{SchemaVersion: 3, Request: r, FilesystemUUID: q.files.identity.FilesystemUUID, StorageRoot: q.files.identity.Stable, Parent: s.parentID.Stable}
	owner.Checksum, err = recordChecksum(owner)
	if err != nil {
		return pub, err
	}
	if err = q.publishControl(s, "owner.json", owner); err != nil {
		return pub, err
	}
	s.data, s.dataID, err = q.mkdirPrivate(s.parent, "data")
	if err != nil {
		return pub, err
	}
	files := []*os.File{s.data}
	fresh, err := q.manager.ReadFreshDirectories(ctx, s.reservation, s.parent, files)
	if err != nil || fresh.Reservation != s.reservation || fresh.Parent.Identity != storagequota.DirectoryIdentity(s.parentID.Stable) || fresh.Leaves[0].Identity != storagequota.DirectoryIdentity(s.dataID.Stable) || fresh.Leaves[1] != (storagequota.FreshDirectoryFacts{}) {
		return pub, errors.Join(ErrConflict, err)
	}
	if err = q.publishControl(s, "fresh.json", fresh); err != nil {
		return pub, err
	}
	digest, err := recordChecksum(fresh)
	if err != nil {
		return pub, err
	}
	binding := storagequota.DirectoryBinding{SchemaVersion: 1, ParentOwnerSHA256: owner.Checksum, FreshJournalSHA256: digest, Parent: fresh.Parent.Identity}
	binding.Leaves[0] = storagequota.FreshDirectory{Identity: fresh.Leaves[0].Identity, InitialFlags: fresh.Leaves[0].Flags}
	var recordedOwner ownerRecord
	var recordedFresh storagequota.FreshDirectoryObservation
	var recordedReservation storagequota.Reservation
	var recordedIntent storagequota.AllocationIntent
	for _, item := range []struct {
		name  string
		value any
	}{{"intent.json", &recordedIntent}, {"reservation.json", &recordedReservation}, {"owner.json", &recordedOwner}, {"fresh.json", &recordedFresh}} {
		if err = readRecord(s.history, item.name, item.value); err != nil {
			return pub, err
		}
	}
	if !reflect.DeepEqual(recordedOwner, owner) || recordedFresh != fresh || recordedReservation != s.reservation || recordedIntent != intent {
		return pub, ErrConflict
	}
	if err = q.files.verifyRoot(ctx); err != nil {
		return pub, err
	}
	if err = q.sameNamed(q.files.root, s.historyName, s.history, s.historyID); err != nil {
		return pub, err
	}
	if err = q.sameNamed(q.files.root, s.parentName, s.parent, s.parentID); err != nil {
		return pub, err
	}
	if err = q.sameNamed(s.parent, "data", s.data, s.dataID); err != nil {
		return pub, err
	}
	quota, err := q.manager.PrepareDirectories(ctx, s.reservation, binding, s.parent, files)
	if err != nil || quota.Validate() != nil || quota.Reservation != s.reservation || quota.Binding != binding {
		return pub, errors.Join(ErrConflict, err)
	}
	if err = s.data.Chown(int(r.Spec.UID), int(r.Spec.GID)); err != nil {
		return pub, err
	}
	if err = s.data.Chmod(0700); err != nil {
		return pub, err
	}
	if err = q.files.syncFile(s.data); err != nil {
		return pub, err
	}
	commitment, err := quotaSourceCommitment(r, quota)
	if err != nil {
		return pub, err
	}
	source := ownership.WorkspaceSourceAuthority{SchemaVersion: 2, QuotaSHA256: commitment, WorkspaceID: r.WorkspaceID, Owner: r.Owner, UID: r.Spec.UID, GID: r.Spec.GID, StorageRoot: q.files.identity.Stable, Parent: s.parentID.Stable, Data: s.dataID.Stable, FilesystemType: "ext4", FilesystemUUID: q.files.identity.FilesystemUUID}
	if err = source.Validate(); err != nil {
		return pub, err
	}
	s.publication = QuotaSourcePublication{Request: r, Source: source, Quota: quota}
	if err = q.publishControl(s, "ready.json", s.publication); err != nil {
		return pub, err
	}
	return q.inspect(ctx, s)
}
