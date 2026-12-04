//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// workspaceActorBorrow is scoped to a single attachment operation. The outer
// caller holds the original attempt lock and the quota owner's data callback.
type workspaceActorBorrow struct {
	attempt *storageActorAttempt
	plan    providerapi.WorkspacePinPlanRequest
	data    *os.File
}

type workspaceActorBorrowKey struct{}

// workspaceActorOriginal checks the complete immutable lease against birth and
// every original namespace/cgroup receipt. It cannot resolve an actor by path.
func workspaceActorOriginal(a *storageActorAttempt, p providerapi.WorkspacePinPlanRequest) error {
	if err := p.Validate(); err != nil {
		return err
	}
	b := p.Binding
	if a == nil || a.unknown != nil || a.birth.WorkspaceIntent == nil || b.Source.SchemaVersion != 2 || b.Owner != a.birth.Owner || b.SandboxID != a.birth.SandboxID || b.AttemptID != a.birth.AttemptID || b.ContainerID != domain.ContainerID(a.birth.Owner.Target.ID) || b.Fingerprint != a.birth.CreateBinding.RequestFingerprint || b.WorkspaceID != a.birth.WorkspaceIntent.WorkspaceID || b.Mode != a.birth.WorkspaceIntent.Mode || b.Source.UID != a.birth.Executor.UID || b.Source.GID != a.birth.Executor.GID || !reflect.DeepEqual(p.Cgroup, a.birth.Cgroup) {
		return errors.New("Workspace pin differs from original birth, lease or cgroup")
	}
	return errors.Join(requireStorageActorReceipt(p.Init, a.init), requireStorageActorReceipt(p.MountNamespace, a.namespaces[ownership.KindMountNamespace]))
}

// workspaceActorScope retrieves only the still-active callback created by the
// outer actor operation. Nested callbacks may neither replace a lease nor
// select another attempt whose namespace happens to have the same inode.
func workspaceActorScope(ctx context.Context, p providerapi.WorkspacePinPlanRequest) (*workspaceActorBorrow, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("Workspace actor scope unavailable")
	}
	scope, ok := ctx.Value(workspaceActorBorrowKey{}).(*workspaceActorBorrow)
	if !ok || scope == nil || scope.data == nil || !reflect.DeepEqual(scope.plan, p) {
		return nil, errors.New("Workspace operation lacks its scoped data and namespace originals")
	}
	if err := workspaceActorOriginal(scope.attempt, p); err != nil {
		return nil, err
	}
	return scope, nil
}

// WithWorkspaceMountNamespace borrows the original verified PID1 namespace
// handle under its attempt's operation lock. Both process/namespace and cgroup
// membership are checked again after the backend returns and the FD is closed.
func (s *storageActorServer) WithWorkspaceMountNamespace(ctx context.Context, p providerapi.WorkspacePinPlanRequest, action func(context.Context, int, providerapi.WorkspaceNamespaceReadback) error) (resultErr error) {
	scope, err := workspaceActorScope(ctx, p)
	if err != nil {
		return err
	}
	a := scope.attempt
	if action == nil || a.child == nil || a.process == nil || a.inputs == nil || a.inputs.group == nil || a.retirement != nil || a.cancelFence != nil || a.child.anchor == nil {
		return errors.New("Workspace namespace requires its original live PID1")
	}
	h := a.namespaceHandles[ownership.KindMountNamespace]
	if h == nil {
		return errors.New("Workspace original namespace handle missing")
	}
	verify := func() error {
		if a.child.finalized {
			return errors.Join(a.verifyActionOriginals(ctx), h.Verify(ctx))
		}
		return errors.Join(a.verifyGatedNewborn(ctx), h.Verify(ctx))
	}
	if err := verify(); err != nil {
		return err
	}
	proc, err := a.process.Evidence()
	if err != nil {
		return err
	}
	fd, ns, err := h.Duplicate(ctx)
	if err != nil {
		return err
	}
	held := os.NewFile(uintptr(fd), "Workspace-original-PID1-mount-namespace")
	defer func() { resultErr = errors.Join(resultErr, held.Close(), verify()) }()
	id, err := readStorageActorFile(held)
	if err != nil || id.Magic != int64(isolation.NamespaceFSMagic) || id.Inode != ns.Inode || ns.Type != isolation.NamespaceMount || ns.Owner != proc || proc.BootID != s.journal.origin.BootID {
		return errors.Join(errors.New("Workspace namespace differs from original PID1 and epoch"), err)
	}
	g := a.inputs.groupID
	readback := providerapi.WorkspaceNamespaceReadback{BootID: proc.BootID, Namespace: ownership.WorkspaceNamespaceIdentity{Device: id.Device, Inode: id.Inode}, Cgroup: providerapi.WorkspaceCgroupIdentity{Device: g.Device, Inode: g.Inode, MountID: g.MountID}}
	if err := readback.Cgroup.Validate(); err != nil {
		return err
	}
	return action(ctx, fd, readback)
}

// VerifyWorkspaceAttemptQuiescent requires the original actor's completed
// sole reap and the original named and held cgroup to be empty in this boot.
func (s *storageActorServer) VerifyWorkspaceAttemptQuiescent(ctx context.Context, p providerapi.WorkspacePinPlanRequest, expected providerapi.WorkspaceCgroupIdentity) error {
	scope, err := workspaceActorScope(ctx, p)
	if err != nil {
		return err
	}
	a := scope.attempt
	if a.child == nil || a.inputs == nil || a.inputs.group == nil || !a.child.closed || a.child.uncertain != nil || a.child.anchor == nil || !a.child.anchor.Released() || !a.child.outputEOF || !a.child.diagnosticEOF {
		return errors.New("Workspace cleanup lacks the original PID1 reap")
	}
	g := a.inputs.groupID
	if expected.Validate() != nil || expected != (providerapi.WorkspaceCgroupIdentity{Device: g.Device, Inode: g.Inode, MountID: g.MountID}) {
		return errors.New("Workspace cleanup cgroup differs from the original held at birth")
	}
	if err := a.inputs.verify(ctx, 0); err != nil {
		return err
	}
	if err := (systemNamespaceRuntime{}).workspaceCgroupEmpty(int(a.inputs.group.Fd())); err != nil {
		return err
	}
	return a.inputs.verify(ctx, 0)
}
