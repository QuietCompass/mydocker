//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/workspace"
)

// duplicateWorkspaceActorData supplies a short-lived FD only inside the
// original quota source's callback. The mount store owns every returned FD.
func duplicateWorkspaceActorData(ctx context.Context, binding ownership.WorkspaceAttachmentBinding) (*os.File, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("Workspace source callback unavailable")
	}
	borrow, _ := ctx.Value(workspaceActorBorrowKey{}).(*workspaceActorBorrow)
	if borrow == nil || borrow.data == nil || borrow.plan.Binding != binding || workspaceActorOriginal(borrow.attempt, borrow.plan) != nil {
		return nil, errors.New("Workspace attachment lacks the original quota data")
	}
	fd, err := unix.FcntlInt(borrow.data.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "Workspace-quota-data-duplicate"), nil
}

// withWorkspaceActorRequest validates the pending birth receipts and acquires
// the original attempt lock for a whole pin, mount, or inverse operation.
func withWorkspaceActorRequest[T any](ctx context.Context, s *storageActorServer, p providerapi.WorkspacePinPlanRequest, action func(*storageActorAttempt) (T, error)) (T, error) {
	var zero T
	if s == nil || s.workspaceSources == nil || s.workspaceAttachments == nil || s.journal == nil || ctx == nil || ctx.Err() != nil || action == nil {
		return zero, errors.New("Workspace attachment owner unavailable")
	}
	if err := p.Validate(); err != nil {
		return zero, err
	}
	ref, err := storageActorReferenceFromInit(s.journal.origin.Incarnation, p.Init)
	if err != nil {
		return zero, err
	}
	a, err := s.lookupReference(ref)
	if err != nil {
		return zero, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := workspaceActorOriginal(a, p); err != nil {
		return zero, err
	}
	return action(a)
}

// workspaceQuotaPeer derives the extra nsfs row only from the live v3 quota
// controller's two original acquisition records and actor-issued receipt.
// The request lock stabilizes the actors; peer reads never reenter an inventory.
func (a *storageActorAttempt) workspaceQuotaPeer(ctx context.Context, p providerapi.WorkspacePinPlanRequest) (context.Context, error) {
	if a.workspacePin == nil {
		return ctx, nil // PlanPin precedes the durable Workspace intent.
	}
	if !reflect.DeepEqual(a.workspacePin.Plan, p) || workspaceActorOriginal(a, p) != nil {
		return nil, errors.New("Workspace pin peer differs from original actor request")
	}
	if a.workspacePinAbsent != nil && a.pinMount != nil && a.pinMount.released {
		return ctx, nil // Both inverse owners have closed; aliases must be absent.
	}
	pin := a.rawPin
	if pin == nil || a.pinMount == nil || a.pinOwner == nil || pin.actor != a.pinOwner || a.pinOwner.pin != pin || a.pinOwner.reference != a.reference || a.pinOwner.child != a.child {
		return nil, errors.New("Workspace lacks its original actor quota pin")
	}
	pin.mu.Lock()
	defer pin.mu.Unlock()
	intent := a.workspacePin.Intent
	q := pin.intent
	if pin.root == nil || pin.reopened || pin.tainted || pin.identity != a.pinMount.Mounted || pin.path != a.pinMount.path || q.Version != quotaActorPinIntentVersion || q.Owner != intent.Owner || q.AttemptID != intent.AttemptID || q.SandboxID != p.Binding.SandboxID || q.ActorIncarnation != a.reference.Incarnation || q.ActorBirthSHA256 != a.reference.BirthSHA256 || pin.host.Boot != intent.BootID || ownership.WorkspaceNamespaceIdentity(pin.host.Namespace) != intent.HostMountNamespace || ownership.WorkspaceNamespaceIdentity(q.Namespace) != intent.TargetMountNamespace || len(pin.records) < 2 {
		return nil, errors.New("Workspace quota pin differs from its namespace or boot")
	}
	if err := pin.verifyRecords(ctx); err != nil {
		return nil, err
	}
	birth, private := pin.records[0], pin.records[1]
	original, err := actorNamespacePinReceipt(a.reference, q, birth, private)
	if err != nil || birth.Phase != "birth" || private.Phase != "private" || requireStorageActorReceipt(a.pinReceipt, original) != nil {
		return nil, errors.Join(errors.New("Workspace quota pin receipt differs"), err)
	}
	peer := workspace.ExecutorPinPeer{Intent: intent, Path: filepath.Join(pin.path, quotaPinLeaf), ParentDevice: birth.Root.Device, ParentMountID: birth.Root.MountID, MountID: birth.Tree.MountID,
		ReadOriginal: func() error {
			return workspace.ReadExecutorPinFiles(pin.root, func() (*os.File, error) { return pin.ops.openRoot(pin.path) }, func() (*os.File, error) { return pin.openLeaf(quotaPinLeaf) }, pin.ops.identity, birth.Root, birth.Tree)
		}}
	return workspace.WithExecutorQuotaPin(ctx, peer), nil
}

// withWorkspaceActorData scopes all source duplicates to a single live borrow.
// Read-only planning uses the original source directly before any lease effect.
func withWorkspaceActorData[T any](ctx context.Context, s *storageActorServer, a *storageActorAttempt, p providerapi.WorkspacePinPlanRequest, action func(context.Context) (T, error)) (result T, resultErr error) {
	callback := func(data *os.File) error {
		scope := &workspaceActorBorrow{attempt: a, plan: p, data: data}
		defer func() { scope.data = nil }()
		var err error
		scoped, err := a.workspaceQuotaPeer(ctx, p)
		if err != nil {
			return err
		}
		scoped = context.WithValue(scoped, workspaceActorBorrowKey{}, scope)
		if a.retirement != nil && a.retirement.pivot.Closed && a.child != nil && a.child.closed && a.child.anchor != nil && a.child.anchor.Released() {
			pivot := a.retirement.pivot
			pathID := func(value quotaPinIdentity) ownership.WorkspacePathIdentity {
				return ownership.WorkspacePathIdentity{Device: value.Device, Inode: value.Inode, MountID: value.MountID}
			}
			scoped, err = workspace.WithReapedExecutorRoot(scoped, pathID(pivot.Initial), pathID(pivot.Overlay))
			if err != nil {
				return err
			}
		}
		result, err = action(scoped)
		return err
	}
	if a.workspaceData != nil && a.workspacePinAbsent == nil {
		resultErr = a.workspaceData.WithData(ctx, callback)
	} else {
		resultErr = s.workspaceSources.WithQuotaWorkspaceSource(ctx, p.Binding, callback)
	}
	if resultErr != nil {
		var zero T
		return zero, resultErr
	}
	return result, nil
}

// PlanPin captures actual quota data, cgroup, original PID1 namespace and the
// dedicated pin root before the Store may authorize the first physical loan.
func (s *storageActorServer) PlanPin(ctx context.Context, p providerapi.WorkspacePinPlanRequest) (ownership.WorkspacePinIntent, error) {
	return withWorkspaceActorRequest(ctx, s, p, func(a *storageActorAttempt) (ownership.WorkspacePinIntent, error) {
		if a.cancelFence != nil || a.retirement != nil {
			return ownership.WorkspacePinIntent{}, errors.New("Workspace pin preparation has ended")
		}
		intent, err := withWorkspaceActorData(ctx, s, a, p, func(scoped context.Context) (ownership.WorkspacePinIntent, error) {
			return s.workspaceAttachments.PlanPin(scoped, p)
		})
		if err != nil {
			return ownership.WorkspacePinIntent{}, err
		}
		current := providerapi.WorkspacePinRequest{Plan: p.Clone(), Intent: intent}
		if a.workspacePin != nil && !reflect.DeepEqual(*a.workspacePin, current) {
			return ownership.WorkspacePinIntent{}, errors.New("Workspace pin plan changed")
		}
		a.workspacePin = &current
		return intent, nil
	})
}

// EnsurePin issues the original exclusive data FD only for the exact
// previously observed plan, then materializes the dedicated nsfs pin.
func (s *storageActorServer) EnsurePin(ctx context.Context, p providerapi.WorkspacePinRequest) (ownership.Receipt, error) {
	if err := p.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	return withWorkspaceActorRequest(ctx, s, p.Plan, func(a *storageActorAttempt) (ownership.Receipt, error) {
		if a.cancelFence != nil || a.retirement != nil || !reflect.DeepEqual(a.workspacePin, &p) {
			return ownership.Receipt{}, errors.New("Workspace pin lacks its original live plan")
		}
		if a.workspaceData == nil {
			holder, err := s.workspaceSources.AcquireQuotaWorkspaceData(ctx, p.Plan.Binding)
			if err != nil {
				return ownership.Receipt{}, err
			}
			a.workspaceData = holder
		}
		receipt, err := withWorkspaceActorData(ctx, s, a, p.Plan, func(scoped context.Context) (ownership.Receipt, error) {
			receipt, err := s.workspaceAttachments.EnsurePin(scoped, p)
			if err != nil {
				return ownership.Receipt{}, err
			}
			if a.workspacePinReceipt != nil && !providerapi.SameWorkspaceKernelReceipt(*a.workspacePinReceipt, receipt) {
				return ownership.Receipt{}, errors.New("Workspace pin receipt changed")
			}
			peer, err := s.workspaceAttachments.ExecutorWorkspacePin(scoped, p, receipt)
			if err != nil {
				return ownership.Receipt{}, err
			}
			a.rawPin.mu.Lock()
			a.rawPin.workspacePeer = &peer
			a.rawPin.mu.Unlock()
			return receipt, nil
		})
		if err != nil {
			return ownership.Receipt{}, err
		}
		original := receipt.Clone()
		a.workspacePinReceipt = &original
		return receipt, nil
	})
}

// InspectPin reads the physical attachment pin using exactly the plan issued
// by this actor. Discovery after cleanup still verifies its original source.
func (s *storageActorServer) InspectPin(ctx context.Context, p providerapi.WorkspacePinRequest) (providerapi.WorkspaceKernelObservation, error) {
	if err := p.Validate(); err != nil {
		return providerapi.WorkspaceKernelObservation{}, err
	}
	return withWorkspaceActorRequest(ctx, s, p.Plan, func(a *storageActorAttempt) (providerapi.WorkspaceKernelObservation, error) {
		if !reflect.DeepEqual(a.workspacePin, &p) {
			return providerapi.WorkspaceKernelObservation{}, errors.New("original Workspace pin plan unavailable")
		}
		return withWorkspaceActorData(ctx, s, a, p.Plan, func(scoped context.Context) (providerapi.WorkspaceKernelObservation, error) {
			return s.workspaceAttachments.InspectPin(scoped, p)
		})
	})
}
