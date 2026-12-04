//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

// storageActorWorkspaceSeal records the one original lease projection and the
// exact mountinfo row independently read back by PID1.
type storageActorWorkspaceSeal struct {
	Projection shim.ExecutorWorkspaceProjection `json:"projection"`
	Row        string                           `json:"row"`
}

// EnsureMount installs only the already authorized original lease and seals
// the kernel mount in the same prepared PID1 before its gate may be released.
func (s *storageActorServer) EnsureMount(ctx context.Context, r providerapi.WorkspaceMountRequest) (ownership.Receipt, error) {
	if err := r.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	return withWorkspaceActorRequest(ctx, s, r.Pin.Plan, func(a *storageActorAttempt) (ownership.Receipt, error) {
		if a.retirement != nil || a.cancelFence != nil || a.child == nil || a.workspaceData == nil || !reflect.DeepEqual(a.workspacePin, &r.Pin) || a.finalObservation.Rootfs.Workspace == nil || !reflect.DeepEqual(*a.finalObservation.Rootfs.Workspace, r.Evidence) || !reflect.DeepEqual(a.finalReceipt, r.Rootfs) {
			return ownership.Receipt{}, errors.New("Workspace mount lacks original prepared gate, pin or rootfs")
		}
		if err := a.verifyActionOriginals(ctx); err != nil {
			return ownership.Receipt{}, err
		}
		obs, err := a.inspectForRetirement(ctx)
		if err != nil || obs.State != shim.StatePrepared {
			return ownership.Receipt{}, errors.Join(errors.New("Workspace mount requires original closed gate"), err)
		}
		return withWorkspaceActorData(ctx, s, a, r.Pin.Plan, func(scoped context.Context) (ownership.Receipt, error) {
			receipt, err := s.workspaceAttachments.EnsureMount(scoped, r)
			if err != nil {
				return ownership.Receipt{}, err
			}
			tree, root, err := s.workspaceAttachments.ExecutorMountProjection(scoped, r.Observation(), receipt)
			if err != nil {
				return ownership.Receipt{}, err
			}
			projection := shim.ExecutorWorkspaceProjection{BindingSHA256: r.Pin.Intent.BindingSHA256, Tree: tree, SourceRoot: root}
			frame, err := a.child.exchange(ctx, "seal-workspace", "workspace-sealed", projection)
			if err != nil {
				return ownership.Receipt{}, err
			}
			var seal storageActorWorkspaceSeal
			if err := decodeStorageActorAction(frame.Payload, &seal); err != nil {
				return ownership.Receipt{}, err
			}
			if seal.Projection != projection {
				return ownership.Receipt{}, errors.New("Workspace PID1 sealed another original")
			}
			if err := addStorageActorWorkspaceRow(storageActorPivotRows{}, &seal, r.Intent.Root.MountID, false); err != nil {
				return ownership.Receipt{}, err
			}
			if a.workspaceSeal != nil && !reflect.DeepEqual(*a.workspaceSeal, seal) {
				return ownership.Receipt{}, errors.New("Workspace projection seal changed")
			}
			if err := a.verifyActionOriginals(ctx); err != nil {
				return ownership.Receipt{}, err
			}
			a.workspaceSeal = &seal
			saved := receipt.Clone()
			a.workspaceMountReceipt = &saved
			original := r.Observation()
			a.workspaceMount = &original
			return receipt, nil
		})
	})
}

// InspectMount requires the complete original rootfs preparation in addition
// to the retained physical mount proof used by recovery.
func (s *storageActorServer) InspectMount(ctx context.Context, r providerapi.WorkspaceMountRequest) (providerapi.WorkspaceKernelObservation, error) {
	if err := r.Validate(); err != nil {
		return providerapi.WorkspaceKernelObservation{}, err
	}
	return s.InspectRetainedMount(ctx, r.Observation())
}

// InspectRetainedMount rereads the pin, data and complete kernel mount
// inventory. The projection record only selects the exact original request.
func (s *storageActorServer) InspectRetainedMount(ctx context.Context, r providerapi.WorkspaceMountObservationRequest) (providerapi.WorkspaceKernelObservation, error) {
	if err := r.Validate(); err != nil {
		return providerapi.WorkspaceKernelObservation{}, err
	}
	return withWorkspaceActorRequest(ctx, s, r.Pin.Plan, func(a *storageActorAttempt) (providerapi.WorkspaceKernelObservation, error) {
		if !reflect.DeepEqual(a.workspacePin, &r.Pin) || !reflect.DeepEqual(a.finalReceipt, r.Rootfs) || a.workspaceMount != nil && !reflect.DeepEqual(*a.workspaceMount, r) {
			return providerapi.WorkspaceKernelObservation{}, errors.New("Workspace mount request differs from original pin or rootfs")
		}
		return withWorkspaceActorData(ctx, s, a, r.Pin.Plan, func(scoped context.Context) (providerapi.WorkspaceKernelObservation, error) {
			return s.workspaceAttachments.InspectRetainedMount(scoped, r)
		})
	})
}

// addStorageActorWorkspaceRow extends the expected pivot inventory with just
// the original sealed mount. Its root relocation changes only the target
// pathname. All IDs, flags, parent, device and other rows remain tied to birth.
func addStorageActorWorkspaceRow(rows storageActorPivotRows, seal *storageActorWorkspaceSeal, overlay uint64, restored bool) error {
	if seal == nil {
		return nil
	}
	bound := seal.Projection.Tree
	row := strings.Split(seal.Row, " ")
	if bound.Validate() != nil || len(row) != 10 || row[0] != strconv.FormatUint(bound.MountID, 10) || row[1] != strconv.FormatUint(overlay, 10) || row[3] != storageActorMountEscape(seal.Projection.SourceRoot) || row[4] != "/workspace" || row[6] != "-" || row[7] != "ext4" {
		return errors.New("Workspace seal has another row or parent")
	}
	if restored {
		row[4] = storageActorRootfsTarget + "/workspace"
	}
	if _, set := rows[bound.MountID]; set {
		return errors.New("Workspace mount ID overlaps original inventory")
	}
	for _, other := range rows {
		if len(other) <= 4 || other[4] == row[4] || strings.HasPrefix(other[4], row[4]+"/") {
			return errors.New("Workspace seal overlaps another target")
		}
	}
	rows[bound.MountID] = row
	return nil
}

// verifyWorkspaceMountLocked checks the physical source tree and original pin
// before E birth or I/O, without holding the child pipe lock during setns.
func (a *storageActorAttempt) verifyWorkspaceMountLocked(ctx context.Context, s *storageActorServer) error {
	if a.workspacePin == nil || a.workspaceData == nil || a.workspaceMount == nil || a.workspaceMountReceipt == nil || a.workspaceSeal == nil || a.workspacePinAbsent != nil || s.workspaceAttachments == nil {
		return errors.New("Workspace attached original missing")
	}
	_, err := withWorkspaceActorData(ctx, s, a, a.workspacePin.Plan, func(scoped context.Context) (struct{}, error) {
		return struct{}{}, a.verifyWorkspaceProjection(scoped, s)
	})
	return err
}

// verifyWorkspaceProjection rechecks the pinned mount before and after an I/O
// callback that already holds the exclusive source owner's data lock.
func (a *storageActorAttempt) verifyWorkspaceProjection(scoped context.Context, s *storageActorServer) error {
	tree, root, err := s.workspaceAttachments.ExecutorMountProjection(scoped, *a.workspaceMount, *a.workspaceMountReceipt)
	if err != nil {
		return err
	}
	p := a.workspaceSeal.Projection
	if p.Tree != tree || p.SourceRoot != root || p.BindingSHA256 != a.workspacePin.Intent.BindingSHA256 {
		return errors.New("Workspace live projection changed")
	}
	return nil
}
