package engine

import (
	"context"
	"errors"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// ContainerFilesystemUsage is the path-free engine result for one exact
// current image-backed Container/Attempt filesystem instance.
type ContainerFilesystemUsage struct {
	ContainerID domain.ContainerID
	AttemptID   domain.AttemptID
	ImageDigest string
	Phase       domain.AttemptPhase
	Observation provider.FilesystemUsageObservation
}

// GetContainerFilesystemUsage serializes against Container lifecycle changes,
// binds the query to the current Attempt and its authoritative adopted
// snapshot/OverlayFS receipts, and performs no persistent mutation.
func (engine *Engine) GetContainerFilesystemUsage(
	ctx context.Context,
	containerID domain.ContainerID,
	attemptID domain.AttemptID,
) (ContainerFilesystemUsage, error) {
	if err := containerID.Validate(); err != nil {
		return ContainerFilesystemUsage{}, err
	}
	if err := attemptID.Validate(); err != nil {
		return ContainerFilesystemUsage{}, err
	}
	target := operation.Target{Kind: operation.TargetContainer, ID: string(containerID)}
	release := engine.targetLocks.lock(target)
	defer release()
	if engine.providers.Filesystem == nil {
		return ContainerFilesystemUsage{}, domain.NewError(domain.CodeFailedPrecondition, "container.image_digest", "filesystem usage requires the image-backed filesystem provider")
	}
	pair, err := engine.lifecycle.GetContainer(ctx, containerID)
	if err != nil {
		return ContainerFilesystemUsage{}, err
	}
	if pair.Attempt.ID != attemptID || pair.Container.AttemptID != attemptID {
		return ContainerFilesystemUsage{}, domain.NewError(domain.CodeFailedPrecondition, "attempt_id", "must identify the Container's current Attempt")
	}
	switch pair.Attempt.Phase {
	case domain.AttemptCreated, domain.AttemptStopped:
	default:
		return ContainerFilesystemUsage{}, domain.NewError(domain.CodeFailedPrecondition, "container.phase", "filesystem usage requires a Created or Stopped Container")
	}
	if pair.Container.Spec.ImageDigest == "" {
		return ContainerFilesystemUsage{}, domain.NewError(domain.CodeFailedPrecondition, "container.image_digest", "filesystem usage requires an image-backed Container")
	}
	inventory, err := engine.containerInventory(ctx, containerID)
	if err != nil {
		return ContainerFilesystemUsage{}, err
	}
	snapshotReceipt, err := filesystemUsageReceipt(inventory, ownership.KindSnapshot)
	if err != nil {
		return ContainerFilesystemUsage{}, err
	}
	overlayReceipt, err := filesystemUsageReceipt(inventory, ownership.KindOverlayMount)
	if err != nil {
		return ContainerFilesystemUsage{}, err
	}
	request := provider.FilesystemUsageRequest{
		Owner: snapshotReceipt.Owner, AttemptID: attemptID, ImageDigest: pair.Container.Spec.ImageDigest,
		Snapshot: snapshotReceipt, Overlay: overlayReceipt,
	}
	if err := request.Validate(); err != nil {
		return ContainerFilesystemUsage{}, domain.NewError(domain.CodeFailedPrecondition, "attempt.host_resources", "filesystem usage inventory is not one exact adopted snapshot and OverlayFS pair")
	}
	observation, err := engine.providers.Filesystem.FilesystemUsage(ctx, request)
	if err != nil {
		return ContainerFilesystemUsage{}, err
	}
	if err := observation.ValidateFor(request); err != nil {
		return ContainerFilesystemUsage{}, fmt.Errorf("filesystem provider returned invalid path-free usage: %w", err)
	}
	observation.MountProfile.OptionNames = append([]string(nil), observation.MountProfile.OptionNames...)
	return ContainerFilesystemUsage{
		ContainerID: containerID, AttemptID: attemptID, ImageDigest: pair.Container.Spec.ImageDigest,
		Phase: pair.Attempt.Phase, Observation: observation,
	}, nil
}

// filesystemUsageReceipt selects one exact adopted inventory receipt and maps
// an absent or ambiguous profile to a stable lifecycle precondition failure.
func filesystemUsageReceipt(inventory []ownership.Receipt, kind ownership.Kind) (ownership.Receipt, error) {
	receipt, err := receiptByKind(inventory, kind)
	if err != nil {
		return ownership.Receipt{}, errors.Join(
			domain.NewError(domain.CodeFailedPrecondition, "attempt.host_resources", "filesystem usage requires a complete live image filesystem inventory"),
			err,
		)
	}
	if !receipt.Adopted {
		return ownership.Receipt{}, domain.NewError(domain.CodeFailedPrecondition, "attempt.host_resources", "filesystem usage requires adopted Attempt ownership receipts")
	}
	return receipt, nil
}
