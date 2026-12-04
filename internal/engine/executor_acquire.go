package engine

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// executorNewbornFromOriginal derives birth only from the atomic persisted
// admission and actual immutable image result. Storage policy is copied from
// Sandbox-resolved limits; no engine option or actor default can supply it.
func executorNewbornFromOriginal(original executorCreateOriginals, image provider.ExecutorImageResolution) (provider.ExecutorNewbornRequest, error) {
	pair, receipts := original.Pair.ContainerAttempt, original.Create.Receipts
	if len(receipts) < 3 || original.Pair.ExecutorBinding == nil || original.Pair.CreateBinding == nil || pair.Container.Spec.Limits.Storage == nil {
		return provider.ExecutorNewbornRequest{}, errors.New("Executor birth requires original prefix, binding and resolved Storage policy")
	}
	owner := receipts[0].Owner
	if err := original.validateImmutable(owner); err != nil {
		return provider.ExecutorNewbornRequest{}, err
	}
	if err := image.ValidateFor(provider.ExecutorImageRequest{Image: provider.ImageProcessRequest{ImageDigest: pair.Container.Spec.ImageDigest, Process: pair.Container.Spec.Process, RootfsView: pair.Container.Spec.RootfsView}, Executor: *original.Pair.ExecutorBinding}); err != nil {
		return provider.ExecutorNewbornRequest{}, err
	}
	namespaces, err := sandboxNamespaces(original.Sandbox.HostResources)
	if err != nil {
		return provider.ExecutorNewbornRequest{}, err
	}
	limits := pair.Container.Spec.Limits.Clone()
	request := provider.ExecutorNewbornRequest{SchemaVersion: 1, Owner: owner, CreateBinding: provider.SnapshotCreateBinding(*original.Pair.CreateBinding),
		SandboxID: pair.Container.SandboxID, AttemptID: pair.Attempt.ID, DNS: append([]string(nil), original.Sandbox.Sandbox.Spec.DNS...), ImageDigest: pair.Container.Spec.ImageDigest, ParentChainID: image.ParentChainID,
		Process: pair.Container.Spec.Process.Clone(), Executor: *original.Pair.ExecutorBinding.Clone(), Limits: limits, RootfsView: pair.Container.Spec.RootfsView.Clone(),
		WorkspaceIntent: pair.Container.Spec.Workspace.Clone(), IO: limits.IO.Clone(), WallTimeLimitMilliseconds: limits.WallTimeLimitMilliseconds,
		OutputSpoolLimitBytes: limits.OutputSpoolLimitBytes, Storage: *limits.Storage, Cgroup: receipts[0].Clone(), Gate: receipts[1].Clone(), Streams: receipts[2].Clone(), SandboxNamespaces: namespaces}
	return request, request.Validate()
}

// acquireExecutorReceipt implements the newborn-first lifecycle using only the
// complete actor provider. Every effect is immediately fenced against original
// metadata; a lost response is retried only by that same live actor's exact API.
func (engine *Engine) acquireExecutorReceipt(ctx context.Context, owner ownership.OwnerKey, pair domain.ContainerAttempt, receipts []ownership.Receipt) (ownership.Receipt, operation.Stage, error) {
	original, err := engine.executorCreateOriginalsFor(ctx, owner, pair, receipts)
	if err != nil {
		return ownership.Receipt{}, "", provider.MarkNoEffect(err)
	}
	return engine.acquireExecutorStage(ctx, owner, original)
}

// acquireExecutorStage consumes one atomic stage snapshot and rechecks the
// entire original graph immediately before any common or actor effect. It never
// substitutes a newer prefix into an older image/admission observation.
func (engine *Engine) acquireExecutorStage(ctx context.Context, owner ownership.OwnerKey, original executorCreateOriginals) (ownership.Receipt, operation.Stage, error) {
	pair, receipts := original.Pair.ContainerAttempt, original.Create.Receipts
	stage, err := executorAcquisitionStage(len(receipts))
	if err != nil {
		return ownership.Receipt{}, "", provider.MarkNoEffect(err)
	}
	actor := engine.providers.Executor
	if actor == nil {
		return ownership.Receipt{}, stage, provider.MarkNoEffect(executorDispatcherUnavailable())
	}
	if err := original.validate(owner); err != nil {
		return ownership.Receipt{}, stage, provider.MarkNoEffect(err)
	}
	if err := engine.verifyExecutorCreateOriginals(ctx, original, owner); err != nil {
		return ownership.Receipt{}, stage, provider.MarkNoEffect(err)
	}
	var receipt ownership.Receipt
	switch len(receipts) {
	case 0:
		receipt, err = engine.providers.Cgroup.EnsureAttemptCgroup(ctx, provider.AttemptCgroupRequest{Owner: owner, SandboxID: pair.Container.SandboxID, AttemptID: pair.Attempt.ID, Limits: pair.Container.Spec.Limits.Clone()})
	case 1:
		receipt, err = engine.providers.Isolation.EnsureStartGate(ctx, provider.AttemptResourceRequest{Owner: owner, AttemptID: pair.Attempt.ID})
	case 2:
		receipt, err = engine.providers.Isolation.EnsureStreams(ctx, provider.AttemptResourceRequest{Owner: owner, AttemptID: pair.Attempt.ID})
	default:
		image, imageErr := engine.executorImageForOriginals(ctx, original, owner)
		if imageErr != nil {
			return ownership.Receipt{}, stage, imageErr
		}
		birth, birthErr := executorNewbornFromOriginal(original, image)
		if birthErr != nil {
			return ownership.Receipt{}, stage, birthErr
		}
		if len(receipts) == 3 {
			receipt, err = actor.EnsureNewborn(ctx, birth)
			if err == nil {
				_, err = executorReferenceFromOriginal(birth, append(cloneReceipts(receipts), receipt))
			}
			break
		}
		wanted, referenceErr := executorReferenceFromOriginal(birth, receipts)
		if referenceErr != nil {
			return ownership.Receipt{}, stage, referenceErr
		}
		reference, referenceErr := actor.ReferenceForNewborn(ctx, birth, receipts[3].Clone())
		if referenceErr != nil || reference != wanted {
			return ownership.Receipt{}, stage, errors.Join(errors.New("Executor client did not authenticate the original live newborn"), referenceErr)
		}
		if err := engine.verifyExecutorCreateOriginals(ctx, original, owner); err != nil {
			return ownership.Receipt{}, stage, err
		}
		switch len(receipts) {
		case 4, 5:
			namespace := isolation.NamespacePID
			if len(receipts) == 5 {
				namespace = isolation.NamespaceMount
			}
			receipt, err = actor.EnsureNamespace(ctx, provider.ExecutorNamespaceRequest{Reference: reference, Process: receipts[3].Clone(), Namespace: namespace})
		case 6:
			receipt, err = actor.EnsureMountNamespacePin(ctx, provider.ExecutorPinRequest{Reference: reference, Process: receipts[3].Clone(), PID: receipts[4].Clone(), Mount: receipts[5].Clone()})
		case 7:
			receipt, err = actor.EnsureSnapshot(ctx, provider.ExecutorSnapshotRequest{Reference: reference, Pin: receipts[6].Clone()})
		case 8:
			receipt, err = actor.EnsureOverlay(ctx, provider.ExecutorOverlayRequest{Reference: reference, Snapshot: receipts[7].Clone()})
		case 9, 10:
			workspace, workspaceErr := engine.workspaceBindingFor(ctx, owner, pair)
			if workspaceErr != nil {
				return ownership.Receipt{}, stage, workspaceErr
			}
			bundleRequest := executorBundleRequest(birth, reference, receipts, image.ImageDefaults, workspace)
			if err := bundleRequest.ValidateFor(reference.Incarnation, birth); err != nil {
				return ownership.Receipt{}, stage, err
			}
			if err := engine.verifyExecutorCreateOriginals(ctx, original, owner); err != nil {
				return ownership.Receipt{}, stage, err
			}
			publication, bundleErr := actor.EnsureBundle(ctx, bundleRequest)
			if bundleErr != nil {
				return ownership.Receipt{}, stage, bundleErr
			}
			if err := validateExecutorPublication(birth, bundleRequest, publication); err != nil {
				return ownership.Receipt{}, stage, err
			}
			if len(receipts) == 9 {
				receipt = publication.Receipt.Clone()
				break
			}
			if !reflect.DeepEqual(receipts[9], publication.Receipt) {
				return ownership.Receipt{}, stage, errors.New("Executor finalization Bundle changed after checkpoint")
			}
			if err := engine.verifyExecutorCreateOriginals(ctx, original, owner); err != nil {
				return ownership.Receipt{}, stage, err
			}
			if err := engine.requireWorkspacePinBeforeRootfs(ctx, pair); err != nil {
				return ownership.Receipt{}, stage, err
			}
			receipt, err = actor.Finalize(ctx, provider.ExecutorFinalizeRequest{Reference: reference, Bundle: publication.Receipt.Clone(), Configuration: append([]byte(nil), publication.Configuration...), ConfigurationSHA256: publication.ConfigurationSHA256})
		}
	}
	if err != nil {
		return ownership.Receipt{}, stage, err
	}
	if receipt.Owner != owner || receipt.Adopted {
		return ownership.Receipt{}, stage, errors.New("Executor stage returned another acquisition owner")
	}
	if err := ownership.ValidateReceiptJournalPrefix(operation.TargetContainer, append(cloneReceipts(receipts), receipt)); err != nil {
		return ownership.Receipt{}, stage, err
	}
	// The effect may have happened. Metadata drift here is unknown, never a
	// no-effect hint permitting a different stage or replacement acquisition.
	if err := engine.verifyExecutorCreateOriginals(ctx, original, owner); err != nil {
		return ownership.Receipt{}, stage, err
	}
	return receipt, stage, nil
}

// executorAcquisitionStage names the real next birth-first effect. I/O is a
// separate final durable-intent protocol after these eleven acquisitions.
func executorAcquisitionStage(count int) (operation.Stage, error) {
	stages := []operation.Stage{operation.StagePrepareCgroup, operation.StagePrepareStartGate, operation.StagePrepareStreams,
		operation.StageExecutorNewborn, operation.StageExecutorNamespaces, operation.StageExecutorNamespaces,
		operation.StageExecutorNamespacePin, operation.StageSnapshotPrepare, operation.StageOverlayMount, operation.StageBundlePrepare, operation.StagePrepareRootfs}
	if count < 0 || count >= len(stages) {
		return "", errors.New("Executor receipt prefix exceeds its complete birth-first profile")
	}
	return stages[count], nil
}

// executorBundleRequest preserves the original actor namespace/source receipts
// and copies image-default bytes; no returned namespace path is host authority.
func executorBundleRequest(birth provider.ExecutorNewbornRequest, reference provider.ExecutorActorReference, receipts []ownership.Receipt, defaults []byte, workspace *ownership.WorkspaceAttachmentBinding) provider.ExecutorBundleRequest {
	return provider.ExecutorBundleRequest{Reference: reference, Pin: receipts[6].Clone(), ImageDefaults: append([]byte(nil), defaults...),
		Request: provider.BundleRequest{Owner: birth.Owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, ImageDigest: birth.ImageDigest,
			Snapshot: receipts[7].Clone(), Overlay: receipts[8].Clone(), Cgroup: birth.Cgroup.Clone(), PID: receipts[4].Clone(), Mount: receipts[5].Clone(), SandboxNamespaces: birth.SandboxNamespaces,
			Process: birth.Process.Clone(), Limits: birth.Limits.Clone(), RootfsView: birth.RootfsView.Clone(), Workspace: workspace.Clone()}}
}
