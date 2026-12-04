package engine

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/state"
	"mydocker/internal/walltime"
)

// ExecutorActor is the complete live newborn-first owner consumed by the
// engine. A production client must implement every operation against the same
// authenticated actor and retained originals; metadata, a capability boolean,
// or a legacy filesystem/launcher adapter cannot satisfy this runtime contract.
type ExecutorActor interface {
	RequireExecutorStaticShim(context.Context) error
	EnsureNewborn(context.Context, provider.ExecutorNewbornRequest) (ownership.Receipt, error)
	ReferenceForNewborn(context.Context, provider.ExecutorNewbornRequest, ownership.Receipt) (provider.ExecutorActorReference, error)
	EnsureNamespace(context.Context, provider.ExecutorNamespaceRequest) (ownership.Receipt, error)
	EnsureMountNamespacePin(context.Context, provider.ExecutorPinRequest) (ownership.Receipt, error)
	EnsureSnapshot(context.Context, provider.ExecutorSnapshotRequest) (ownership.Receipt, error)
	EnsureOverlay(context.Context, provider.ExecutorOverlayRequest) (ownership.Receipt, error)
	EnsureBundle(context.Context, provider.ExecutorBundleRequest) (provider.ExecutorBundleResult, error)
	Finalize(context.Context, provider.ExecutorFinalizeRequest) (ownership.Receipt, error)
	ConfirmCgroup(context.Context, provider.AttachProcessRequest) (provider.AttachmentObservation, error)
	InspectResource(context.Context, provider.OwnedReceiptRequest) (provider.ResourceObservation, error)
	RemoveResource(context.Context, provider.ExecutorCleanupRequest) (provider.CleanupObservation, error)
	ObserveAttempt(context.Context, provider.OwnedReceiptRequest) (shim.Observation, error)
	ReleaseStartGate(context.Context, provider.ReleaseGateRequest) (provider.ResourceObservation, error)
	SignalVerified(context.Context, provider.SignalRequest) (provider.SignalObservation, error)
	CancelPendingCreate(context.Context, provider.ExecutorCancelRequest) (provider.ExecutorAcquisitionClosedObservation, error)
	CaptureRecoverySnapshot(context.Context, []state.ContainerAttemptRecord, []state.OperationRecord) (func(context.Context) error, error)
}

// executorOwnsReceipt selects actor routing only after joining the original
// create and retained pair. A lost pair/binding is an error, never permission to
// send an actor receipt to the old launcher or Snapshot recovery machinery.
func (engine *Engine) executorOwnsReceipt(ctx context.Context, receipt ownership.Receipt) (bool, error) {
	if err := receipt.Validate(); err != nil {
		return false, err
	}
	if receipt.Owner.Target.Kind != operation.TargetContainer {
		return false, nil
	}
	var owns bool
	err := engine.store.View(ctx, func(view state.Reader) error {
		pair, err := view.GetContainerAttempt(domain.ContainerID(receipt.Owner.Target.ID))
		if err != nil {
			return err
		}
		if pair.ExecutorBinding == nil {
			if pair.ContainerAttempt.Container.Spec.Process.Executor != nil || executorReceiptHasActorVocabulary(receipt) {
				return errors.New("Executor runtime receipt lost its admission")
			}
			return nil
		}
		create, err := view.GetOperation(receipt.Owner.OperationID)
		if err != nil {
			return err
		}
		if create.Operation.Type != operation.TypeCreate || create.Operation.Target != receipt.Owner.Target ||
			create.ExecutorBinding == nil || !reflect.DeepEqual(create.ExecutorBinding, pair.ExecutorBinding) {
			return errors.New("Executor runtime receipt differs from original create admission")
		}
		if err := pair.ExecutorBinding.ValidateFor(pair.ContainerAttempt.Container.Spec.ImageDigest, pair.ContainerAttempt.Container.Spec.Process); err != nil {
			return err
		}
		if err := ownership.ValidateReceiptJournalPrefix(operation.TargetContainer, create.Receipts); err != nil {
			return err
		}
		if len(create.Receipts) > 3 && !ownership.IsExecutorReceiptJournal(create.Receipts) {
			return errors.New("Executor runtime has a legacy receipt branch")
		}
		want, err := ownership.OriginalReceiptDigest(receipt)
		if err != nil {
			return err
		}
		for _, original := range create.Receipts {
			got, err := ownership.OriginalReceiptDigest(original)
			if err != nil {
				return err
			}
			if got == want {
				// Before the third common checkpoint no birth RPC can have run.
				// Only these exact original common receipts retain daemon cleanup;
				// prefix three already includes a possible lost newborn response.
				owns = len(create.Receipts) >= 3
				return nil
			}
		}
		return errors.New("Executor runtime request is not an original create receipt")
	})
	return owns, err
}

// executorReceiptHasActorVocabulary prevents a malformed actor-specific receipt
// from being interpreted as a legacy receipt when admission metadata is absent.
func executorReceiptHasActorVocabulary(receipt ownership.Receipt) bool {
	if receipt.Kind == ownership.KindMountNamespacePin {
		return true
	}
	switch receipt.Attributes["profile"] {
	case "executor-newborn-v1", "executor-namespace-v1", "namespace-executor-v1":
		return true
	}
	return receipt.Attributes["actor_incarnation"] != "" || receipt.Attributes["actor_birth_sha256"] != ""
}

// executorRuntimeForReceipt rejects missing actual owner wiring before any
// receipt-specific effect. Common cgroup/Gate/Streams receipts are joined to the
// original create too, because their attributes alone do not select the profile.
func (engine *Engine) executorRuntimeForReceipt(ctx context.Context, receipt ownership.Receipt) (ExecutorActor, bool, error) {
	owned, err := engine.executorOwnsReceipt(ctx, receipt)
	if err != nil || !owned {
		return nil, owned, err
	}
	if engine.providers.Executor == nil {
		return nil, true, executorDispatcherUnavailable()
	}
	return engine.providers.Executor, true, nil
}

// observeAttempt dispatches the public lifecycle to the original actor while
// preserving the legacy supervisor path for unbound Attempts. The actor performs
// strong before/after process checks; the engine additionally joins typed scope.
func (engine *Engine) observeAttempt(ctx context.Context, request provider.OwnedReceiptRequest) (AttemptObservation, error) {
	if err := request.ValidateFor(ownership.ProviderLinux, ownership.KindInitProcess); err != nil {
		return AttemptObservation{}, err
	}
	actor, owned, err := engine.executorRuntimeForReceipt(ctx, request.Receipt)
	if err != nil {
		return AttemptObservation{}, err
	}
	if !owned {
		return engine.providers.Supervisor.ObserveAttempt(ctx, request)
	}
	value, err := actor.ObserveAttempt(ctx, request)
	if err != nil {
		return AttemptObservation{}, err
	}
	if err := value.Validate(); err != nil {
		return AttemptObservation{}, err
	}
	attrs := request.Receipt.Attributes
	if value.Mode != shim.ModeInit || value.Owner != request.Owner || value.ContainerID != domain.ContainerID(request.Owner.Target.ID) ||
		value.SandboxID != domain.SandboxID(attrs["sandbox_id"]) || value.AttemptID != domain.AttemptID(attrs["attempt_id"]) {
		return AttemptObservation{}, errors.New("Executor observation changed original scope")
	}
	// Rejoin the reply to the immutable daemon records after the RPC. During
	// Create the original finalization is checkpointed before receipt adoption.
	if err := engine.store.View(ctx, func(reader state.Reader) error {
		pair, err := reader.GetContainerAttempt(value.ContainerID)
		if err != nil {
			return err
		}
		create, err := reader.GetOperation(request.Owner.OperationID)
		if err != nil {
			return err
		}
		final, err := receiptByKind(create.Receipts, ownership.KindRootfsMount)
		if err != nil {
			return err
		}
		return validateExecutorObservedPolicy(pair.ContainerAttempt, final, value)
	}); err != nil {
		return AttemptObservation{}, err
	}
	result := AttemptObservation{Evidence: value.EvidenceSHA256, Outcome: domain.PendingOutcome()}
	switch value.State {
	case shim.StatePrepared:
		result.Prepared = true
	case shim.StateStarting:
		result.Starting = true
	case shim.StateRunning:
		result.Running = true
	case shim.StateTerminal:
		if value.Terminal == nil {
			return AttemptObservation{}, errors.New("Executor terminal observation omitted original record")
		}
		result.Terminal = true
		result.Outcome = value.Terminal.Outcome.Clone()
		result.StartFailed = value.Terminal.Reason == shim.TerminalStartFailed || value.Terminal.Reason == shim.TerminalLaunchAborted || value.Terminal.Reason == shim.TerminalStartUnknown
	default:
		return AttemptObservation{}, fmt.Errorf("unsupported Executor observation state %q", value.State)
	}
	return result, result.Validate()
}

// validateExecutorObservedPolicy checks an already authenticated, structurally
// validated actor reply against the original public Create. It cannot manufacture
// execution evidence from an admitted timeout or a later actor configuration.
func validateExecutorObservedPolicy(pair domain.ContainerAttempt, final ownership.Receipt, value shim.Observation) error {
	if final.Owner != value.Owner || pair.Container.SandboxID != value.SandboxID || pair.Container.ID != value.ContainerID || pair.Attempt.ID != value.AttemptID ||
		final.Attributes["wrapper_evidence_sha256"] != value.WrapperEvidence || value.Rootfs == nil || final.Attributes["rootfs_evidence_sha256"] != value.Rootfs.EvidenceSHA256 {
		return errors.New("Executor observation differs from original finalized Attempt")
	}
	limit := pair.Container.Spec.Limits.WallTimeLimitMilliseconds
	if limit == nil && value.WallTime == nil {
		return nil
	}
	if limit == nil || value.WallTime == nil {
		return errors.New("Executor observation differs from original wall-time admission")
	}
	policy, err := walltime.Resolve(*limit)
	if err != nil || policy != value.WallTime.Binding.Policy {
		return errors.Join(errors.New("Executor observation changed the original wall-time policy"), err)
	}
	return nil
}

// confirmAttemptCgroup validates already-born membership against the appropriate
// owner's original process. Neither runtime path may migrate a captured PID.
func (engine *Engine) confirmAttemptCgroup(ctx context.Context, request provider.AttachProcessRequest) (provider.AttachmentObservation, error) {
	if err := request.Validate(); err != nil {
		return provider.AttachmentObservation{}, err
	}
	actor, owned, err := engine.executorRuntimeForReceipt(ctx, request.Process)
	if err != nil {
		return provider.AttachmentObservation{}, err
	}
	if owned {
		return actor.ConfirmCgroup(ctx, request)
	}
	return engine.providers.Cgroup.AttachAttemptProcess(ctx, request)
}

// releaseAttemptGate sends the actual original gate only to its owning actor;
// an unavailable or lost actor never falls back to the old process launcher.
func (engine *Engine) releaseAttemptGate(ctx context.Context, request provider.ReleaseGateRequest) (provider.ResourceObservation, error) {
	if err := request.Validate(); err != nil {
		return provider.ResourceObservation{}, err
	}
	actor, owned, err := engine.executorRuntimeForReceipt(ctx, request.Process)
	if err != nil {
		return provider.ResourceObservation{}, err
	}
	if owned {
		return actor.ReleaseStartGate(ctx, request)
	}
	return engine.providers.Isolation.ReleaseStartGate(ctx, request)
}

// signalAttempt dispatches the existing operation-scoped idempotent signal to
// the original actor, preserving its real workload tree and wait ownership.
func (engine *Engine) signalAttempt(ctx context.Context, request provider.SignalRequest) (provider.SignalObservation, error) {
	if err := request.Validate(); err != nil {
		return provider.SignalObservation{}, err
	}
	actor, owned, err := engine.executorRuntimeForReceipt(ctx, request.Process)
	if err != nil {
		return provider.SignalObservation{}, err
	}
	if owned {
		return actor.SignalVerified(ctx, request)
	}
	return engine.providers.Isolation.SignalVerified(ctx, request)
}
