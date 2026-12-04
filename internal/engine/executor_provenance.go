package engine

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// executorCreateOriginals is one read transaction's complete acquisition fence.
// It contains metadata intent only; an actor must still retain and verify every
// process, namespace, source and cgroup original before performing an effect.
type executorCreateOriginals struct {
	Create  state.OperationRecord
	Pair    state.ContainerAttemptRecord
	Sandbox state.SandboxRecord
	Lease   state.ExecutorIdentityLease
}

// executorCreateOriginalsFor reads all admission and dependency records together
// immediately before an Executor effect. It never reconsults mutable catalog
// approval, advances a checkpoint, allocates a lease, or reconstructs an actor.
func (engine *Engine) executorCreateOriginalsFor(ctx context.Context, owner ownership.OwnerKey, pair domain.ContainerAttempt, receipts []ownership.Receipt) (executorCreateOriginals, error) {
	var original executorCreateOriginals
	err := engine.store.View(ctx, func(reader state.Reader) error {
		var err error
		original, err = loadExecutorCreateOriginals(reader, owner)
		if err != nil {
			return err
		}
		if err := original.validate(owner); err != nil {
			return err
		}
		if !reflect.DeepEqual(original.Pair.ContainerAttempt, pair) || !reflect.DeepEqual(original.Create.Receipts, receipts) {
			return errors.New("Executor acquisition changed its original pair or receipt prefix")
		}
		return nil
	})
	if err != nil {
		return executorCreateOriginals{}, err
	}
	return original, nil
}

// validate joins the pending create, original Sandbox incarnation and permanent
// numeric lease without treating any independent valid receipt as that original.
func (original executorCreateOriginals) validate(owner ownership.OwnerKey) error {
	create := original.Create
	if create.Operation.Stage == operation.StageRollback || create.RollbackCause != nil || len(create.Receipts) > 11 {
		return errors.New("Executor acquisition requires its unfenced original active Linux create")
	}
	return original.validateImmutable(owner)
}

// validateImmutable joins original admission and dependency bytes for either
// acquisition or already-fenced cancellation. It grants neither effect by itself;
// the caller must also enforce the mutually exclusive operation-stage boundary.
func (original executorCreateOriginals) validateImmutable(owner ownership.OwnerKey) error {
	create, pair := original.Create, original.Pair.ContainerAttempt
	if err := owner.Validate(); err != nil {
		return err
	}
	if err := create.Operation.Validate(); err != nil {
		return err
	}
	if create.HostProfile != state.HostProfileLinuxM2 || create.Operation.Type != operation.TypeCreate || create.Operation.Target.Kind != operation.TargetContainer || !create.Operation.State.Active() || len(create.Releases) != 0 {
		return errors.New("Executor original requires an active Linux create without release substitution")
	}
	expectedOwner, err := ownership.NewOwnerKey(create.Operation.ID, create.Operation.Target, pair.Container.Status.Generation)
	if err != nil || expectedOwner != owner || create.Operation.Target.ID != string(pair.Container.ID) || pair.Attempt.Phase != domain.AttemptCreating {
		return errors.Join(errors.New("Executor acquisition owner or creating pair changed"), err)
	}
	if original.Pair.FailedCreateRollbackProof != nil || len(original.Pair.HostResources) != 0 {
		return errors.New("Executor acquisition cannot reuse a completed or failed-create inventory")
	}
	expectedBinding, err := state.NewContainerCreateBinding(pair, create.Operation.ID, create.Operation.Fingerprint)
	if err != nil || original.Pair.CreateBinding == nil || *original.Pair.CreateBinding != expectedBinding {
		return errors.Join(errors.New("Executor acquisition lost its original create fingerprint"), err)
	}
	binding := original.Pair.ExecutorBinding
	if binding == nil || create.ExecutorBinding == nil || !reflect.DeepEqual(create.ExecutorBinding, binding) {
		return errors.New("Executor pair and create admission differ")
	}
	if err := binding.ValidateFor(pair.Container.Spec.ImageDigest, pair.Container.Spec.Process); err != nil {
		return err
	}
	if pair.Container.Spec.RootFS != "" || pair.Container.Spec.RootfsView == nil || pair.Container.Spec.RootfsView.Profile != "private-devpts-v1" {
		return errors.New("Executor acquisition requires its explicit private OCI view")
	}
	if err := pair.Container.Spec.RootfsView.ValidateFor(pair.Container.Spec.ImageDigest, "", pair.Container.Spec.Process); err != nil {
		return err
	}
	if err := original.Lease.Validate(); err != nil {
		return err
	}
	sandbox := original.Sandbox
	if sandbox.Sandbox.ID != pair.Container.SandboxID || sandbox.Sandbox.Status.Phase != domain.SandboxReady ||
		original.Lease.ID != binding.IdentityLeaseID || original.Lease.UID != binding.UID || original.Lease.GID != binding.GID ||
		original.Lease.SandboxOwner.Target != (operation.Target{Kind: operation.TargetSandbox, ID: string(sandbox.Sandbox.ID)}) ||
		original.Lease.SandboxOwner.Generation != sandbox.Sandbox.Status.Generation || len(sandbox.HostResources) == 0 {
		return errors.New("Executor acquisition changed its Sandbox lease or incarnation")
	}
	limits, err := domain.ResolveResourceLimits(sandbox.Sandbox.Spec.Resources)
	if err != nil || limits.Storage == nil || !reflect.DeepEqual(limits, pair.Container.Spec.Limits) {
		return errors.Join(errors.New("Executor acquisition requires the original complete Sandbox storage and resource policy"), err)
	}
	if err := ownership.ValidateReceiptJournalProfile(operation.TargetSandbox, sandbox.HostResources); err != nil {
		return err
	}
	for _, receipt := range sandbox.HostResources {
		if !receipt.Adopted || receipt.Owner != original.Lease.SandboxOwner {
			return errors.New("Executor Sandbox dependency is not the leased original")
		}
	}
	if len(create.Receipts) > 12 {
		return errors.New("Executor original exceeds the final I/O receipt profile")
	}
	if err := ownership.ValidateReceiptJournalPrefix(operation.TargetContainer, create.Receipts); err != nil {
		return err
	}
	for _, receipt := range create.Receipts {
		if receipt.Owner != owner || receipt.Adopted {
			return errors.New("Executor acquisition receipt changed owner or adoption")
		}
	}
	if len(create.Receipts) > 3 {
		if !ownership.IsExecutorReceiptJournal(create.Receipts) || create.Receipts[3].Attributes["sandbox_id"] != string(pair.Container.SandboxID) || create.Receipts[3].Attributes["attempt_id"] != string(pair.Attempt.ID) {
			return errors.New("Executor acquisition cannot enter the snapshot-first profile")
		}
	}
	return nil
}

// verifyExecutorCreateOriginals repeats the same-View fence after a potentially
// slow image read and before the actor call. Even an otherwise valid CAS update
// invalidates this observation rather than allowing a stale effect to proceed.
func (engine *Engine) verifyExecutorCreateOriginals(ctx context.Context, expected executorCreateOriginals, owner ownership.OwnerKey) error {
	current, err := engine.executorCreateOriginalsFor(ctx, owner, expected.Pair.ContainerAttempt, expected.Create.Receipts)
	if err != nil {
		return fmt.Errorf("Executor original acquisition graph changed during observation: %w", err)
	}
	if !reflect.DeepEqual(current, expected) {
		return errors.New("Executor original acquisition graph changed during observation")
	}
	return nil
}

// executorImageForOriginals obtains actual verified OCI defaults for the actor
// using the immutable admitted binding. It has no legacy ResolveBundle or mount
// fallback, and the subsequent metadata fence prevents a read/effect race.
func (engine *Engine) executorImageForOriginals(ctx context.Context, original executorCreateOriginals, owner ownership.OwnerKey) (provider.ExecutorImageResolution, error) {
	resolver, err := engine.executorImageResolver()
	if err != nil {
		return provider.ExecutorImageResolution{}, err
	}
	pair := original.Pair.ContainerAttempt
	request := provider.ExecutorImageRequest{Image: provider.ImageProcessRequest{
		ImageDigest: pair.Container.Spec.ImageDigest, Process: pair.Container.Spec.Process.Clone(), RootfsView: pair.Container.Spec.RootfsView.Clone(),
	}, Executor: *original.Pair.ExecutorBinding}
	image, err := resolver.ResolveExecutorImage(ctx, request)
	if err != nil {
		return provider.ExecutorImageResolution{}, err
	}
	if err := image.ValidateFor(request); err != nil {
		return provider.ExecutorImageResolution{}, fmt.Errorf("Executor image response: %w", err)
	}
	if err := engine.verifyExecutorCreateOriginals(ctx, original, owner); err != nil {
		return provider.ExecutorImageResolution{}, err
	}
	return image, nil
}

// executorReferenceFromOriginal checks the durable newborn discriminator against
// the complete immutable birth. This does not authenticate or recreate an actor;
// the actual client must independently return the same live reference.
func executorReferenceFromOriginal(birth provider.ExecutorNewbornRequest, receipts []ownership.Receipt) (provider.ExecutorActorReference, error) {
	if len(receipts) < 4 || !ownership.IsExecutorReceiptJournal(receipts) {
		return provider.ExecutorActorReference{}, errors.New("Executor actor reference lacks original newborn receipt")
	}
	if err := ownership.ValidateReceiptJournalPrefix(operation.TargetContainer, receipts); err != nil {
		return provider.ExecutorActorReference{}, err
	}
	original := receipts[3]
	reference := provider.ExecutorActorReference{SchemaVersion: 1, Incarnation: original.Attributes["actor_incarnation"],
		Owner: original.Owner, SandboxID: domain.SandboxID(original.Attributes["sandbox_id"]), AttemptID: domain.AttemptID(original.Attributes["attempt_id"]), BirthSHA256: original.Attributes["actor_birth_sha256"]}
	if original.Adopted {
		return provider.ExecutorActorReference{}, errors.New("Executor acquisition cannot recreate an adopted actor")
	}
	if err := reference.ValidateFor(reference.Incarnation, birth); err != nil {
		return provider.ExecutorActorReference{}, err
	}
	return reference, nil
}

// loadExecutorCreateOriginals reads all records through the caller's one Store
// transaction. Validation stays with the acquisition or rollback caller, so a
// read alone cannot become permission for either direction of lifecycle effects.
func loadExecutorCreateOriginals(reader state.Reader, owner ownership.OwnerKey) (executorCreateOriginals, error) {
	create, err := reader.GetOperation(owner.OperationID)
	if err != nil {
		return executorCreateOriginals{}, err
	}
	pair, err := reader.GetContainerAttempt(domain.ContainerID(owner.Target.ID))
	if err != nil {
		return executorCreateOriginals{}, err
	}
	sandbox, err := reader.GetSandbox(pair.ContainerAttempt.Container.SandboxID)
	if err != nil {
		return executorCreateOriginals{}, err
	}
	if pair.ExecutorBinding == nil {
		return executorCreateOriginals{}, errors.New("Executor original lost its durable binding")
	}
	lease, err := reader.GetExecutorIdentityLease(pair.ExecutorBinding.IdentityLeaseID)
	if err != nil {
		return executorCreateOriginals{}, err
	}
	return executorCreateOriginals{Create: create, Pair: pair, Sandbox: sandbox, Lease: lease}, nil
}

// executorStageSnapshot reads the pair, complete current operation/revision and
// prefix in one transaction after a checkpoint. Only the immutable create and
// admitted binding select that view; no separately read progress is spliced in.
// The returned complete originals remain subject to exact before-effect fences.
func (engine *Engine) executorStageSnapshot(ctx context.Context, owner ownership.OwnerKey, initial domain.ContainerAttempt, fingerprint operation.RequestFingerprint, binding *domain.ExecutorBinding) (executorCreateOriginals, error) {
	expected, err := state.NewContainerCreateBinding(initial, owner.OperationID, fingerprint)
	if err != nil || binding == nil {
		return executorCreateOriginals{}, errors.Join(errors.New("Executor stage lacks original admission"), err)
	}
	var original executorCreateOriginals
	err = engine.store.View(ctx, func(view state.Reader) error {
		var err error
		original, err = loadExecutorCreateOriginals(view, owner)
		if err != nil {
			return err
		}
		if err := original.validateImmutable(owner); err != nil {
			return err
		}
		if original.Create.Operation.Stage == operation.StageRollback || original.Create.RollbackCause != nil || original.Pair.CreateBinding == nil || *original.Pair.CreateBinding != expected || !reflect.DeepEqual(original.Pair.ExecutorBinding, binding) {
			return errors.New("Executor stage changed its original create, admission or acquisition direction")
		}
		return nil
	})
	if err != nil {
		return executorCreateOriginals{}, err
	}
	return original, nil
}

// progress copies the operation half of an atomic stage snapshot. It preserves
// every recovery field and never independently reloads a possibly later journal.
func (original executorCreateOriginals) progress() lifecycle.OperationProgress {
	record := original.Create.Clone()
	return lifecycle.OperationProgress{Operation: record.Operation, RollbackCause: record.RollbackCause, OOMBaseline: record.OOMBaseline, IOIntent: record.IOIntent, KillEscalationDeadline: record.KillEscalationDeadline, Rollback: record.Rollback, Receipts: record.Receipts, Releases: record.Releases}
}
