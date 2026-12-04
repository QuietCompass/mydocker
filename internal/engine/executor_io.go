package engine

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// imageIOPrefixLength separates the ten-receipt legacy image profile from the
// eleven-receipt admitted Executor profile. Matching length alone never selects
// a branch or authorizes appending an I/O receipt to another source graph.
func imageIOPrefixLength(pair domain.ContainerAttempt, receipts []ownership.Receipt) (int, error) {
	if pair.Container.Spec.ImageDigest == "" {
		return 0, errors.New("I/O requires a complete managed image profile")
	}
	prefix := 10
	if pair.Container.Spec.Process.Executor != nil {
		prefix = 11
	}
	if len(receipts) != prefix && len(receipts) != prefix+1 {
		return 0, errors.New("I/O receipt count differs from the admitted image profile")
	}
	if ownership.IsExecutorReceiptJournal(receipts) != (pair.Container.Spec.Process.Executor != nil) {
		return 0, errors.New("I/O receipt branch differs from admitted Executor selection")
	}
	if err := ownership.ValidateReceiptJournalProfile(operation.TargetContainer, receipts); err != nil {
		return 0, err
	}
	return prefix, nil
}

// ioProviderFor keeps new actor sources out of the old launcher/source-path
// provider. Only the complete live actor's actual admission protocol may retain
// its private source namespace across the durable intent callback and effect.
func (engine *Engine) ioProviderFor(pair domain.ContainerAttempt) (provider.IOAdmission, error) {
	if pair.Container.Spec.Process.Executor != nil {
		actual, ok := engine.providers.Executor.(provider.IOAdmission)
		if !ok {
			return nil, errors.New("Executor actor I/O admission is unavailable")
		}
		return actual, nil
	}
	if engine.providers.IO == nil {
		return nil, errors.New("managed I/O admission is unavailable")
	}
	return engine.providers.IO, nil
}

// executorIOFromOriginal joins every supplied source receipt to the immutable
// create journal before selecting the actor protocol. Adopted state is the sole
// normalized field; terminal/recovery cannot replace any original receipt bytes.
func executorIOFromOriginal(record state.ContainerAttemptRecord, create state.OperationRecord, receipts []ownership.Receipt) (*provider.ExecutorIOBinding, error) {
	pair := record.ContainerAttempt
	if record.ExecutorBinding == nil || create.ExecutorBinding == nil || !reflect.DeepEqual(record.ExecutorBinding, create.ExecutorBinding) || record.CreateBinding == nil ||
		create.Operation.ID != record.CreateBinding.CreateOperationID || create.Operation.Type != operation.TypeCreate || create.Operation.Target != (operation.Target{Kind: operation.TargetContainer, ID: string(pair.Container.ID)}) {
		return nil, errors.New("Executor I/O lost its exact persisted create admission")
	}
	if err := record.ExecutorBinding.ValidateFor(pair.Container.Spec.ImageDigest, pair.Container.Spec.Process); err != nil {
		return nil, err
	}
	if _, err := imageIOPrefixLength(pair, receipts); err != nil {
		return nil, err
	}
	if len(receipts) != len(create.Receipts) {
		return nil, errors.New("Executor I/O source set differs from original create")
	}
	for index, receipt := range receipts {
		actual, err := ownership.OriginalReceiptDigest(receipt)
		if err != nil {
			return nil, err
		}
		wanted, err := ownership.OriginalReceiptDigest(create.Receipts[index])
		if err != nil || actual != wanted {
			return nil, errors.Join(errors.New("Executor I/O changed an original source receipt"), err)
		}
	}
	init := receipts[3]
	return &provider.ExecutorIOBinding{Reference: provider.ExecutorActorReference{SchemaVersion: 1, Incarnation: init.Attributes["actor_incarnation"], Owner: init.Owner,
		SandboxID: pair.Container.SandboxID, AttemptID: pair.Attempt.ID, BirthSHA256: init.Attributes["actor_birth_sha256"]}, Binding: *record.ExecutorBinding, Pin: receipts[6].Clone(), Bundle: receipts[9].Clone()}, nil
}

// ioCgroupOwnerFor keeps original-cgroup observation/removal with the actor that
// owns its retained clone/group FDs. The old provider remains unchanged for legacy
// Attempts and cannot synthesize absence for a lost Executor actor.
func (engine *Engine) ioCgroupOwnerFor(ctx context.Context, receipt ownership.Receipt) (provider.IOCgroupOwner, error) {
	actor, owned, err := engine.executorRuntimeForReceipt(ctx, receipt)
	if err != nil {
		return nil, err
	}
	if owned {
		owner, ok := actor.(provider.IOCgroupOwner)
		if !ok {
			return nil, errors.New("Executor original I/O cgroup owner unavailable")
		}
		return owner, nil
	}
	owner, ok := engine.providers.IO.(provider.IOCgroupOwner)
	if !ok {
		return nil, errors.New("original I/O cgroup owner unavailable")
	}
	return owner, nil
}
