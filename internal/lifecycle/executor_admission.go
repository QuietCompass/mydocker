package lifecycle

import (
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// reserveExecutorCreate joins engine-approved launch intent to the current
// original Sandbox inside the create transaction. It performs no host action;
// rollback of this transaction also removes a newly staged reservation.
func (c *Coordinator) reserveExecutorCreate(tx state.Tx, request ContainerCreateRequest, sandbox state.SandboxRecord) (*domain.ExecutorBinding, error) {
	if request.Process.Executor == nil {
		if request.ExecutorBinding != nil {
			return nil, fmt.Errorf("Executor binding without selector: %w", state.ErrInvalidRecord)
		}
		return nil, nil
	}
	if c.profile != state.HostProfileLinuxM2 || request.ExecutorBinding == nil || request.RootFS != "" {
		return nil, domain.NewError(domain.CodeFailedPrecondition, "process.executor", "requires resolved Linux image-backed admission")
	}
	binding := request.ExecutorBinding.Clone()
	if err := binding.ValidateFor(request.ImageDigest, request.Process); err != nil {
		return nil, err
	}
	owner, err := state.ExecutorSandboxOwner(sandbox)
	if err != nil {
		return nil, err
	}
	lease, err := state.NewExecutorIdentityLease(owner, binding.UID, binding.GID)
	if err != nil {
		return nil, err
	}
	if lease.ID != binding.IdentityLeaseID {
		return nil, fmt.Errorf("Executor admission belongs to another Sandbox incarnation: %w", state.ErrInvalidRecord)
	}
	if err := tx.ReserveExecutorIdentityLease(lease); err != nil {
		return nil, err
	}
	return binding, nil
}

// putNewExecutorCreateOperation publishes the immutable binding with the first
// operation revision; it never patches an already persisted unbound operation.
// Legacy nil admission retains the same operation bytes and host profile.
func (c *Coordinator) putNewExecutorCreateOperation(tx state.Tx, binding operation.Binding, executor *domain.ExecutorBinding) (state.OperationRecord, error) {
	record, err := state.NewOperationRecordForProfile(newActiveOperation(binding, nil), c.profile)
	if err != nil {
		return state.OperationRecord{}, err
	}
	record.ExecutorBinding = executor.Clone()
	return tx.PutOperation(record, 0)
}
