package engine

import (
	"errors"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
)

// executorCleanupKinds is the actor's dependency order, not a claim that a
// resource has gone. Init Remove must actually close E/C and runtime projections,
// pivot to its non-quota cleanup root and be solely reaped. Overlay removal then
// consumes borrowed references; Pin removal closes all extra PID/MNT/IO handles
// before normal unpin. Later namespace removals read those durable Close results.
// Only the final original cgroup absence permits releasing its I/O lifetime.
func executorCleanupKinds() []ownership.Kind {
	return []ownership.Kind{ownership.KindInitProcess, ownership.KindRootfsMount, ownership.KindBundle,
		ownership.KindOverlayMount, ownership.KindMountNamespacePin, ownership.KindMountNamespace,
		ownership.KindPIDNamespace, ownership.KindSnapshot, ownership.KindStreams,
		ownership.KindStartGate, ownership.KindAttemptCgroup, ownership.KindIOAdmission}
}

// executorRollbackOrder projects existing immutable inverse records onto actual
// actor dependencies. It never adds inverses or marks an unobserved effect gone.
func executorRollbackOrder(records []rollback.Record) ([]int, error) {
	byKind := make(map[ownership.Kind]int, len(records))
	for index, record := range records {
		receipt, _, err := ownership.ReceiptFromDescriptor(record.Descriptor.Clone())
		if err != nil {
			return nil, err
		}
		if _, duplicate := byKind[receipt.Kind]; duplicate {
			return nil, errors.New("Executor rollback has duplicate resource kind")
		}
		byKind[receipt.Kind] = index
	}
	order := make([]int, 0, len(records))
	for _, kind := range executorCleanupKinds() {
		if index, exists := byKind[kind]; exists {
			order = append(order, index)
			delete(byKind, kind)
		}
	}
	if len(byKind) != 0 {
		return nil, errors.New("Executor rollback contains unsupported resource kind")
	}
	return order, nil
}
