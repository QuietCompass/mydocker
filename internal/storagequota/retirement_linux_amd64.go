//go:build linux && amd64

package storagequota

import (
	"context"
	"fmt"
)

// Retire consumes an exact reservation after the creator has durably validated
// its cleanup proof and released all directory/lease/open-FD users. It retains a
// retiring checkpoint before clearing any limits, refuses charged bytes/inodes,
// and retains a retired tombstone forever. Interrupted retries use the identical
// proof; retired retries only inspect zero and never clear externally reset limits.
// This local protocol does not implement caller cleanup or cross-boot recovery.
func (m *Manager) Retire(ctx context.Context, reservation Reservation, proof RetirementProof) (RetirementAuthority, error) {
	return m.retire(ctx, reservation, proof, false)
}

// RetireReserved serves only a live pre-Snapshot caller. Under the actual manager
// lock it rejects progressed, retiring or retired allocations before GET/SET or
// retirement publication; the general Retire API retains its existing replay.
func (m *Manager) RetireReserved(ctx context.Context, reservation Reservation, proof RetirementProof) (RetirementAuthority, error) {
	return m.retire(ctx, reservation, proof, true)
}

// retire shares the original retirement protocol and checks the narrow caller's
// exact predecessor inside the same critical section as every mutation.
func (m *Manager) retire(ctx context.Context, reservation Reservation, proof RetirementProof, reservedOnly bool) (RetirementAuthority, error) {
	if err := proof.ValidateFor(reservation); err != nil {
		return RetirementAuthority{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return RetirementAuthority{}, err
	}
	index, err := m.find(reservation)
	if err != nil {
		return RetirementAuthority{}, err
	}
	record := m.journal.Allocations[index]
	if reservedOnly && (record.State != AllocationReserved || record.Directories != (DirectoryBinding{}) || record.Retirement != (RetirementCheckpoint{})) {
		return RetirementAuthority{}, ErrConflict
	}
	if proof.Directories != record.Directories {
		return RetirementAuthority{}, fmt.Errorf("%w: cleanup differs from original directory graph", ErrConflict)
	}
	if record.State == AllocationRetiring || record.State == AllocationRetired {
		if proof != record.Retirement.Proof {
			return RetirementAuthority{}, fmt.Errorf("%w: cleanup changed after retirement began", ErrConflict)
		}
	} else {
		if _, ok := allocationPreparationSteps(record.State); !ok {
			return RetirementAuthority{}, fmt.Errorf("%w: unsupported retirement predecessor", ErrUnknown)
		}
		// A cleared prepared quota is not a legitimate replay before durable
		// retiring. Reserved may be empty or retain a pre-checkpoint SET.
		if err := m.inspectRetirementPredecessor(ctx, record); err != nil {
			return RetirementAuthority{}, err
		}
		if err := m.check(ctx); err != nil {
			return RetirementAuthority{}, err
		}
		record.Retirement = RetirementCheckpoint{FromState: record.State, Proof: proof}
		record.State = AllocationRetiring
		if err := m.persistRetirement(ctx, index, record); err != nil {
			return RetirementAuthority{}, err
		}
	}
	if record.State == AllocationRetiring {
		if err := m.abi.clearLimits(ctx, m.root, record.ProjectID, record.Intent.Policy); err != nil {
			return RetirementAuthority{}, err
		}
		if err := m.check(ctx); err != nil {
			return RetirementAuthority{}, err
		}
		record.State = AllocationRetired
		if err := m.persistRetirement(ctx, index, record); err != nil {
			return RetirementAuthority{}, err
		}
	}
	if err := m.inspectRetiredZero(ctx, record); err != nil {
		return RetirementAuthority{}, err
	}
	// Every readback, including retired replay, is fenced by the entire ledger
	// and original root/mount epoch. No partial proof escapes a changed graph.
	if err := m.check(ctx); err != nil {
		return RetirementAuthority{}, err
	}
	return RetirementAuthority{SchemaVersion: 1, Reservation: reservation, Retirement: record.Retirement}, nil
}

// persistRetirement durably commits one linked state transition while preserving
// the original project range, all prior records and the nonreusable next ID.
func (m *Manager) persistRetirement(ctx context.Context, index int, record Allocation) error {
	next := m.journal
	next.Allocations = append([]Allocation{}, m.journal.Allocations...)
	next.Allocations[index] = record
	next.Revision++
	next.ParentChecksum = m.journal.Checksum
	sealed, err := sealJournal(next)
	if err != nil {
		return err
	}
	return m.persist(ctx, sealed)
}

// inspectRetirementPredecessor permits an empty quota only for an original
// reservation whose initial SET might never have occurred. Prepared allocations
// must retain exact original limits until retirement becomes durable.
func (m *Manager) inspectRetirementPredecessor(ctx context.Context, record Allocation) error {
	if record.State != AllocationReserved {
		_, err := m.inspectPreparedLimits(ctx, record)
		return err
	}
	return withQuotaFD(ctx, m.root, func(fd int) error {
		before, err := m.abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		if err := m.abi.syncQuota(fd); err != nil {
			return err
		}
		observed, err := m.abi.readRecord(fd, record.ProjectID)
		if err != nil {
			return err
		}
		limits := Limits{AllocatedBytes: record.Intent.Policy.AllocatedBytes, Inodes: record.Intent.Policy.Inodes}
		if !observed.empty() && !observed.matchesLimits(limits) {
			return fmt.Errorf("%w: reserved quota has foreign limits or usage", ErrUnknown)
		}
		after, err := m.abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		if before != after {
			return fmt.Errorf("%w: quota configuration drifted", ErrUnknown)
		}
		return nil
	})
}

// inspectRetiredZero synchronizes the same held filesystem before requiring
// zero limits, timers and usage. A retired tombstone never authorizes a SET,
// even when externally restored limits happen to equal the original policy.
func (m *Manager) inspectRetiredZero(ctx context.Context, record Allocation) error {
	if record.State != AllocationRetired {
		return fmt.Errorf("%w: zero-only readback requires retired state", ErrUnknown)
	}
	return withQuotaFD(ctx, m.root, func(fd int) error {
		before, err := m.abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		if err := m.abi.syncQuota(fd); err != nil {
			return err
		}
		observed, err := m.abi.readRecord(fd, record.ProjectID)
		if err != nil {
			return err
		}
		if !observed.empty() {
			return fmt.Errorf("%w: retired project limits or usage reappeared", ErrUnknown)
		}
		after, err := m.abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		if before != after {
			return fmt.Errorf("%w: quota configuration drifted", ErrUnknown)
		}
		return nil
	})
}

// InspectRetired verifies the exact already-retired original and rereads zero
// usage and limits. Observation cannot advance any partially completed inverse.
func (m *Manager) InspectRetired(ctx context.Context, authority RetirementAuthority) error {
	if err := authority.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return err
	}
	i, err := m.find(authority.Reservation)
	if err != nil {
		return err
	}
	record := m.journal.Allocations[i]
	if record.State != AllocationRetired || record.Retirement != authority.Retirement {
		return ErrConflict
	}
	if err = m.inspectRetiredZero(ctx, record); err != nil {
		return err
	}
	return m.check(ctx)
}
