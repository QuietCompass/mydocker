//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// quotaObservationGuard supplies a read-only ledger fence and exact reservation
// lookup. Its finish fence completes configuration reads before final original
// directory checks; only controls, native root-path checks and cancellation
// may follow those checks.
// The directory readers cannot turn pending inventory into active authority;
// their caller retains the appropriate manager or discovery mutex throughout.
type quotaObservationGuard struct {
	check      func(context.Context) error
	finish     func(context.Context, func() error) error
	allocation func(Reservation) (Allocation, error)
}

// observationGuard keeps the active Manager's check/find authority and adds a
// final control-only fence for these four observations. General mutation paths
// retain their existing m.check behavior. This guard must not escape m.mu.
func (m *Manager) observationGuard() quotaObservationGuard {
	return quotaObservationGuard{
		check: m.check,
		finish: func(ctx context.Context, finalDirectories func() error) error {
			if err := m.check(ctx); err != nil {
				return err
			}
			// A configuration GET may reveal a named-root replacement after
			// the earlier root read. No configuration GET may follow this
			// root/graph fence or conceal a change to already observed leaves.
			if err := m.verifyRoot(ctx); err != nil {
				return err
			}
			if finalDirectories != nil {
				if err := finalDirectories(); err != nil {
					return err
				}
			}
			return m.verifyObservationControls(ctx)
		},
		allocation: func(reservation Reservation) (Allocation, error) {
			index, err := m.find(reservation)
			if err != nil {
				return Allocation{}, err
			}
			return m.journal.Allocations[index], nil
		},
	}
}

// verifyObservationControls rechecks the active original owner, complete head
// binding/checksum and absent next after the last directory reads, without a
// configuration GET, sync or promotion. Only the four read-only observers use
// this fence, including its final native root-path check; it does not grant
// preparation rights or repair any changed ledger.
func (m *Manager) verifyObservationControls(ctx context.Context) error {
	if m.poisoned {
		return ErrReopenRequired
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.verifyOwnerMarker(false); err != nil {
		return err
	}
	head, err := readJournal(m.root, journalName, m.files, false)
	if err != nil {
		return err
	}
	if err := m.verifyJournalBinding(head); err != nil {
		return err
	}
	if head.Checksum != m.journal.Checksum {
		return fmt.Errorf("%w: journal changed outside this manager", ErrUnknown)
	}
	var pending unix.Stat_t
	if err := unix.Fstatat(int(m.root.Fd()), nextJournalName, &pending, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%w: unexpected quota successor or failed lookup: %v", ErrUnknown, err)
	}
	return m.verifyObservationRootPath(ctx)
}
