//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
)

// TestReserveFreshRejectsExistingOriginal preserves Reserve idempotence but
// refuses retroactive fresh birth for both identical and changed intent.
func TestReserveFreshRejectsExistingOriginal(t *testing.T) {
	f := newManagerFixture(t)
	manager := f.initialize()
	intent := f.intent("fresh", AttemptUpperWork)
	original, originalErr := manager.ObserveOriginal(context.Background())
	if originalErr != nil {
		t.Fatal(originalErr)
	}
	reservation, err := manager.Reserve(context.Background(), intent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ReserveFresh(context.Background(), intent, original); !errors.Is(err, ErrConflict) {
		t.Fatal("existing reservation acquired fresh authority", err)
	}
	changed := intent
	changed.Policy.Inodes++
	if _, err := manager.ReserveFresh(context.Background(), changed, original); err == nil {
		t.Fatal("changed original acquired authority")
	}
	if got, err := manager.Reserve(context.Background(), intent); err != nil || got != reservation {
		t.Fatal("legacy Reserve changed", got, err)
	}
	if len(manager.journal.Allocations) != 1 || f.countKernel(0x80000702) != 0 || f.countKernel(0x80000802) != 0 {
		t.Fatal("fresh rejection allocated or touched quota")
	}
}

// TestReserveFreshConcurrentOriginalHasOneWinner checks the atomic Manager
// lock boundary rather than a racy caller-side inventory precheck.
func TestReserveFreshConcurrentOriginalHasOneWinner(t *testing.T) {
	f := newManagerFixture(t)
	manager := f.initialize()
	intent := f.intent("race", AttemptUpperWork)
	original, originalErr := manager.ObserveOriginal(context.Background())
	if originalErr != nil {
		t.Fatal(originalErr)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for i := 0; i < 2; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			_, err := manager.ReserveFresh(context.Background(), intent, original)
			results <- err
		}()
	}
	close(start)
	workers.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
	}
	if wins != 1 || len(manager.journal.Allocations) != 1 {
		t.Fatal("fresh race admitted multiple births", wins)
	}
}

// TestReserveFreshPersistenceResponseLossCannotBeRecaptured retains the actual
// failed write/close prefix; reopening never makes its operation fresh again.
func TestReserveFreshPersistenceResponseLossCannotBeRecaptured(t *testing.T) {
	f := newManagerFixture(t)
	manager := f.initialize()
	intent := f.intent("lost", AttemptUpperWork)
	original, originalErr := manager.ObserveOriginal(context.Background())
	if originalErr != nil {
		t.Fatal(originalErr)
	}
	originalClose := manager.files.close
	manager.files.close = func(file *os.File) error {
		err := originalClose(file)
		if file.Name() == nextJournalName {
			return errors.Join(err, errors.New("injected writer close response loss"))
		}
		return err
	}
	if _, err := manager.ReserveFresh(context.Background(), intent, original); err == nil {
		t.Fatal("uncertain writer admitted fresh authority")
	}
	manager.files.close = originalClose
	if _, err := manager.ReserveFresh(context.Background(), intent, original); err == nil {
		t.Fatal("uncertain manager recaptured authority")
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	f.manager = nil
	reopened, err := f.open(false)
	if err == nil {
		if _, err := reopened.ReserveFresh(context.Background(), intent, original); err == nil {
			t.Fatal("reopened uncertain original became fresh")
		}
	}
}

// TestReserveFreshRequiresObservedManagerOriginal rejects a rebind between
// caller birth observation and the locked append, before consuming an ID.
func TestReserveFreshRequiresObservedManagerOriginal(t *testing.T) {
	for _, field := range []string{"config", "root", "epoch"} {
		t.Run(field, func(t *testing.T) {
			f := newManagerFixture(t)
			manager := f.initialize()
			intent := f.intent("binding", AttemptUpperWork)
			original, err := manager.ObserveOriginal(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			switch field {
			case "config":
				original.Config.LastProjectID++
			case "root":
				original.Root.Generation++
			case "epoch":
				original.Epoch.UniqueMountID++
			}
			if _, err := manager.ReserveFresh(context.Background(), intent, original); !errors.Is(err, ErrConflict) {
				t.Fatal("substituted manager accepted", err)
			}
			if len(manager.journal.Allocations) != 0 {
				t.Fatal("binding rejection allocated")
			}
		})
	}
}

// TestRetireReservedRejectsStateAdvanceBeforeEffects deterministically advances
// after the provider's reserved observation, then checks the atomic predecessor
// gate made no project GET/SET or journal change. General Retire is unchanged.
func TestRetireReservedRejectsStateAdvanceBeforeEffects(t *testing.T) {
	f, manager, reservation, proof := retirementTestFixture(t, AllocationReserved, AttemptUpperWork)
	observed, err := manager.InspectAllocation(context.Background(), reservation)
	if err != nil || observed.State != AllocationReserved {
		t.Fatal(err)
	}
	if _, err := manager.PrepareLimits(context.Background(), reservation); err != nil {
		t.Fatal(err)
	}
	gets, sets, checksum := f.countKernel(0x80000702), f.countKernel(0x80000802), manager.journal.Checksum
	if _, err := manager.RetireReserved(context.Background(), reservation, proof); !errors.Is(err, ErrConflict) {
		t.Fatal("progressed reservation retired", err)
	}
	if gets != f.countKernel(0x80000702) || sets != f.countKernel(0x80000802) || checksum != manager.journal.Checksum {
		t.Fatal("rejected reserved predecessor had effects")
	}
	if _, err := manager.Retire(context.Background(), reservation, proof); err != nil {
		t.Fatal("legacy retirement changed", err)
	}
}

// TestRetireReservedConsumesOnlyOriginalReservedState retains the real retiring
// and retired tombstone while refusing a second narrow cancellation attempt.
func TestRetireReservedConsumesOnlyOriginalReservedState(t *testing.T) {
	f, manager, reservation, proof := retirementTestFixture(t, AllocationReserved, AttemptUpperWork)
	if _, err := manager.RetireReserved(context.Background(), reservation, proof); err != nil {
		t.Fatal(err)
	}
	gets, sets, checksum := f.countKernel(0x80000702), f.countKernel(0x80000802), manager.journal.Checksum
	if _, err := manager.RetireReserved(context.Background(), reservation, proof); !errors.Is(err, ErrConflict) {
		t.Fatal("narrow retirement replayed", err)
	}
	if gets != f.countKernel(0x80000702) || sets != f.countKernel(0x80000802) || checksum != manager.journal.Checksum {
		t.Fatal("replay touched project or journal")
	}
}

// TestInspectAllocationReturnsTemporaryRootCloseUncertainty proves the actual
// Manager interface can return an unclassified read error after closing a root
// observation FD and later read successfully. The caller must retain uncertainty
// itself rather than infer a safe retry from the unchanged reserved allocation.
func TestInspectAllocationReturnsTemporaryRootCloseUncertainty(t *testing.T) {
	f := newManagerFixture(t)
	manager := f.initialize()
	reservation, err := manager.Reserve(context.Background(), f.intent("inspect-close", AttemptUpperWork))
	if err != nil {
		t.Fatal(err)
	}
	originalClose := manager.files.close
	t.Cleanup(func() { manager.files.close = originalClose })
	unknown := errors.New("temporary original root Close response lost")
	injected := false
	manager.files.close = func(file *os.File) error {
		target := !injected && file.Name() == f.path && file.Fd() != manager.root.Fd()
		err := originalClose(file)
		if target {
			injected = true
			return errors.Join(err, unknown)
		}
		return err
	}
	checksum := manager.journal.Checksum
	if value, err := manager.InspectAllocation(context.Background(), reservation); !errors.Is(err, unknown) || !injected || value != (Allocation{}) {
		t.Fatal("real Inspect hid temporary Close uncertainty", value, err)
	}
	if manager.journal.Checksum != checksum {
		t.Fatal("read error changed durable allocation")
	}
	value, err := manager.InspectAllocation(context.Background(), reservation)
	if err != nil || value.State != AllocationReserved || manager.journal.Checksum != checksum {
		t.Fatal("fixture did not expose the dependency retry contract", value, err)
	}
}
