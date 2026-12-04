//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/storagequota"
)

var _ QuotaManager = (*storagequota.Manager)(nil)

// quotaCreatorFixture combines the real snapshot filesystem protocol with an
// injected quota/identity boundary; it never executes native quota or mounts.
type quotaCreatorFixture struct {
	snapshotter *FileSnapshotter
	request     QuotaRequest
	manager     *quotaCreatorManager
}

// quotaCreatorManager tracks actual temporary-directory inodes while modeling
// only allocator states and project labels. Effects and observations are counted
// independently, and hooks allow deterministic response-loss and drift faults.
type quotaCreatorManager struct {
	reservation storagequota.Reservation
	allocation  storagequota.Allocation
	projects    map[uint64]uint32
	flags       map[uint64]uint32
	limitsCalls int
	labelCalls  int
	observe     func(string)
	prepare     func(storagequota.DirectoryBinding) error
}

// newQuotaCreatorFixture starts with no creation control or data directories;
// every retained birth/checkpoint in tests must be written by PrepareQuota.
func newQuotaCreatorFixture(t *testing.T) *quotaCreatorFixture {
	t.Helper()
	s, control := quotaControlFixture(t, 0, false)
	if err := os.Remove(filepath.Join(control.Directory, "intent.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(control.Directory); err != nil {
		t.Fatal(err)
	}
	r := *control.Intent.Quota
	m := &quotaCreatorManager{reservation: r, allocation: storagequota.Allocation{ProjectID: r.ProjectID, Intent: r.Intent, State: storagequota.AllocationReserved}, projects: map[uint64]uint32{}, flags: map[uint64]uint32{}}
	s, err := NewFileSnapshotterWithQuota(filepath.Dir(s.intentRoot), s.chains, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return &quotaCreatorFixture{snapshotter: s, request: QuotaRequest{Key: control.Intent.SnapshotKey, ParentChainID: control.Intent.ParentChainID, AttemptID: control.Intent.AttemptID, Reservation: r}, manager: m}
}

// observation models a validated allocator lookup without quota usage or writes;
// the optional hook runs after initial cancellation checking to expose late races.
func (manager *quotaCreatorManager) observation(ctx context.Context, reservation storagequota.Reservation, kind string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if reservation != manager.reservation {
		return ErrConflict
	}
	if manager.observe != nil {
		manager.observe(kind)
	}
	return nil
}

// InspectAllocation returns the original fixture's value record without effects.
func (manager *quotaCreatorManager) InspectAllocation(ctx context.Context, reservation storagequota.Reservation) (storagequota.Allocation, error) {
	if err := manager.observation(ctx, reservation, "allocation"); err != nil {
		return storagequota.Allocation{}, err
	}
	return manager.allocation, nil
}

// facts reads only ordinary stat and injects the explicit ext4/project fields;
// mode, owner and inode drift still come from the real temporary filesystem.
func (manager *quotaCreatorManager) facts(file *os.File) (storagequota.FreshDirectoryFacts, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return storagequota.FreshDirectoryFacts{}, err
	}
	return storagequota.FreshDirectoryFacts{FilesystemUUID: manager.reservation.Root.FilesystemUUID,
		Identity: storagequota.DirectoryIdentity{Inode: stat.Ino, Generation: 0}, Device: uint64(stat.Dev), MountID: manager.reservation.Epoch.MountID,
		UID: stat.Uid, GID: stat.Gid, Mode: stat.Mode, ProjectID: manager.projects[stat.Ino], Flags: manager.flags[stat.Ino]}, nil
}

// ReadFreshPrefix observes real born inodes while rejecting already labeled or
// consumed allocations. The production creator owns original-record comparison.
func (manager *quotaCreatorManager) ReadFreshPrefix(ctx context.Context, reservation storagequota.Reservation, parent *os.File, leaves []*os.File) (storagequota.FreshDirectoryPrefixObservation, error) {
	if err := manager.observation(ctx, reservation, "fresh"); err != nil {
		return storagequota.FreshDirectoryPrefixObservation{}, err
	}
	if manager.allocation.State != storagequota.AllocationReserved && manager.allocation.State != storagequota.AllocationLimitsPrepared {
		return storagequota.FreshDirectoryPrefixObservation{}, ErrConflict
	}
	result := storagequota.FreshDirectoryPrefixObservation{Reservation: reservation, LeafCount: uint32(len(leaves))}
	var err error
	result.Parent, err = manager.facts(parent)
	if err != nil {
		return storagequota.FreshDirectoryPrefixObservation{}, err
	}
	for i, leaf := range leaves {
		result.Leaves[i], err = manager.facts(leaf)
		if err != nil || result.Leaves[i].ProjectID != 0 {
			return storagequota.FreshDirectoryPrefixObservation{}, errors.Join(ErrConflict, err)
		}
	}
	return result, nil
}

// InspectControlParent compares complete original parent facts without quota I/O.
func (manager *quotaCreatorManager) InspectControlParent(ctx context.Context, reservation storagequota.Reservation, original storagequota.FreshDirectoryFacts, parent *os.File) error {
	if err := manager.observation(ctx, reservation, "parent"); err != nil {
		return err
	}
	actual, err := manager.facts(parent)
	if err != nil || actual != original {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// PrepareLimits models original limit preparation without resetting prior labels.
func (manager *quotaCreatorManager) PrepareLimits(ctx context.Context, reservation storagequota.Reservation) (storagequota.LimitObservation, error) {
	if err := manager.observation(ctx, reservation, "limits"); err != nil {
		return storagequota.LimitObservation{}, err
	}
	manager.limitsCalls++
	if manager.allocation.State == storagequota.AllocationReserved {
		manager.allocation.State = storagequota.AllocationLimitsPrepared
	}
	return storagequota.LimitObservation{Reservation: reservation}, nil
}

// PrepareDirectories records the exact original graph before labeling the two
// actual fixture inodes; hooks inspect birth ordering or inject partial response loss.
func (manager *quotaCreatorManager) PrepareDirectories(ctx context.Context, reservation storagequota.Reservation, binding storagequota.DirectoryBinding, parent *os.File, leaves []*os.File) (storagequota.DirectoryAuthority, error) {
	if err := manager.observation(ctx, reservation, "prepare"); err != nil {
		return storagequota.DirectoryAuthority{}, err
	}
	if err := binding.ValidateFor(reservation); err != nil {
		return storagequota.DirectoryAuthority{}, err
	}
	if manager.prepare != nil {
		if err := manager.prepare(binding); err != nil {
			return storagequota.DirectoryAuthority{}, err
		}
	}
	if manager.allocation.State == storagequota.AllocationLimitsPrepared {
		manager.allocation.Directories = binding
		manager.allocation.State = storagequota.AllocationDirectoriesBound
	}
	if manager.allocation.Directories != binding {
		return storagequota.DirectoryAuthority{}, ErrConflict
	}
	for _, leaf := range leaves {
		facts, err := manager.facts(leaf)
		if err != nil {
			return storagequota.DirectoryAuthority{}, err
		}
		if manager.projects[facts.Identity.Inode] == 0 {
			manager.labelCalls++
			manager.projects[facts.Identity.Inode] = reservation.ProjectID
			manager.flags[facts.Identity.Inode] |= 0x200
		}
	}
	manager.allocation.State = storagequota.AllocationDirectoriesPrepared
	return storagequota.DirectoryAuthority{SchemaVersion: 1, Reservation: reservation, Binding: binding}, nil
}

// InspectDirectoryPreparation checks original inodes and exact required labels
// while allowing the same legal bound-stage partial progress as the real manager.
func (manager *quotaCreatorManager) InspectDirectoryPreparation(ctx context.Context, reservation storagequota.Reservation, binding storagequota.DirectoryBinding, parent *os.File, leaves []*os.File) (storagequota.AllocationState, error) {
	if err := manager.observation(ctx, reservation, "directories"); err != nil {
		return "", err
	}
	if manager.allocation.Directories != binding || len(leaves) != 2 {
		return "", ErrConflict
	}
	for index, leaf := range leaves {
		facts, err := manager.facts(leaf)
		if err != nil || facts.Identity != binding.Leaves[index].Identity {
			return "", errors.Join(ErrCorrupt, err)
		}
		prepared := facts.ProjectID == reservation.ProjectID && facts.Flags == binding.Leaves[index].InitialFlags|0x200
		initial := facts.ProjectID == 0 && facts.Flags == binding.Leaves[index].InitialFlags
		if !prepared && (manager.allocation.State == storagequota.AllocationDirectoriesPrepared || !initial) {
			return "", ErrCorrupt
		}
	}
	return manager.allocation.State, nil
}

// TestQuotaCreatorPreservesOriginalBirthsAndNeverPublishes verifies real mkdir,
// immutable records before labeling, exact retries and all generic API fences.
func TestQuotaCreatorPreservesOriginalBirthsAndNeverPublishes(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	f.manager.prepare = func(binding storagequota.DirectoryBinding) error {
		control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
		if err != nil {
			return err
		}
		original, err := quotaDirectoryBinding(control)
		if err != nil || original != binding {
			t.Fatal("labels were requested before all original birth records")
		}
		return nil
	}
	first, err := f.snapshotter.PrepareQuota(context.Background(), f.request)
	if err != nil {
		t.Fatal(err)
	}
	if first.Authority.Reservation != f.request.Reservation || f.manager.labelCalls != 2 {
		t.Fatal("preparation lost original allocation or label count")
	}
	replay, err := f.snapshotter.PrepareQuota(context.Background(), f.request)
	if err != nil || first != replay || f.manager.labelCalls != 2 {
		t.Fatalf("exact replay changed original quota preparation: %v", err)
	}
	limits := f.manager.limitsCalls
	observed, err := f.snapshotter.InspectQuota(context.Background(), f.request)
	if err != nil || observed != first || f.manager.limitsCalls != limits || f.manager.labelCalls != 2 {
		t.Fatalf("read-only inspection changed preparation: %v", err)
	}
	if _, err := f.snapshotter.Get(context.Background(), f.request.Key); !errors.Is(err, ErrPending) {
		t.Fatalf("quota stage became ordinary Snapshot: %v", err)
	}
	if _, err := f.snapshotter.Mounts(context.Background(), f.request.Key); !errors.Is(err, ErrPending) {
		t.Fatalf("quota stage became mountable: %v", err)
	}
	if _, err := f.snapshotter.Prepare(context.Background(), f.request.Key, f.request.ParentChainID, f.request.AttemptID); !errors.Is(err, ErrConflict) {
		t.Fatalf("generic Prepare upgraded quota stage: %v", err)
	}
	if err := f.snapshotter.Cancel(context.Background(), f.request.Key, f.request.ParentChainID, f.request.AttemptID, MountStateAbsent); !errors.Is(err, ErrConflict) {
		t.Fatalf("generic Cancel claimed quota cleanup: %v", err)
	}
	if err := f.snapshotter.Remove(context.Background(), f.request.Key, MountStateAbsent); !errors.Is(err, ErrConflict) {
		t.Fatalf("generic Remove claimed quota cleanup: %v", err)
	}
	report, err := f.snapshotter.Recover(context.Background())
	if err != nil || report.RemovedStaging != 0 || report.VerifiedSnapshots != 0 {
		t.Fatalf("recovery published/deleted known quota staging: %+v %v", report, err)
	}
}

// TestQuotaCreatorLostRecordResponseKeepsOriginalInodes checks each durable
// record response-loss boundary reopens with the same reservation and born graph.
func TestQuotaCreatorLostRecordResponseKeepsOriginalInodes(t *testing.T) {
	for _, name := range []string{"intent.json", "parent.json", "upper.json", "work.json", "quota-prepared.json"} {
		t.Run(name, func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			failed := false
			f.snapshotter.stableWriteFn = func(path string, value any) error {
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if filepath.Base(path) == name && !failed {
					failed = true
					return errors.New("lost durable quota record response")
				}
				return nil
			}
			result, err := f.snapshotter.PrepareQuota(context.Background(), f.request)
			if err == nil || !failed || result != (QuotaPreparation{}) {
				t.Fatalf("expected zero result at response loss: %v", err)
			}
			before, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.snapshotter.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewFileSnapshotterWithQuota(filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains, f.manager)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := reopened.Close(); err != nil {
					t.Error(err)
				}
			})
			if _, err := reopened.PrepareQuota(context.Background(), f.request); err != nil {
				t.Fatal(err)
			}
			after, err := reopened.readStableControl(context.Background(), f.request.Key)
			if err != nil || !reflect.DeepEqual(before.Intent, after.Intent) {
				t.Fatalf("reopen replaced original intent: %v", err)
			}
			for i, fresh := range before.Quota.Fresh {
				if fresh != nil && !reflect.DeepEqual(fresh, after.Quota.Fresh[i]) {
					t.Fatal("reopen replaced a recorded birth")
				}
			}
		})
	}
}

// TestQuotaCreatorMissingBirthNeverAdoptsExistingDirectory verifies each real
// mkdir-to-record gap rejects retries and read-only recovery without new effects.
func TestQuotaCreatorMissingBirthNeverAdoptsExistingDirectory(t *testing.T) {
	for _, name := range []string{"parent.json", "upper.json", "work.json"} {
		t.Run(name, func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			f.snapshotter.stableWriteFn = func(path string, value any) error {
				if filepath.Base(path) == name {
					return errors.New("missing original birth")
				}
				return writeExclusiveJSON(path, value)
			}
			if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err == nil {
				t.Fatal("missing birth succeeded")
			}
			f.snapshotter.stableWriteFn = nil
			if result, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err == nil || result != (QuotaPreparation{}) {
				t.Fatal("existing inode was adopted without a birth")
			}
			if _, err := f.snapshotter.Discover(context.Background()); err == nil {
				t.Fatal("discovery accepted missing birth")
			}
			if f.manager.labelCalls != 0 {
				t.Fatal("unrecorded graph acquired project labels")
			}
		})
	}
}

// TestQuotaCreatorRejectsChangedIntentLabelsAndMissingManager preserves failed
// quota originals, refusing wrong requests or a reopen that omits the allocator.
func TestQuotaCreatorRejectsChangedIntentLabelsAndMissingManager(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
		t.Fatal(err)
	}
	changed := f.request
	changed.Reservation.Intent.RequestFingerprint.SHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := f.snapshotter.PrepareQuota(context.Background(), changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("another original request reused quota stage: %v", err)
	}
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	delete(f.manager.projects, control.Quota.Fresh[1].Directory.Identity.Inode)
	if _, err := f.snapshotter.InspectQuota(context.Background(), f.request); err == nil {
		t.Fatal("lost prepared label was accepted")
	}
	without, err := NewFileSnapshotter(filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains)
	if without != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("generic constructor entered a live quota root: %v", err)
	}
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	without, err = NewFileSnapshotter(filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := without.Discover(context.Background()); err == nil {
		t.Fatal("quota recovery ignored the missing manager")
	}
}
