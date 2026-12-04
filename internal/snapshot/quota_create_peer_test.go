//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"mydocker/internal/storagequota"
)

// quotaCreatePeerManager supplies only the pre-birth quota observations reached
// by these faults. Embedded methods must remain unused; no native manager exists.
type quotaCreatePeerManager struct {
	QuotaManager
	reservation storagequota.Reservation
	inspections int
	limitsSeen  bool
	cancel      context.CancelFunc
	limitsError error
}

// InspectAllocation models cancellation at the last allocation read immediately
// before the creator's first data mkdir while returning an original observation.
func (manager *quotaCreatePeerManager) InspectAllocation(context.Context, storagequota.Reservation) (storagequota.Allocation, error) {
	manager.inspections++
	if manager.limitsSeen && manager.cancel != nil {
		manager.cancel()
	}
	return storagequota.Allocation{ProjectID: manager.reservation.ProjectID, Intent: manager.reservation.Intent, State: storagequota.AllocationLimitsPrepared}, nil
}

// PrepareLimits marks a bounded pre-birth fault without applying any real quota;
// a reached call with lost creator originals is itself observable in the test.
func (manager *quotaCreatePeerManager) PrepareLimits(context.Context, storagequota.Reservation) (storagequota.LimitObservation, error) {
	manager.limitsSeen = true
	return storagequota.LimitObservation{Reservation: manager.reservation}, manager.limitsError
}

// ReadFreshPrefix returns the already canceled context before any evidence;
// this exposes whether the caller created an unrecorded inode first.
func (manager *quotaCreatePeerManager) ReadFreshPrefix(ctx context.Context, _ storagequota.Reservation, _ *os.File, _ []*os.File) (storagequota.FreshDirectoryPrefixObservation, error) {
	if err := ctx.Err(); err != nil {
		return storagequota.FreshDirectoryPrefixObservation{}, err
	}
	return storagequota.FreshDirectoryPrefixObservation{}, errors.New("peer fixture must stop before fresh sampling")
}

// TestQuotaCreatePeerCanceledFinalObservationDoesNotMkdir cancels during the
// final no-stage inspection and requires PrepareQuota to preserve known absence
// rather than leaving a new directory with no durable birth original.
func TestQuotaCreatePeerCanceledFinalObservationDoesNotMkdir(t *testing.T) {
	s, control := quotaControlFixture(t, 0, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := NewFileSnapshotterWithQuota(filepath.Dir(s.intentRoot), s.chains, &quotaCreatePeerManager{reservation: *control.Intent.Quota, cancel: cancel})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	request := QuotaRequest{Key: control.Intent.SnapshotKey, ParentChainID: control.Intent.ParentChainID,
		AttemptID: control.Intent.AttemptID, Reservation: *control.Intent.Quota}
	if _, err := s.PrepareQuota(ctx, request); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation was not returned: %v", err)
	}
	stage, _ := s.stablePaths(control)
	if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled creator made a directory without birth evidence: %v", err)
	}
}

// TestQuotaCreatePeerLostControlCannotSelectAnotherStage preserves the original
// stage after loss of its entire external control and retries the same request;
// no new intent may replace the original staging choice or reach quota mutation.
func TestQuotaCreatePeerLostControlCannotSelectAnotherStage(t *testing.T) {
	s, control := quotaControlFixture(t, 0, false)
	stage, _ := s.stablePaths(control)
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(control.Directory, filepath.Join(t.TempDir(), "original-control")); err != nil {
		t.Fatal(err)
	}
	boundary := errors.New("peer stop after replacement intent before quota effect")
	s, err := NewFileSnapshotterWithQuota(filepath.Dir(s.intentRoot), s.chains, &quotaCreatePeerManager{reservation: *control.Intent.Quota, limitsError: boundary})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	request := QuotaRequest{Key: control.Intent.SnapshotKey, ParentChainID: control.Intent.ParentChainID,
		AttemptID: control.Intent.AttemptID, Reservation: *control.Intent.Quota}
	_, err = s.PrepareQuota(context.Background(), request)
	if err == nil || errors.Is(err, boundary) {
		t.Errorf("lost original control reached fresh preparation: %v", err)
	}
	if _, err := os.Lstat(control.Directory); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("creator replaced a lost immutable intent while its stage remained: %v", err)
	}
	if _, err := os.Lstat(stage); err != nil {
		t.Fatalf("original stage was not retained: %v", err)
	}
}

// TestQuotaCreatePeerLostOriginalBeforeLabelsHasNoLabelEffects changes the
// retained intent during the final live graph observation, after earlier whole
// control validation; quota labels require the still-present original evidence.
func TestQuotaCreatePeerLostOriginalBeforeLabelsHasNoLabelEffects(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	stop := errors.New("peer pause before first label")
	f.manager.prepare = func(storagequota.DirectoryBinding) error { return stop }
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); !errors.Is(err, stop) {
		t.Fatalf("could not retain original unlabeled graph: %v", err)
	}
	f.manager.prepare = nil
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	armed, parents, changed := false, 0, false
	intentPath := filepath.Join(control.Directory, "intent.json")
	foreign := []byte("lost original creation intent\n")
	f.manager.observe = func(kind string) {
		if kind == "limits" {
			armed = true
		}
		if !armed || kind != "parent" || changed {
			return
		}
		parents++
		if parents == 2 {
			if err := os.WriteFile(intentPath, foreign, 0o600); err != nil {
				t.Fatal(err)
			}
			changed = true
		}
	}
	_, err = f.snapshotter.PrepareQuota(context.Background(), f.request)
	if err == nil || !changed {
		t.Fatalf("lost-original fault was not observed: changed=%v err=%v", changed, err)
	}
	if f.manager.labelCalls != 0 {
		t.Fatalf("creator labeled %d inodes after original creation intent disappeared", f.manager.labelCalls)
	}
	if actual, err := os.ReadFile(intentPath); err != nil || string(actual) != string(foreign) {
		t.Fatalf("lost original bytes were rewritten: %q %v", actual, err)
	}
}

// TestQuotaCreatePeerReservationCannotAcquireSecondKey keeps the first original
// birth graph before quota binding and tries the same reservation under another
// key; one original allocation must never be redirected into a second incarnation.
func TestQuotaCreatePeerReservationCannotAcquireSecondKey(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	stop := errors.New("peer pause original graph before binding")
	f.manager.prepare = func(storagequota.DirectoryBinding) error { return stop }
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); !errors.Is(err, stop) {
		t.Fatalf("could not preserve original unbound incarnation: %v", err)
	}
	f.manager.prepare = nil
	other := f.request
	other.Key += "-another-key"
	if _, err := f.snapshotter.PrepareQuota(context.Background(), other); err == nil {
		t.Error("same original reservation acquired a second snapshot key")
	}
	if f.manager.labelCalls != 0 {
		t.Fatalf("second key labeled %d inodes using the first incarnation's reservation", f.manager.labelCalls)
	}
	otherControl := filepath.Join(f.snapshotter.intentRoot, snapshotDirectoryName(other.Key))
	if _, err := os.Lstat(otherControl); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("second key created an alternate immutable intent: %v", err)
	}
}
