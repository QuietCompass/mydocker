//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/operation"
	"mydocker/internal/storagequota"
)

// quotaPublishedManager models only ext4 accounting/attributes; Snapshot files,
// publication, permissions, deletion and descriptor lifetime are real ordinary IO.
type quotaPublishedManager struct {
	*quotaCancelManager
	readbacks     int
	readbackError error
}

// InspectDirectories models current exact enforcement readback and remembers
// borrowed FDs so retirement cannot proceed with any original descriptor open.
func (manager *quotaPublishedManager) InspectDirectories(ctx context.Context, authority storagequota.DirectoryAuthority, parent *os.File, leaves []*os.File) (storagequota.LimitObservation, error) {
	manager.readbacks++
	if manager.readbackError != nil {
		return storagequota.LimitObservation{}, manager.readbackError
	}
	state, err := manager.InspectDirectoryPreparation(ctx, authority.Reservation, authority.Binding, parent, leaves)
	if err != nil || state != storagequota.AllocationDirectoriesPrepared {
		return storagequota.LimitObservation{}, errors.Join(ErrCorrupt, err)
	}
	manager.inspected = append(manager.inspected, parent)
	manager.inspected = append(manager.inspected, leaves...)
	return storagequota.LimitObservation{Reservation: authority.Reservation, ChargedBytes: 8192, ChargedInodes: 2}, nil
}

// InspectCleanupPrefix preserves real original leaf facts and prepared labels
// while admitting the distinct published layout's frozen upper mode/payloads.
func (manager *quotaPublishedManager) InspectCleanupPrefix(ctx context.Context, reservation storagequota.Reservation, graph storagequota.CleanupDirectoryGraph, parent *os.File, leaves []*os.File) error {
	if err := manager.observation(ctx, reservation, "published-cleanup"); err != nil {
		return err
	}
	if err := graph.ValidateFor(reservation); err != nil {
		return err
	}
	if manager.allocation.State != graph.FromState || manager.allocation.Directories != graph.Directories {
		return ErrCorrupt
	}
	files := append([]*os.File{parent}, leaves...)
	originals := [3]storagequota.FreshDirectoryFacts{graph.Parent, graph.Leaves[0], graph.Leaves[1]}
	for index, file := range files {
		facts, err := manager.facts(file)
		if err != nil {
			return err
		}
		want := originals[index]
		if index > 0 {
			if graph.FromState == storagequota.AllocationDirectoriesPrepared || facts.ProjectID == reservation.ProjectID {
				want.ProjectID, want.Flags = reservation.ProjectID, want.Flags|0x200
			}
			if index == 1 && (graph.Layout == storagequota.CleanupPublishedOverlayV1 || graph.Layout == storagequota.CleanupNamespaceRuntimeRootfsV1) {
				want.Mode = unix.S_IFDIR | graph.UpperMode
			}
			if graph.Layout == storagequota.CleanupExternalControlsV1 {
				names, err := stableDeleteNames(file, 1)
				if err != nil || len(names) != 0 {
					return errors.Join(ErrCorrupt, err)
				}
			}
		}
		if facts != want {
			return ErrCorrupt
		}
	}
	manager.inspected = append(manager.inspected, files...)
	return ctx.Err()
}

// quotaTestFence owns a real upstream mutex; lease verification checks that
// reacquisition remains excluded until every cleanup effect has completed.
type quotaTestFence struct {
	mu          sync.Mutex
	snapshotter *FileSnapshotter
	refs        QuotaReferenceEvidence
	held        bool
	verifies    int
	verifyHook  func() error
	acquireHook func() error
	closeError  error
}

// Acquire freezes the upstream fixture lifecycle and returns no authority when
// asked to bind another original request or publication checksum.
func (fence *quotaTestFence) Acquire(ctx context.Context, request QuotaCleanupRequest, publication *QuotaPublicationOriginal) (QuotaCleanupLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fence.mu.Lock()
	fence.held = true
	fence.refs.Request = request
	fence.refs.PublicationChecksum = ""
	if publication != nil {
		fence.refs.PublicationChecksum = publication.Checksum
	}
	if fence.acquireHook != nil {
		if err := fence.acquireHook(); err != nil {
			return fence, err
		}
	}
	return fence, nil
}

// Verify requires the actual held freeze and returns independently retained
// release facts; hooks deterministically revoke a lease before a later effect.
func (fence *quotaTestFence) Verify(ctx context.Context) (QuotaReferenceEvidence, error) {
	if err := ctx.Err(); err != nil {
		return QuotaReferenceEvidence{}, err
	}
	if !fence.held {
		return QuotaReferenceEvidence{}, errors.New("lifecycle lease is not held")
	}
	if fence.mu.TryLock() {
		fence.mu.Unlock()
		return QuotaReferenceEvidence{}, errors.New("lifecycle was reacquirable")
	}
	if fence.snapshotter.lifecycle.TryRLock() {
		fence.snapshotter.lifecycle.RUnlock()
		return QuotaReferenceEvidence{}, errors.New("snapshot lifecycle was not held exclusively")
	}
	fence.verifies++
	if fence.verifyHook != nil {
		if err := fence.verifyHook(); err != nil {
			return QuotaReferenceEvidence{}, err
		}
	}
	return fence.refs, nil
}

// Close releases exactly the fixture lease and exposes optional release failure.
func (fence *quotaTestFence) Close() error {
	if !fence.held {
		return errors.New("lifecycle lease closed twice")
	}
	fence.held = false
	fence.mu.Unlock()
	if !fence.snapshotter.lifecycle.TryRLock() {
		return errors.Join(fence.closeError, errors.New("upstream release ran before local lifecycle unlock"))
	}
	fence.snapshotter.lifecycle.RUnlock()
	return fence.closeError
}

// newPublishedQuotaFixture selects the concrete new protocol and a real mutex
// release fence without native quota, mounts, namespaces or privileged syscalls.
func newPublishedQuotaFixture(t *testing.T) (*quotaCreatorFixture, *quotaPublishedManager, QuotaCleanupRequest, *quotaTestFence) {
	t.Helper()
	fixture := newQuotaCreatorFixture(t)
	manager := &quotaPublishedManager{quotaCancelManager: &quotaCancelManager{quotaCreatorManager: fixture.manager}}
	fixture.snapshotter.quotaManager = manager
	request := QuotaCleanupRequest{Preparation: fixture.request, OperationID: "delete-published", Type: operation.TypeDelete, Fingerprint: fixture.request.Reservation.Intent.RequestFingerprint}
	fence := &quotaTestFence{snapshotter: fixture.snapshotter, refs: QuotaReferenceEvidence{SchemaVersion: 1, BootID: fixture.request.Reservation.Epoch.BootID,
		LifecycleSHA256: strings.Repeat("1", 64), ProcessesSHA256: strings.Repeat("2", 64), MountsSHA256: strings.Repeat("3", 64), DescriptorsSHA256: strings.Repeat("4", 64), LeasesSHA256: strings.Repeat("5", 64)}}
	return fixture, manager, request, fence
}

// TestPublishedQuotaRoundTripAndPayloadCleanup proves actual publication,
// detached mount evidence, usage, exact replay, held-lease reverse payload
// cleanup, all descriptor closure and allocator retirement without privileges.
func TestPublishedQuotaRoundTripAndPayloadCleanup(t *testing.T) {
	f, m, cleanup, fence := newPublishedQuotaFixture(t)
	ctx := context.Background()
	value, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request)
	if err != nil {
		t.Fatal(err)
	}
	if value.SchemaVersion != 4 || value.Quota == nil || value.Quota.Authority.Reservation != f.request.Reservation {
		t.Fatalf("missing publication proof: %+v", value)
	}
	if _, err := f.snapshotter.Prepare(ctx, f.request.Key, f.request.ParentChainID, f.request.AttemptID); !errors.Is(err, ErrConflict) {
		t.Fatalf("generic Prepare adopted quota: %v", err)
	}
	if _, err := f.snapshotter.PrepareQuota(ctx, f.request); !errors.Is(err, ErrConflict) {
		t.Fatalf("private creator adopted public quota: %v", err)
	}
	if err := os.Mkdir(filepath.Join(value.UpperDir, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(value.UpperDir, "nested", "payload"), []byte("retained until fenced delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/must-not-follow", filepath.Join(value.UpperDir, "symlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(value.WorkDir, "work-payload"), []byte("work"), 0o600); err != nil {
		t.Fatal(err)
	}
	replay, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request)
	if err != nil || !reflect.DeepEqual(value, replay) {
		t.Fatalf("replay changed original: %v", err)
	}
	spec, err := f.snapshotter.Mounts(ctx, f.request.Key)
	if err != nil || spec.Quota == nil || *spec.Quota != *value.Quota || spec.Quota == value.Quota {
		t.Fatalf("mount proof: %+v %v", spec, err)
	}
	if usage, err := f.snapshotter.Usage(ctx, f.request.Key); err != nil || usage.Inodes < 4 {
		t.Fatalf("quota usage: %+v %v", usage, err)
	}
	inventory, err := f.snapshotter.QuotaInventory(ctx)
	if err != nil || len(inventory.Entries) != 1 || !inventory.Entries[0].PublishedPresent || inventory.Entries[0].Publication == nil {
		t.Fatalf("publication omitted from full inventory: %+v %v", inventory, err)
	}
	if err := f.snapshotter.Remove(ctx, f.request.Key, MountStateAbsent); !errors.Is(err, ErrConflict) {
		t.Fatalf("legacy mount absence deleted quota: %v", err)
	}
	if _, err := f.snapshotter.RemovePublishedQuota(ctx, cleanup, nil); err == nil {
		t.Fatal("missing live fence accepted")
	}
	retired, err := f.snapshotter.RemovePublishedQuota(ctx, cleanup, fence)
	if err != nil || retired.Validate() != nil || m.retireCalls != 1 || fence.held {
		t.Fatalf("cleanup failed: %+v %v", retired, err)
	}
	if _, err := os.Stat(filepath.Dir(value.UpperDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("data parent survived successful cleanup")
	}
	if _, err := f.snapshotter.Get(ctx, f.request.Key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("retired key still present: %v", err)
	}
	if _, err := f.snapshotter.RemovePublishedQuota(ctx, cleanup, fence); err != nil || m.retireCalls != 2 {
		t.Fatalf("retirement replay lacked fresh readback: %v", err)
	}
	if _, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request); !errors.Is(err, ErrConflict) {
		t.Fatalf("retired key revived: %v", err)
	}
}

// TestPublishedQuotaLostPublicationResponses resumes each durable creation and
// publication interruption with the same original inodes and no private upgrade.
func TestPublishedQuotaLostPublicationResponses(t *testing.T) {
	for _, boundary := range []string{"intent.json", "parent.json", "upper.json", "work.json", "quota-prepared.json", "publication.json", "rename"} {
		t.Run(boundary, func(t *testing.T) {
			f, m, _, _ := newPublishedQuotaFixture(t)
			lost := errors.New("actual publication response lost")
			f.snapshotter.stableWriteFn = func(path string, value any) error {
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if filepath.Base(path) == boundary {
					return lost
				}
				return nil
			}
			if boundary == "rename" {
				f.snapshotter.publishFn = func(from, to string) error {
					if err := publishNoReplace(from, to); err != nil {
						return err
					}
					return lost
				}
			}
			if got, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request); !errors.Is(err, lost) || !reflect.DeepEqual(got, Snapshot{}) {
				t.Fatalf("lost response got success: %v", err)
			}
			before, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.snapshotter.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewFileSnapshotterWithQuota(filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains, m)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			if _, err := reopened.Discover(context.Background()); err != nil {
				t.Fatalf("recoverable publication rejected: %v", err)
			}
			if _, err := reopened.PrepareExposureTrackedQuota(context.Background(), f.request); err != nil {
				t.Fatalf("exact resume: %v", err)
			}
			after, err := reopened.readStableControl(context.Background(), f.request.Key)
			if err != nil || !reflect.DeepEqual(before.Intent, after.Intent) {
				t.Fatalf("original intent changed: %v", err)
			}
			for i, birth := range before.Quota.Fresh {
				if birth != nil && *birth != *after.Quota.Fresh[i] {
					t.Fatal("resume replaced an original birth")
				}
			}
		})
	}
}

// TestPublishedQuotaPrivateVersionNeverUpgrades preserves the original private
// protocol's no-publication guarantee even with the exact same reservation.
func TestPublishedQuotaPrivateVersionNeverUpgrades(t *testing.T) {
	f, _, _, _ := newPublishedQuotaFixture(t)
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
		t.Fatal(err)
	}
	if _, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request); !errors.Is(err, ErrConflict) {
		t.Fatalf("private2 upgraded: %v", err)
	}
}

// TestPublishedQuotaCleanupLostResponses reopens after actual deletion effects
// lose their response, proving retained original release/deletion records and
// fresh retirement readback across every destructive boundary.
func TestPublishedQuotaCleanupLostResponses(t *testing.T) {
	for _, boundary := range []string{"publication-delete.json", "payload", "work", "upper", "parent", "publication-removed.json", "publication-retired.json"} {
		t.Run(boundary, func(t *testing.T) {
			f, m, request, fence := newPublishedQuotaFixture(t)
			value, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(value.UpperDir, "payload"), []byte("real payload"), 0o600); err != nil {
				t.Fatal(err)
			}
			lost := errors.New("cleanup actual effect response lost")
			f.snapshotter.stableWriteFn = func(path string, value any) error {
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if filepath.Base(path) == boundary {
					return lost
				}
				return nil
			}
			f.snapshotter.stableDeleteOps = &stableDeleteOps{unlink: func(fd int, name string, flags int) error {
				if err := unix.Unlinkat(fd, name, flags); err != nil {
					return err
				}
				if name == boundary || boundary == "parent" && len(name) == 64 {
					return lost
				}
				return nil
			}}
			if got, err := f.snapshotter.RemovePublishedQuota(context.Background(), request, fence); !errors.Is(err, lost) || got != (storagequota.RetirementAuthority{}) || fence.held {
				t.Fatalf("cleanup response loss: %+v %v", got, err)
			}
			before, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil || before.Quota.PublishedDelete == nil {
				t.Fatalf("lost deletion original: %v", err)
			}
			if err := f.snapshotter.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewFileSnapshotterWithQuota(filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains, m)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			fence.snapshotter = reopened
			if _, err := reopened.QuotaInventory(context.Background()); err != nil {
				t.Fatalf("interrupted cleanup not discoverable: %v", err)
			}
			if _, err := reopened.RemovePublishedQuota(context.Background(), request, fence); err != nil {
				t.Fatalf("cleanup replay: %v", err)
			}
			after, err := reopened.readStableControl(context.Background(), f.request.Key)
			if err != nil || *before.Quota.PublishedDelete != *after.Quota.PublishedDelete || after.Quota.PublishedRetired == nil {
				t.Fatalf("cleanup changed retained evidence: %v", err)
			}
		})
	}
}

// TestPublishedQuotaPartialCreationCanBeCanceled requires the new protocol to
// clean every real birth prefix without publishing or upgrading private intent.
func TestPublishedQuotaPartialCreationCanBeCanceled(t *testing.T) {
	for _, boundary := range []string{"intent.json", "parent.json", "upper.json", "work.json", "quota-prepared.json", "publication.json"} {
		t.Run(boundary, func(t *testing.T) {
			f, m, request, fence := newPublishedQuotaFixture(t)
			pause := errors.New("creation response lost")
			f.snapshotter.stableWriteFn = func(path string, value any) error {
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if filepath.Base(path) == boundary {
					return pause
				}
				return nil
			}
			if _, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request); !errors.Is(err, pause) {
				t.Fatal(err)
			}
			f.snapshotter.stableWriteFn = nil
			request.Type, request.OperationID = operation.TypeCreate, f.request.Reservation.Intent.OperationID
			if _, err := f.snapshotter.RemovePublishedQuota(context.Background(), request, fence); err != nil || m.retireCalls != 1 {
				t.Fatalf("prefix %s not canceled: %v", boundary, err)
			}
		})
	}
}

// TestPublishedQuotaRejectsDriftAndReadbackFailure prevents incomplete quota,
// changed original controls or label/mode drift from returning mount authority.
func TestPublishedQuotaRejectsDriftAndReadbackFailure(t *testing.T) {
	for _, boundary := range []string{"readback", "publication-replaced", "project", "upper-mode", "work-mode"} {
		t.Run(boundary, func(t *testing.T) {
			f, m, _, _ := newPublishedQuotaFixture(t)
			value, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request)
			if err != nil {
				t.Fatal(err)
			}
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			switch boundary {
			case "readback":
				m.readbackError = errors.New("limits no longer match")
			case "project":
				m.projects[value.UpperIdentity.Inode]++
			case "upper-mode":
				if err := os.Chmod(value.UpperDir, 0o700); err != nil {
					t.Fatal(err)
				}
			case "work-mode":
				if err := os.Chmod(value.WorkDir, 0o755); err != nil {
					t.Fatal(err)
				}
			case "publication-replaced":
				done := false
				m.observe = func(kind string) {
					if kind != "directories" || done {
						return
					}
					done = true
					path := filepath.Join(control.Directory, "publication.json")
					payload, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(path, path+"-old"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, payload, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Remove(path + "-old"); err != nil {
						t.Fatal(err)
					}
				}
			}
			if spec, err := f.snapshotter.Mounts(context.Background(), f.request.Key); err == nil || !reflect.DeepEqual(spec, MountSpec{}) {
				t.Fatalf("drift became mount authority: %+v %v", spec, err)
			}
		})
	}
}

// TestPublishedQuotaCleanupRequiresLiveUnchangedLease ensures late cancellation,
// changed release originals and descriptor-close uncertainty never assert cleanup.
func TestPublishedQuotaCleanupRequiresLiveUnchangedLease(t *testing.T) {
	for _, boundary := range []string{"nil", "typed-nil", "revoked", "canceled", "close", "retire", "references"} {
		t.Run(boundary, func(t *testing.T) {
			f, m, request, fence := newPublishedQuotaFixture(t)
			value, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(value.UpperDir, "retain"), []byte("payload"), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			failure := errors.New("controlled prerequisite failure")
			var selected QuotaCleanupFence = fence
			switch boundary {
			case "nil":
				selected = nil
			case "typed-nil":
				selected = (*quotaTestFence)(nil)
			case "revoked":
				fence.verifyHook = func() error {
					if fence.verifies >= 3 {
						return failure
					}
					return nil
				}
			case "canceled":
				fence.verifyHook = func() error {
					if fence.verifies >= 3 {
						cancel()
						return ctx.Err()
					}
					return nil
				}
			case "close":
				f.snapshotter.stableDeleteOps = &stableDeleteOps{close: func(file *os.File) error { return errors.Join(file.Close(), failure) }}
			case "retire":
				m.retireError = failure
			case "references":
				fence.verifyHook = func() error {
					if fence.verifies == 3 {
						fence.refs.LeasesSHA256 = strings.Repeat("6", 64)
					}
					return nil
				}
			}
			got, err := f.snapshotter.RemovePublishedQuota(ctx, request, selected)
			if err == nil || got != (storagequota.RetirementAuthority{}) || fence.held {
				t.Fatalf("failed prerequisite became success: %+v %v", got, err)
			}
			control, readErr := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if readErr != nil || control.Quota.PublishedRetired != nil {
				t.Fatalf("failed prerequisites recorded retirement: %v", readErr)
			}
			if boundary != "retire" && (m.retireCalls != 0 || control.Quota.PublishedRemoved != nil) {
				t.Fatal("unproved close/references reached retirement")
			}
		})
	}
}

// TestPublishedQuotaCleanupAcquiresOuterFreezeBeforeLocalLocks proves Acquire
// can execute an upstream-authorized competing create without ABBA. Its changed
// originals then reject the cleanup's earlier capture before any destructive effect.
func TestPublishedQuotaCleanupAcquiresOuterFreezeBeforeLocalLocks(t *testing.T) {
	f, m, request, fence := newPublishedQuotaFixture(t)
	if _, err := f.snapshotter.prepareQuotaVersion(context.Background(), f.request, exposureQuotaIntentVersion); err != nil {
		t.Fatal(err)
	}
	fence.acquireHook = func() error {
		if !f.snapshotter.lifecycle.TryLock() {
			return errors.New("Acquire called under Snapshot lifecycle lock")
		}
		f.snapshotter.lifecycle.Unlock()
		_, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request)
		return err
	}
	if _, err := f.snapshotter.RemovePublishedQuota(context.Background(), request, fence); !errors.Is(err, ErrConflict) {
		t.Fatalf("competing create should invalidate cleanup capture: %v", err)
	}
	if fence.held || m.retireCalls != 0 {
		t.Fatal("failed capture consumed live cleanup authority")
	}
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil || control.Quota.PublishedDelete != nil {
		t.Fatalf("stale capture wrote deletion: %v", err)
	}
	fence.acquireHook = nil
	if _, err := f.snapshotter.RemovePublishedQuota(context.Background(), request, fence); err != nil {
		t.Fatalf("fresh exact retry after lock-safe competition: %v", err)
	}
}

// TestPublishedQuotaReleaseFailureRetainsRetirement requires lease Close errors
// to return no authority even after real retirement, and requires the exact same
// release originals plus fresh quota readback for the later successful replay.
func TestPublishedQuotaReleaseFailureRetainsRetirement(t *testing.T) {
	f, m, request, fence := newPublishedQuotaFixture(t)
	if _, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("upstream release failed")
	fence.closeError = failure
	if got, err := f.snapshotter.RemovePublishedQuota(context.Background(), request, fence); !errors.Is(err, failure) || got != (storagequota.RetirementAuthority{}) {
		t.Fatalf("late release became success: %+v %v", got, err)
	}
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil || control.Quota.PublishedRetired == nil || m.retireCalls != 1 {
		t.Fatalf("late release erased retirement originals: %v", err)
	}
	fence.closeError = nil
	fence.refs.DescriptorsSHA256 = strings.Repeat("9", 64)
	if _, err := f.snapshotter.RemovePublishedQuota(context.Background(), request, fence); !errors.Is(err, ErrConflict) || m.retireCalls != 1 {
		t.Fatalf("foreign release evidence resumed retirement: %v", err)
	}
	fence.refs.DescriptorsSHA256 = strings.Repeat("4", 64)
	if _, err := f.snapshotter.RemovePublishedQuota(context.Background(), request, fence); err != nil || m.retireCalls != 2 {
		t.Fatalf("original retirement replay: %v", err)
	}
}

// TestPublishedQuotaLateContextRetainsOriginals cancels after an actual durable
// publication-intent write, then resumes those originals under a new context.
func TestPublishedQuotaLateContextRetainsOriginals(t *testing.T) {
	f, _, _, _ := newPublishedQuotaFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.snapshotter.stableWriteFn = func(path string, value any) error {
		if err := writeExclusiveJSON(path, value); err != nil {
			return err
		}
		if filepath.Base(path) == "publication.json" {
			cancel()
		}
		return nil
	}
	if got, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request); !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, Snapshot{}) {
		t.Fatalf("late cancellation: %+v %v", got, err)
	}
	before, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil || before.Quota.Publication == nil {
		t.Fatalf("cancellation lost durable publication: %v", err)
	}
	f.snapshotter.stableWriteFn = nil
	if _, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request); err != nil {
		t.Fatal(err)
	}
	after, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("canceled exact retry replaced originals: %v", err)
	}
}
