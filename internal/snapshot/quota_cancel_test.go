//go:build linux && amd64

package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/rollback"
	"mydocker/internal/storagequota"
)

// quotaCancelManager preserves real directory identities and close observations
// while injecting only quota labels, accounting and allocator journal states.
type quotaCancelManager struct {
	*quotaCreatorManager
	retireCalls int
	retireError error
	inspected   []*os.File
}

// TestQuotaCancellationLostResponsesReopen resumes the exact retained cleanup
// after each actual rmdir or durable record loses its response, including an
// already-removed parent and a retired manager missing the creator tombstone.
func TestQuotaCancellationLostResponsesReopen(t *testing.T) {
	for _, boundary := range []string{"quota-delete.json", "work", "upper", "parent", "quota-removed.json", "quota-retired.json"} {
		t.Run(boundary, func(t *testing.T) {
			fixture := newQuotaCreatorFixture(t)
			request, manager := quotaCancellationFixture(t, fixture)
			if _, err := fixture.snapshotter.PrepareQuota(context.Background(), fixture.request); err != nil {
				t.Fatal(err)
			}
			lost := errors.New("actual effect response lost")
			fixture.snapshotter.stableWriteFn = func(path string, value any) error {
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if filepath.Base(path) == boundary {
					return lost
				}
				return nil
			}
			fixture.snapshotter.stableDeleteOps = &stableDeleteOps{unlink: func(fd int, name string, flags int) error {
				if err := unix.Unlinkat(fd, name, flags); err != nil {
					return err
				}
				if name == boundary || boundary == "parent" && name != "upper" && name != "work" {
					return lost
				}
				return nil
			}}
			result, err := fixture.snapshotter.CancelQuota(context.Background(), request)
			if !errors.Is(err, lost) || result != (storagequota.RetirementAuthority{}) {
				t.Fatalf("lost response returned success or unrelated failure: %v", err)
			}
			before, err := fixture.snapshotter.readStableControl(context.Background(), fixture.request.Key)
			if err != nil || before.Quota.Delete == nil {
				t.Fatalf("interrupted cancellation lost its delete original: %v", err)
			}
			if err := fixture.snapshotter.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewFileSnapshotterWithQuota(filepath.Dir(fixture.snapshotter.intentRoot), fixture.snapshotter.chains, manager)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			if _, err := reopened.CancelQuota(context.Background(), request); err != nil {
				t.Fatalf("original cleanup did not resume: %v", err)
			}
			after, err := reopened.readStableControl(context.Background(), fixture.request.Key)
			if err != nil || !reflect.DeepEqual(before.Quota.Delete, after.Quota.Delete) || after.Quota.Retired == nil {
				t.Fatalf("reopen replaced its delete graph or omitted retirement: %v", err)
			}
		})
	}
}

// TestQuotaCancellationRetirementFailureAndCloseFailure requires real data
// descriptor closure and preserves retiring when quota accounting is nonzero.
func TestQuotaCancellationRetirementFailureAndCloseFailure(t *testing.T) {
	for _, boundary := range []string{"close", "usage"} {
		t.Run(boundary, func(t *testing.T) {
			fixture := newQuotaCreatorFixture(t)
			request, manager := quotaCancellationFixture(t, fixture)
			if _, err := fixture.snapshotter.PrepareQuota(context.Background(), fixture.request); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("retirement prerequisite failed")
			if boundary == "close" {
				fixture.snapshotter.stableDeleteOps = &stableDeleteOps{close: func(file *os.File) error { return errors.Join(file.Close(), failure) }}
			} else {
				manager.retireError = failure
			}
			if result, err := fixture.snapshotter.CancelQuota(context.Background(), request); !errors.Is(err, failure) || result != (storagequota.RetirementAuthority{}) {
				t.Fatalf("failed prerequisite became cleanup success: %v", err)
			}
			control, err := fixture.snapshotter.readStableControl(context.Background(), fixture.request.Key)
			if err != nil || control.Quota.Retired != nil {
				t.Fatalf("failed cleanup recorded retirement: %v", err)
			}
			if boundary == "close" && (manager.retireCalls != 0 || control.Quota.Removed != nil) {
				t.Fatal("uncertain Close reached removal proof or retirement")
			}
			if boundary == "usage" && (manager.allocation.State != storagequota.AllocationRetiring || control.Quota.Removed == nil) {
				t.Fatal("charged usage did not retain retiring and removal originals")
			}
			fixture.snapshotter.stableDeleteOps = nil
			manager.retireError = nil
			if _, err := fixture.snapshotter.CancelQuota(context.Background(), request); err != nil {
				t.Fatalf("exact retry failed after prerequisite became available: %v", err)
			}
		})
	}
}

// TestQuotaCancellationRejectsForeignFenceAndMissingBirth prevents changed
// rollback originals, unrecorded inode adoption and payload deletion from
// acquiring any rmdir or retirement effects.
func TestQuotaCancellationRejectsForeignFenceAndMissingBirth(t *testing.T) {
	for _, boundary := range []string{"cause", "receipt", "unborn", "payload", "fourth-receipt"} {
		t.Run(boundary, func(t *testing.T) {
			fixture := newQuotaCreatorFixture(t)
			request, manager := quotaCancellationFixture(t, fixture)
			if _, err := fixture.snapshotter.PrepareQuota(context.Background(), fixture.request); err != nil {
				t.Fatal(err)
			}
			pause := errors.New("pause before actual rmdir")
			fixture.snapshotter.stableDeleteOps = &stableDeleteOps{unlink: func(int, string, int) error { return pause }}
			if _, err := fixture.snapshotter.CancelQuota(context.Background(), request); !errors.Is(err, pause) {
				t.Fatal(err)
			}
			control, err := fixture.snapshotter.readStableControl(context.Background(), fixture.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			switch boundary {
			case "cause":
				request.Cancellation.Fence.RollbackCause.Message = "another failure"
			case "receipt":
				request.Cancellation.Fence.Receipts[2].Attributes["new"] = "other receipt"
			case "unborn":
				if err := os.Remove(filepath.Join(control.Directory, "work.json")); err != nil {
					t.Fatal(err)
				}
			case "payload":
				stage, _ := fixture.snapshotter.stablePaths(control)
				if err := os.WriteFile(filepath.Join(stage, "upper", "foreign-data"), []byte("retain me"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "fourth-receipt":
				path := filepath.Join(control.Directory, "quota-delete.json")
				payload, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var object map[string]any
				if err := json.Unmarshal(payload, &object); err != nil {
					t.Fatal(err)
				}
				fence := object["cancellation"].(map[string]any)["fence"].(map[string]any)
				receipts := fence["receipts"].([]any)
				fence["receipts"] = append(receipts, receipts[2])
				payload, err = json.Marshal(object)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, append(payload, '\n'), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			unlinks := 0
			fixture.snapshotter.stableDeleteOps = &stableDeleteOps{unlink: func(int, string, int) error { unlinks++; return pause }}
			if _, err := fixture.snapshotter.CancelQuota(context.Background(), request); err == nil || errors.Is(err, pause) || unlinks != 0 || manager.retireCalls != 0 {
				t.Fatalf("foreign cleanup reached mutation: unlinks=%d retire=%d error=%v", unlinks, manager.retireCalls, err)
			}
		})
	}
}

// InspectCleanupPrefix compares real remaining inodes to the full original
// graph, checks empty leaves and records borrowed FDs for the retirement gate.
func (manager *quotaCancelManager) InspectCleanupPrefix(ctx context.Context, reservation storagequota.Reservation, graph storagequota.CleanupDirectoryGraph, parent *os.File, leaves []*os.File) error {
	if err := manager.observation(ctx, reservation, "cleanup-prefix"); err != nil {
		return err
	}
	if err := graph.ValidateFor(reservation); err != nil {
		return err
	}
	if manager.allocation.State != graph.FromState || manager.allocation.Directories != graph.Directories || uint32(len(leaves)+1) > graph.BirthCount {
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
		if index > 0 && facts.ProjectID == reservation.ProjectID && facts.Flags == want.Flags|0x200 && (graph.FromState == storagequota.AllocationDirectoriesBound || graph.FromState == storagequota.AllocationDirectoriesPrepared) {
			facts.ProjectID, facts.Flags = 0, want.Flags
		} else if index > 0 && graph.FromState == storagequota.AllocationDirectoriesPrepared {
			return ErrCorrupt
		}
		if facts != want {
			return ErrCorrupt
		}
		if index > 0 {
			entries, err := os.ReadDir(file.Name())
			if err != nil || len(entries) != 0 {
				return errors.Join(ErrCorrupt, err)
			}
		}
	}
	manager.inspected = append(manager.inspected, files...)
	return ctx.Err()
}

// Retire requires all borrowed data descriptors to have closed before it
// models the exact immutable retiring/retired transition and usage failure.
func (manager *quotaCancelManager) Retire(ctx context.Context, reservation storagequota.Reservation, proof storagequota.RetirementProof) (storagequota.RetirementAuthority, error) {
	manager.retireCalls++
	if err := manager.observation(ctx, reservation, "retire"); err != nil {
		return storagequota.RetirementAuthority{}, err
	}
	for _, file := range manager.inspected {
		if _, err := file.Stat(); err == nil || file.Fd() != ^uintptr(0) {
			return storagequota.RetirementAuthority{}, errors.New("retirement retained a live data FD")
		}
	}
	if err := proof.ValidateFor(reservation); err != nil || proof.Directories != manager.allocation.Directories {
		return storagequota.RetirementAuthority{}, errors.Join(ErrCorrupt, err)
	}
	if manager.allocation.State != storagequota.AllocationRetiring && manager.allocation.State != storagequota.AllocationRetired {
		manager.allocation.Retirement = storagequota.RetirementCheckpoint{FromState: manager.allocation.State, Proof: proof}
		manager.allocation.State = storagequota.AllocationRetiring
	}
	if manager.allocation.Retirement.Proof != proof {
		return storagequota.RetirementAuthority{}, ErrConflict
	}
	if manager.retireError != nil {
		return storagequota.RetirementAuthority{}, manager.retireError
	}
	manager.allocation.State = storagequota.AllocationRetired
	return storagequota.RetirementAuthority{SchemaVersion: 1, Reservation: reservation, Retirement: manager.allocation.Retirement}, nil
}

// quotaCancellationFixture supplies a complete internal original create
// rollback; separate engine tests validate its real FileStore provenance.
func quotaCancellationFixture(t *testing.T, fixture *quotaCreatorFixture) (QuotaCancelRequest, *quotaCancelManager) {
	t.Helper()
	intent := fixture.request.Reservation.Intent
	owner, err := ownership.NewOwnerKey(intent.OperationID, intent.Target, domain.Generation(intent.Generation))
	if err != nil {
		t.Fatal(err)
	}
	original := provider.SnapshotRequest{Owner: owner, SandboxID: domain.SandboxID(intent.SandboxID), AttemptID: fixture.request.AttemptID, ImageDigest: "sha256:" + strings.Repeat("a", 64),
		CreateBinding: provider.SnapshotCreateBinding{SchemaVersion: 1, ContainerID: domain.ContainerID(intent.Target.ID), AttemptID: fixture.request.AttemptID, CreateOperationID: intent.OperationID, RequestFingerprint: intent.RequestFingerprint, SpecIdentitySHA256: strings.Repeat("b", 64)}}
	cancel := provider.SnapshotCancelRequest{Request: original, Fence: provider.SnapshotRollbackFence{SchemaVersion: 1,
		CreateOperation: operation.Operation{SchemaVersion: operation.SchemaVersion, ID: owner.OperationID, Type: operation.TypeCreate, Target: owner.Target, Fingerprint: intent.RequestFingerprint, State: operation.StateRunning, Stage: operation.StageRollback, Result: operation.ResultPending, Reason: operation.ReasonNone},
		RollbackCause:   rollback.Cause{Reason: operation.ReasonInternal, Message: "original quota preparation failure"}}}
	for index, kind := range []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams} {
		backend := ownership.ProviderLinux
		if index == 0 {
			backend = ownership.ProviderCgroupV2
		}
		cancel.Fence.Receipts[index] = ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: backend, Kind: kind, LocalID: string(kind), Owner: owner, EvidenceSHA256: strings.Repeat("c", 64), Attributes: map[string]string{}}
	}
	request := QuotaCancelRequest{Preparation: fixture.request, Cancellation: cancel}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	manager := &quotaCancelManager{quotaCreatorManager: fixture.manager}
	fixture.snapshotter.quotaManager = manager
	return request, manager
}

// TestQuotaCancellationRealPrefixesAndRetirement replays each legitimate
// creator interruption, removes only its actual born prefix, closes all data
// descriptors, and keeps the same original graph and permanent tombstone.
func TestQuotaCancellationRealPrefixesAndRetirement(t *testing.T) {
	for _, boundary := range []string{"intent.json", "parent.json", "upper.json", "work.json", "quota-prepared.json", "prepared"} {
		t.Run(boundary, func(t *testing.T) {
			fixture := newQuotaCreatorFixture(t)
			request, manager := quotaCancellationFixture(t, fixture)
			fixture.snapshotter.stableWriteFn = func(path string, value any) error {
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if filepath.Base(path) == boundary {
					return errors.New("original response lost")
				}
				return nil
			}
			_, err := fixture.snapshotter.PrepareQuota(context.Background(), fixture.request)
			if (err == nil) != (boundary == "prepared") {
				t.Fatalf("unexpected preparation boundary: %v", err)
			}
			fixture.snapshotter.stableWriteFn = nil
			original, err := fixture.snapshotter.readStableControl(context.Background(), fixture.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			var removed []string
			fixture.snapshotter.stableDeleteOps = &stableDeleteOps{unlink: func(fd int, name string, flags int) error {
				removed = append(removed, name)
				return unix.Unlinkat(fd, name, flags)
			}}
			first, err := fixture.snapshotter.CancelQuota(context.Background(), request)
			if err != nil || first.Validate() != nil || manager.retireCalls != 1 {
				t.Fatalf("cancel did not retire original prefix: %+v %v", first, err)
			}
			want := []string{}
			for index := 2; index >= 0; index-- {
				if original.Quota.Fresh[index] != nil {
					name := stableDirectoryName(index)
					if index == 0 {
						name = original.Intent.StagingName
					}
					want = append(want, name)
				}
			}
			if len(removed) != len(want) || len(want) > 0 && !reflect.DeepEqual(removed, want) {
				t.Fatalf("wrong original reverse deletion: got %v want %v", removed, want)
			}
			second, err := fixture.snapshotter.CancelQuota(context.Background(), request)
			if err != nil || first != second || manager.retireCalls != 2 || len(removed) != len(want) {
				t.Fatalf("retirement replay changed original or repeated removal: %v", err)
			}
			after, err := fixture.snapshotter.readStableControl(context.Background(), fixture.request.Key)
			if err != nil || after.Quota.Retired == nil || !reflect.DeepEqual(original.Quota.Fresh, after.Quota.Fresh) {
				t.Fatalf("retirement lost original birth evidence: %v", err)
			}
			if _, err := fixture.snapshotter.PrepareQuota(context.Background(), fixture.request); !errors.Is(err, ErrConflict) {
				t.Fatalf("canceled quota preparation revived: %v", err)
			}
		})
	}
}
