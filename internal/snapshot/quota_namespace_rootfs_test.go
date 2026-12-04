package snapshot

import (
	"context"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"mydocker/internal/operation"
	"mydocker/internal/storagequota"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// runtimeNamespaceCleanupFixture creates a real fresh v5 control chain with
// injected kernel identities, plus a separate valid metadata transition.
func runtimeNamespaceCleanupFixture(t *testing.T) (*quotaCreatorFixture, *quotaPublishedManager, QuotaCleanupRequest, *namespaceCleanupTestFence) {
	return runtimeNamespaceFixture(t, true)
}

// runtimeNamespaceFixture optionally exercises the real synchronous metadata
// gate around its ordinary-mode mutation; false exposes a fresh fault-test input.
func runtimeNamespaceFixture(t *testing.T, prepare bool) (*quotaCreatorFixture, *quotaPublishedManager, QuotaCleanupRequest, *namespaceCleanupTestFence) {
	t.Helper()
	f, ops, owner, observed, bare := namespaceSourceFixture(t)
	calls := 0
	complete, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(source *QuotaNamespaceSource) error {
		return source.consume(context.Background(), namespaceSourceSession(source, observed), owner, "/workspace", bare, func(files [3]*os.File) (QuotaNamespaceMount, error) {
			value, err := namespaceSourceTestEffect(t, source, &calls, nil)(files)
			value.Target = "/workspace"
			value.MountInfo = strings.Replace(value.MountInfo, "/target", "/workspace", 1)
			return value, err
		})
	}, ops)
	if err != nil {
		t.Fatal(err)
	}
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	prepared := *cloneNamespaceExposure(control.Quota.NamespacePrepared)
	intent, err := NewQuotaNamespaceRootfsIntent(prepared, complete)
	if err != nil {
		t.Fatal(err)
	}
	metadata := QuotaNamespaceRuntimeRootfs{SchemaVersion: 1, Intent: intent, Root: complete.Mount.Identity, Data: complete.Mount.Identity, MountInfo: complete.Mount.MountInfo}
	metadata.Root.Mode = unix.S_IFDIR | 0755
	metadata.Data.Inode++
	metadata.Data.UID = 65532
	metadata.Data.GID = 65532
	binary.LittleEndian.PutUint32(metadata.RootAttributes[:4], 0x200)
	binary.LittleEndian.PutUint32(metadata.RootAttributes[12:16], f.request.Reservation.ProjectID)
	metadata.DataAttributes = metadata.RootAttributes
	metadata, err = SealQuotaNamespaceRuntimeRootfs(metadata, prepared, complete, f.request.Reservation)
	if err != nil {
		t.Fatal(err)
	}
	request := QuotaCleanupRequest{Preparation: f.request, OperationID: "fixed-runtime-delete", Type: operation.TypeDelete, Fingerprint: f.request.Reservation.Intent.RequestFingerprint}
	fence := &namespaceCleanupTestFence{store: f.snapshotter, prepared: prepared, complete: complete, refs: QuotaNamespaceRelease{SchemaVersion: 2, Request: request, BootID: f.request.Reservation.Epoch.BootID, PreparedSHA256: prepared.Checksum, CompleteSHA256: complete.Checksum, OwnerBirthSHA256: strings.Repeat("a", 64), ChildClosedSHA256: strings.Repeat("b", 64), ReleasedSHA256: strings.Repeat("c", 64), RuntimeRootfs: &metadata}}
	stage, _ := f.snapshotter.stablePaths(control)
	if prepare {
		actual, err := f.snapshotter.WithQuotaNamespaceFixedRootfs(context.Background(), f.request, func(original QuotaNamespaceRootfsIntent) (QuotaNamespaceRuntimeRootfs, error) {
			before, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil || before.Quota.NamespaceRootfsIntent == nil || before.Quota.NamespaceRootfsReady != nil || original != intent {
				t.Fatal("metadata effect preceded exact durable intent", err)
			}
			if err := os.Chmod(filepath.Join(stage, "upper"), 0755); err != nil {
				return QuotaNamespaceRuntimeRootfs{}, err
			}
			return metadata, nil
		})
		if err != nil || actual != metadata {
			t.Fatal("real Snapshot metadata gate", err)
		}
	}
	return f, f.snapshotter.quotaManager.(*quotaPublishedManager), request, fence
}

// TestQuotaRuntimeRootfsRejectsChangedPredecessors validates the disjoint
// metadata profile without changing either old 0700 completion or v1 release.
func TestQuotaRuntimeRootfsRejectsChangedPredecessors(t *testing.T) {
	for _, fault := range []string{"success", "schema", "profile", "prepared", "complete", "old-version", "target", "root-mode", "root-inode", "root-owner", "data-mode", "data-owner", "data-mount", "data-unique", "data-generation", "same-inode", "project", "inherit", "row", "checksum"} {
		t.Run(fault, func(t *testing.T) {
			_, _, request, fence := runtimeNamespaceCleanupFixture(t)
			prepared, complete := fence.prepared, fence.complete
			value := *fence.refs.RuntimeRootfs
			switch fault {
			case "schema":
				value.SchemaVersion++
			case "profile":
				value.Intent.Profile = "unknown"
			case "prepared":
				prepared.Checksum = strings.Repeat("f", 64)
			case "complete":
				complete.Checksum = strings.Repeat("f", 64)
			case "old-version":
				prepared.SchemaVersion = 1
			case "target":
				prepared.Target = "/target"
			case "root-mode":
				value.Root.Mode = unix.S_IFDIR | 0700
			case "root-inode":
				value.Root.Inode++
			case "root-owner":
				value.Root.UID = 65532
			case "data-mode":
				value.Data.Mode = unix.S_IFDIR | 0755
			case "data-owner":
				value.Data.GID = 0
			case "data-generation":
				value.Data.Generation = 1
			case "data-mount":
				value.Data.MountID++
			case "data-unique":
				value.Data.UniqueMountID++
			case "same-inode":
				value.Data.Inode = value.Root.Inode
			case "project":
				value.DataAttributes[12]++
			case "inherit":
				value.DataAttributes[1] = 0
			case "row":
				value.MountInfo += "wrong"
			case "checksum":
				value.Checksum = "wrong"
			}
			if fault != "checksum" {
				value.Checksum = ""
				value.Checksum, _ = checksumJSON(value)
			}
			err := value.ValidateFor(prepared, complete, request.Preparation.Reservation)
			if fault == "success" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("forged metadata accepted")
			}
			if complete.Mount.Identity.Mode != unix.S_IFDIR|0700 {
				t.Fatal("historical completion was rewritten")
			}
		})
	}
}

// TestQuotaRuntimeRootfsCleanupAndReopen exercises actual Snapshot deletion,
// versioned graph binding and one-shot real manager contract through a lease.
func TestQuotaRuntimeRootfsCleanupAndReopen(t *testing.T) {
	for _, fault := range []string{"success", "missing-metadata", "old-release", "changed-data", "lease-close", "retire"} {
		t.Run(fault, func(t *testing.T) {
			f, m, request, fence := runtimeNamespaceCleanupFixture(t)
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			stage, _ := f.snapshotter.stablePaths(control)
			if err := os.Mkdir(filepath.Join(stage, "upper", "data"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stage, "upper", "data", "quota-fixed-command"), []byte("payload"), 0600); err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "missing-metadata":
				fence.refs.RuntimeRootfs = nil
			case "old-release":
				fence.refs.SchemaVersion = 1
			case "changed-data":
				fence.refs.RuntimeRootfs.Data.Inode++
			case "lease-close":
				fence.closeError = errors.New("lease Close unknown")
			case "retire":
				m.retireError = errors.New("retire response unknown")
			}
			authority, err := f.snapshotter.RemoveNamespaceQuota(context.Background(), request, fence)
			if fault == "success" {
				if err != nil || authority.Validate() != nil || m.retireCalls != 1 {
					t.Fatal(authority, err)
				}
			} else if err == nil {
				t.Fatal("unknown cleanup accepted")
			}
			inventory, inspectErr := f.snapshotter.QuotaInventory(context.Background())
			if inspectErr != nil {
				t.Fatal(inspectErr)
			}
			if len(inventory.Entries) != 1 {
				t.Fatal(inventory)
			}
			entry := inventory.Entries[0]
			if entry.NamespaceDelete != nil {
				if entry.NamespaceDelete.SchemaVersion != 2 || entry.NamespaceDelete.Graph.Layout != storagequota.CleanupNamespaceRuntimeRootfsV1 || entry.NamespaceDelete.Graph.UpperMode != 0755 {
					t.Fatal("metadata deletion lost original layout")
				}
			}
			count := m.retireCalls
			if _, err := f.snapshotter.RemoveNamespaceQuota(context.Background(), request, fence); err == nil || m.retireCalls != count {
				t.Fatal("same-instance replay accepted")
			}
			before := recoveryTree(t, f.snapshotter.intentRoot)
			if err := f.snapshotter.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewFileSnapshotterWithQuota(filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains, m)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if _, err := reopened.RemoveNamespaceQuota(context.Background(), request, fence); err == nil || m.retireCalls != count {
				t.Fatal("reopen acquired deleted original")
			}
			after := recoveryTree(t, reopened.intentRoot)
			if !reflect.DeepEqual(before, after) {
				t.Fatal("reopen changed controls")
			}
		})
	}
}

// TestQuotaRuntimeRootfsInventoryCloneIsDetached keeps newly nested metadata
// from exposing a writable pointer into retained deletion/release observations.
func TestQuotaRuntimeRootfsInventoryCloneIsDetached(t *testing.T) {
	_, _, _, fence := runtimeNamespaceCleanupFixture(t)
	entry := QuotaInventoryEntry{NamespaceDelete: &QuotaNamespaceDeleteOriginal{References: fence.refs}}
	cloned := entry.Clone()
	cloned.NamespaceDelete.References.RuntimeRootfs.Data.Inode++
	if entry.NamespaceDelete.References.RuntimeRootfs.Data.Inode != fence.refs.RuntimeRootfs.Data.Inode || cloned.NamespaceDelete.References.RuntimeRootfs.Data.Inode == entry.NamespaceDelete.References.RuntimeRootfs.Data.Inode {
		t.Fatal("inventory metadata clone aliases original")
	}
}

// TestQuotaRuntimeRootfsTransitionUnknownIsIrreversible exercises durable intent,
// callback effects, actual quota readback and FD Close failures, then proves both
// same-instance retry and read-only reopen cannot reactivate that source.
func TestQuotaRuntimeRootfsTransitionUnknownIsIrreversible(t *testing.T) {
	for _, fault := range []string{"intent-sync", "before-effect", "after-effect", "wrong-observation", "quota-readback", "data-close", "ready-sync", "cancel-after-effect"} {
		t.Run(fault, func(t *testing.T) {
			f, m, request, fence := runtimeNamespaceFixture(t, false)
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			stage, _ := f.snapshotter.stablePaths(control)
			failure := errors.New("fixed rootfs original uncertain")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls, closes := 0, 0
			syncOriginal := f.snapshotter.syncDirectoryFn
			hit := false
			f.snapshotter.syncDirectoryFn = func(path string) error {
				err := syncOriginal(path)
				if !hit && path == control.Directory {
					_, intentErr := os.Stat(filepath.Join(path, "namespace-rootfs-intent.json"))
					_, readyErr := os.Stat(filepath.Join(path, "namespace-rootfs-ready.json"))
					if fault == "intent-sync" && intentErr == nil || fault == "ready-sync" && readyErr == nil {
						hit = true
						return errors.Join(err, failure)
					}
				}
				return err
			}
			action := func(intent QuotaNamespaceRootfsIntent) (QuotaNamespaceRuntimeRootfs, error) {
				calls++
				if fault == "before-effect" {
					return QuotaNamespaceRuntimeRootfs{}, failure
				}
				if err := os.Chmod(filepath.Join(stage, "upper"), 0755); err != nil {
					return QuotaNamespaceRuntimeRootfs{}, err
				}
				if fault == "after-effect" {
					return QuotaNamespaceRuntimeRootfs{}, failure
				}
				value := *fence.refs.RuntimeRootfs
				if fault == "wrong-observation" {
					value.Data.Inode++
				}
				if fault == "quota-readback" {
					m.readbackError = failure
				}
				if fault == "cancel-after-effect" {
					cancel()
				}
				return value, nil
			}
			closeFile := func(file *os.File) error {
				closes++
				err := file.Close()
				if fault == "data-close" && closes == 1 {
					return errors.Join(err, failure)
				}
				return err
			}
			value, err := f.snapshotter.withQuotaNamespaceFixedRootfs(ctx, f.request, action, closeFile)
			if err == nil || value != (QuotaNamespaceRuntimeRootfs{}) {
				t.Fatal("uncertain metadata published", value, err)
			}
			f.snapshotter.syncDirectoryFn = syncOriginal
			m.readbackError = nil
			beforeCalls := calls
			if _, err := f.snapshotter.WithQuotaNamespaceFixedRootfs(context.Background(), f.request, action); err == nil || calls != beforeCalls {
				t.Fatal("same-instance repeated metadata effect")
			}
			if _, err := f.snapshotter.RemoveNamespaceQuota(context.Background(), request, fence); err == nil || m.retireCalls != 0 {
				t.Fatal("unknown metadata acquired cleanup")
			}
			inventory, err := f.snapshotter.QuotaInventory(context.Background())
			if err != nil || len(inventory.Entries) != 1 || inventory.Entries[0].NamespaceRootfsIntent == nil {
				t.Fatal("unknown metadata not retained for read-only inspection", err)
			}
			if fault == "intent-sync" && calls != 0 || fault == "data-close" && closes != 3 {
				t.Fatal("fault did not hit intended predecessor/Close boundary", calls, closes)
			}
			before := recoveryTree(t, f.snapshotter.intentRoot)
			if err := f.snapshotter.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewFileSnapshotterWithQuota(filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains, m)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if _, err := reopened.WithQuotaNamespaceFixedRootfs(context.Background(), f.request, action); err == nil || calls != beforeCalls {
				t.Fatal("reopen reacquired original metadata lifetime")
			}
			if !reflect.DeepEqual(before, recoveryTree(t, reopened.intentRoot)) {
				t.Fatal("read-only reopen changed unknown originals")
			}
		})
	}
}

// TestQuotaRuntimeRootfsConcurrentTransitionHasOneEffect holds a real Snapshot
// creator lock while a second caller races; only the original action runs, and
// a completed metadata prefix cannot be prepared again under the same key.
func TestQuotaRuntimeRootfsConcurrentTransitionHasOneEffect(t *testing.T) {
	f, _, _, fence := runtimeNamespaceFixture(t, false)
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	stage, _ := f.snapshotter.stablePaths(control)
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 2)
	var calls atomic.Int32
	action := func(intent QuotaNamespaceRootfsIntent) (QuotaNamespaceRuntimeRootfs, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		if err := os.Chmod(filepath.Join(stage, "upper"), 0755); err != nil {
			return QuotaNamespaceRuntimeRootfs{}, err
		}
		return *fence.refs.RuntimeRootfs, nil
	}
	go func() {
		_, err := f.snapshotter.WithQuotaNamespaceFixedRootfs(context.Background(), f.request, action)
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("first metadata call failed before action", err)
	case <-time.After(10 * time.Second):
		t.Fatal("metadata action did not acquire original lock")
	}
	go func() {
		_, err := f.snapshotter.WithQuotaNamespaceFixedRootfs(context.Background(), f.request, action)
		done <- err
	}()
	close(release)
	first, second := <-done, <-done
	if (first == nil) == (second == nil) || calls.Load() != 1 {
		t.Fatal("metadata effect not single-owner", first, second, calls.Load())
	}
}

// TestQuotaRuntimeRootfsReadOnlyPartialModeIsNarrow preserves exactly the two
// reachable upper modes of a failed metadata transition and rejects unrelated
// permission, work, inode or extra-name changes during discovery.
func TestQuotaRuntimeRootfsReadOnlyPartialModeIsNarrow(t *testing.T) {
	for _, fault := range []string{"0700", "0755", "0777", "work", "extra"} {
		t.Run(fault, func(t *testing.T) {
			f, _, _, _ := runtimeNamespaceFixture(t, false)
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			stage, _ := f.snapshotter.stablePaths(control)
			_, err = f.snapshotter.WithQuotaNamespaceFixedRootfs(context.Background(), f.request, func(QuotaNamespaceRootfsIntent) (QuotaNamespaceRuntimeRootfs, error) {
				mode := os.FileMode(0700)
				if fault == "0755" {
					mode = 0755
				}
				if fault == "0777" {
					mode = 0777
				}
				if err := os.Chmod(filepath.Join(stage, "upper"), mode); err != nil {
					t.Fatal(err)
				}
				if fault == "work" {
					if err := os.Chmod(filepath.Join(stage, "work"), 0755); err != nil {
						t.Fatal(err)
					}
				}
				if fault == "extra" {
					if err := os.WriteFile(filepath.Join(stage, "foreign"), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				return QuotaNamespaceRuntimeRootfs{}, errors.New("effect response lost")
			})
			if err == nil {
				t.Fatal("fault absent")
			}
			_, err = f.snapshotter.QuotaInventory(context.Background())
			if fault == "0700" || fault == "0755" {
				if err != nil {
					t.Fatal("read-only partial original lost", err)
				}
			} else if err == nil {
				t.Fatal("unknown partial graph accepted")
			}
		})
	}
}

// TestQuotaRuntimeRootfsOriginalReadUnknownCannotRetry models a real completed
// original read whose temporary Close response is lost. Restored readability
// does not reacquire this same-instance birth or permit old-layout cleanup.
func TestQuotaRuntimeRootfsOriginalReadUnknownCannotRetry(t *testing.T) {
	f, m, request, fence := runtimeNamespaceFixture(t, false)
	reads, effects := 0, 0
	failure := errors.New("original control temporary Close response unknown")
	read := func(ctx context.Context, key string) (*stableControl, error) {
		reads++
		value, err := f.snapshotter.readStableControl(ctx, key)
		return value, errors.Join(err, failure)
	}
	action := func(QuotaNamespaceRootfsIntent) (QuotaNamespaceRuntimeRootfs, error) {
		effects++
		return *fence.refs.RuntimeRootfs, nil
	}
	_, err := f.snapshotter.withQuotaNamespaceFixedRootfsOriginal(context.Background(), f.request, action, func(file *os.File) error { return file.Close() }, read)
	if !errors.Is(err, failure) || reads != 1 || effects != 0 {
		t.Fatal("original read failure did not fence metadata", err, reads, effects)
	}
	if _, err := f.snapshotter.WithQuotaNamespaceFixedRootfs(context.Background(), f.request, action); err == nil || effects != 0 {
		t.Fatal("temporary original failure reopened metadata")
	}
	if _, err := f.snapshotter.RemoveNamespaceQuota(context.Background(), request, fence); err == nil || m.retireCalls != 0 {
		t.Fatal("unknown metadata original reached retirement")
	}
	inventory, err := f.snapshotter.QuotaInventory(context.Background())
	if err != nil || len(inventory.Entries) != 1 || inventory.Entries[0].NamespaceRootfsIntent != nil {
		t.Fatal("read-only original prefix lost", err)
	}
}
