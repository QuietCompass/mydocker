//go:build linux && amd64

package filesystem

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"

	mountapi "mydocker/internal/mount"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
)

// ioGuardSnapshots lends controlled originals while holding the same mutex as
// its fake mutation methods; it models locking, not native filesystem identity.
type ioGuardSnapshots struct {
	*fakeSnapshotter
	files    [3]*os.File
	closeErr error
}

// WithIOSources retains the source guard through its synchronous borrower and
// models a consumed Close failure after the borrower returned.
func (source *ioGuardSnapshots) WithIOSources(ctx context.Context, key string, action func(snapshot.MountSpec, [3]*os.File) error) error {
	spec, err := source.Mounts(ctx, key)
	if err != nil {
		return err
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	return errors.Join(action(spec, source.files), source.closeErr)
}

// ioGuardMounts retains the original root and actual mutation mutex in this
// ordinary protocol fixture; no mount syscall or statx claim is made.
type ioGuardMounts struct {
	*fakeMountManager
	root     *os.File
	closeErr error
}

// WithIORoot rejects record substitution before exposing the borrowed root and
// keeps the mutation mutex held throughout the caller's critical section.
func (owner *ioGuardMounts) WithIORoot(_ context.Context, original mountapi.Record, action func(*os.File) error) error {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if !reflect.DeepEqual(owner.records[original.TargetID], original) {
		return errors.New("record changed")
	}
	return errors.Join(action(owner.root), owner.closeErr)
}

// TestIOStorageOwnerGuards checks real provider orchestration nests source and
// mount guards through the effect and releases all locks on callback/Close
// failures. Deterministic TryLock observations replace latency assertions.
func TestIOStorageOwnerGuards(t *testing.T) {
	for _, fault := range []string{"none", "callback", "source close", "mount close"} {
		t.Run(fault, func(t *testing.T) {
			f := newProviderFixture(t)
			receipt := f.acquireSnapshot(t)
			key, _, err := snapshotIdentity(receipt)
			if err != nil {
				t.Fatal(err)
			}
			value := f.snapshots.entries[key]
			value.SchemaVersion = 2
			value.RootAccess = &snapshot.RootAccessProof{Profile: snapshot.RootAccessProfile, Parent: snapshot.DirectoryIdentity{Name: ".", Device: 7, Inode: 10}, Upper: value.UpperIdentity, Work: value.WorkIdentity}
			f.snapshots.entries[key] = value
			receipt, err = newReceipt(f.owner, ownership.KindSnapshot, snapshotLocalID, receipt.Attributes, value)
			if err != nil {
				t.Fatal(err)
			}
			mounted := f.acquireOverlay(t, receipt)
			file, err := os.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			sources := &ioGuardSnapshots{fakeSnapshotter: f.snapshots, files: [3]*os.File{file, file, file}}
			mounts := &ioGuardMounts{fakeMountManager: f.mounts, root: file}
			failure := errors.New("injected uncertain borrower result")
			if fault == "source close" {
				sources.closeErr = failure
			}
			if fault == "mount close" {
				mounts.closeErr = failure
			}
			f.provider.snapshots = sources
			f.provider.mounts = mounts
			calls := 0
			err = f.provider.WithIOStorageSources(context.Background(), providerapi.IOStorageRequest{Owner: f.owner, AttemptID: f.attemptID, Snapshot: receipt, Overlay: mounted}, func(readback providerapi.IOStorageReadback) error {
				calls++
				if sources.mu.TryLock() {
					sources.mu.Unlock()
					t.Error("source guard released before effect")
				}
				if mounts.mu.TryLock() {
					mounts.mu.Unlock()
					t.Error("mount guard released before effect")
				}
				if f.provider.quotaLifecycle.TryLock() {
					f.provider.quotaLifecycle.Unlock()
					t.Error("provider lifecycle guard released before effect")
				}
				if readback.Files != sources.files || readback.OverlayRoot != file || readback.UpperPath != value.UpperDir || readback.WorkPath != value.WorkDir {
					t.Error("borrowed source projection changed")
				}
				if fault == "callback" {
					return failure
				}
				return nil
			})
			if calls != 1 {
				t.Fatal("effect was skipped or repeated", calls, err)
			}
			if fault == "none" && err != nil || fault != "none" && !errors.Is(err, failure) {
				t.Fatal("lost original failure", err)
			}
			if !sources.mu.TryLock() {
				t.Fatal("source guard leaked")
			}
			sources.mu.Unlock()
			if !mounts.mu.TryLock() {
				t.Fatal("mount guard leaked")
			}
			mounts.mu.Unlock()
			if !f.provider.quotaLifecycle.TryLock() {
				t.Fatal("lifecycle guard leaked")
			}
			f.provider.quotaLifecycle.Unlock()
		})
	}
}
