//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// namespaceSourceFixture uses actual ordinary files and locks, injecting only
// ext4/quota identity facts and the namespace observation; it never mounts.
func namespaceSourceFixture(t *testing.T) (*quotaCreatorFixture, quotaNamespaceSourceOps, QuotaNamespaceOwnerOriginal, isolation.BorrowedMountObservation, QuotaNamespaceFileIdentity) {
	t.Helper()
	f := newQuotaCreatorFixture(t)
	f.snapshotter.quotaManager = &quotaPublishedManager{quotaCancelManager: &quotaCancelManager{quotaCreatorManager: f.manager}}
	aliases := make(map[*os.File]bool)
	ops := quotaNamespaceSourceOps{identity: func(file *os.File) (QuotaNamespaceFileIdentity, error) {
		facts, err := f.manager.facts(file)
		id := QuotaNamespaceFileIdentity{Device: facts.Device, Inode: facts.Identity.Inode, Generation: facts.Identity.Generation, MountID: facts.MountID, UniqueMountID: 789, Mode: facts.Mode, UID: facts.UID, GID: facts.GID, Magic: unix.EXT4_SUPER_MAGIC}
		if aliases[file] {
			id.MountID += 1000
			id.UniqueMountID += 1000
		}
		return id, err
	}, host: func() (isolation.MountNamespaceIdentity, error) {
		return isolation.MountNamespaceIdentity{Device: 11, Inode: 12}, nil
	}, close: func(file *os.File) error { delete(aliases, file); return file.Close() }, openAlias: func(_ int, path string) (*os.File, error) {
		file, err := openRootAccessDirectory(path)
		if err == nil {
			aliases[file] = true
		}
		return file, err
	}}
	owner := QuotaNamespaceOwnerOriginal{BootID: f.request.Reservation.Epoch.BootID, Init: isolation.ProcessEvidence{PID: 42, BootID: f.request.Reservation.Epoch.BootID, StartTime: 55, CgroupPath: "/fixture/attempt", Executable: "/trusted/init"}, Namespace: isolation.MountNamespaceIdentity{Device: 21, Inode: 22}, Root: isolation.MountRootIdentity{Device: 1, Inode: 2, MountID: 3}, Allocation: f.request.Reservation.Intent, PinBirth: []byte(`{"phase":"birth","fixture_only":true}`), PrivateCheckpoint: []byte(`{"phase":"private","fixture_only":true}`)}
	observed := isolation.BorrowedMountObservation{Namespace: owner.Namespace, Root: owner.Root, ThreadID: 123}
	bare := QuotaNamespaceFileIdentity{Device: 7, Inode: 8, MountID: 9, UniqueMountID: 10, Mode: unix.S_IFDIR | 0700, Magic: unix.EXT4_SUPER_MAGIC}
	return f, ops, owner, observed, bare
}

// fakeNamespaceSourceSession supplies deterministic source-namespace facts only;
// it cannot be passed to the exported entry point or execute setns/mount.
type fakeNamespaceSourceSession struct {
	source    *QuotaNamespaceSource
	observed  isolation.BorrowedMountObservation
	read      func() ([]byte, error)
	rootClose error
}

// Observe returns the injected thread identity for source ordering tests.
func (session *fakeNamespaceSourceSession) Observe(context.Context) (isolation.BorrowedMountObservation, error) {
	return session.observed, nil
}

// WithRoot models synchronous ownership and a final root-close response loss.
func (session *fakeNamespaceSourceSession) WithRoot(ctx context.Context, root isolation.MountRootIdentity, action func(int) error) error {
	if root != session.observed.Root {
		return ErrConflict
	}
	return errors.Join(action(0), session.rootClose)
}

// ReadMountInfo lists distinct alias mounts, retaining a separate session root.
func (session *fakeNamespaceSourceSession) ReadMountInfo(context.Context) ([]byte, error) {
	if session.read != nil {
		return session.read()
	}
	root := session.observed.Root
	var result strings.Builder
	fmt.Fprintf(&result, "%d 1 %d:%d / / rw - ext4 /dev/root rw\n", root.MountID, unix.Major(root.Device), unix.Minor(root.Device))
	seen := map[uint64]bool{}
	for _, id := range session.source.identities {
		if !seen[id.MountID] {
			fmt.Fprintf(&result, "%d %d %d:%d / /source-%d rw,nosuid,nodev - ext4 /dev/data rw\n", id.MountID+1000, root.MountID, unix.Major(id.Device), unix.Minor(id.Device), id.MountID)
			seen[id.MountID] = true
		}
	}
	return []byte(result.String()), nil
}

// namespaceSourceSession constructs the private fake around originals already
// acquired by the real fresh creator; no synthetic capability is exported.
func namespaceSourceSession(source *QuotaNamespaceSource, observed isolation.BorrowedMountObservation) *fakeNamespaceSourceSession {
	return &fakeNamespaceSourceSession{source: source, observed: observed}
}

// namespaceSourceTestEffect requires the durable prepared record before its
// injected effect, returning synthetic overlay facts rather than kernel proof.
func namespaceSourceTestEffect(t *testing.T, source *QuotaNamespaceSource, calls *int, fail error) func([3]*os.File) (QuotaNamespaceMount, error) {
	t.Helper()
	return func(files [3]*os.File) (QuotaNamespaceMount, error) {
		*calls++
		control, err := source.owner.readStableControl(context.Background(), source.control.Intent.SnapshotKey)
		if err != nil || control.Quota.NamespacePrepared == nil || control.Quota.NamespaceComplete != nil {
			t.Fatalf("effect preceded durable gate: %v", err)
		}
		if control.Quota.NamespacePrepared.SchemaVersion != 2 || control.Quota.NamespacePrepared.Borrowed == nil || control.Quota.NamespacePrepared.Sources != source.identities {
			t.Fatal("prepared gate replaced original source authority")
		}
		for i, file := range files {
			if file == source.files[i] {
				t.Fatal("effect received host source descriptor")
			}
			if _, err := file.Stat(); err != nil {
				t.Fatal(err)
			}
		}
		return QuotaNamespaceMount{Target: "/target", Identity: QuotaNamespaceFileIdentity{Device: 70, Inode: 80, MountID: 90, UniqueMountID: 100, Mode: unix.S_IFDIR | 0700, Magic: unix.OVERLAYFS_SUPER_MAGIC}, MountInfo: "90 3 0:70 / /target rw,nosuid,nodev - overlay overlay rw"}, fail
	}
}

// TestQuotaNamespaceSourceOneShotCompletion proves complete waits for every
// source close, copies inventory bytes, and cannot be reopened or host-published.
func TestQuotaNamespaceSourceOneShotCompletion(t *testing.T) {
	f, ops, owner, observed, bare := namespaceSourceFixture(t)
	calls := 0
	closes := 0
	actualClose := ops.close
	ops.close = func(file *os.File) error { closes++; return actualClose(file) }
	var retained *QuotaNamespaceSource
	complete, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(source *QuotaNamespaceSource) error {
		retained = source
		return source.consume(context.Background(), namespaceSourceSession(source, observed), owner, "/target", bare, namespaceSourceTestEffect(t, source, &calls, nil))
	}, ops)
	if err != nil || complete.Checksum == "" || calls != 1 || closes != 11 {
		t.Fatalf("one shot failed calls=%d closes=%d err=%v", calls, closes, err)
	}
	if err := retained.consume(context.Background(), nil, owner, "/target", bare, nil); err == nil {
		t.Fatal("expired capability accepted")
	}
	inventory, err := f.snapshotter.QuotaInventory(context.Background())
	if err != nil || len(inventory.Entries) != 1 {
		t.Fatal(err)
	}
	entry := inventory.Entries[0]
	if entry.IntentSchemaVersion != 5 || entry.PublishedPresent || entry.Publication != nil || entry.NamespaceOrigin == nil || entry.NamespacePrepared == nil || entry.NamespaceComplete == nil {
		t.Fatal("v5 inventory lost its protocol")
	}
	entry.NamespacePrepared.Owner.PinBirth[0] = '!'
	entry.NamespacePrepared.Borrowed.Sources[0].Inode++
	again, err := f.snapshotter.QuotaInventory(context.Background())
	if err != nil || again.Entries[0].NamespacePrepared.Owner.PinBirth[0] != '{' || again.Entries[0].NamespacePrepared.Borrowed.Sources[0].Inode == entry.NamespacePrepared.Borrowed.Sources[0].Inode {
		t.Fatal("inventory aliased originals", err)
	}
	before := recoveryTree(t, f.snapshotter.intentRoot)
	if _, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(*QuotaNamespaceSource) error { t.Fatal("existing key activated"); return nil }, ops); err == nil {
		t.Fatal("existing namespace key reopened")
	}
	if _, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request); err == nil {
		t.Fatal("namespace source converted to host publication")
	}
	if !reflect.DeepEqual(before, recoveryTree(t, f.snapshotter.intentRoot)) {
		t.Fatal("rejected replay mutated originals")
	}
	discovery, _ := openQuotaActivationFixture(t, f)
	if _, err := discovery.activate(context.Background(), f.manager, func(context.Context) error { t.Fatal("v5 activation reached allocator"); return nil }); err == nil {
		t.Fatal("v5 activated without owner recovery")
	}
}

// TestQuotaNamespaceSourceFaultsRetainUnknown covers response loss, missing
// effects, callback restoration failure and each original descriptor close.
func TestQuotaNamespaceSourceFaultsRetainUnknown(t *testing.T) {
	scenarios := []string{"prepared-write", "prepared-response", "effect-error", "callback-error", "no-effect", "close-1", "close-2", "close-3", "close-4", "close-5", "close-6", "close-7", "close-8", "close-9", "close-10", "close-11", "source-drift", "host-namespace", "wrong-thread"}
	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			f, ops, owner, observed, bare := namespaceSourceFixture(t)
			calls := 0
			failure := errors.New("injected namespace source failure")
			if scenario == "prepared-write" || scenario == "prepared-response" {
				f.snapshotter.stableWriteFn = func(path string, value any) error {
					if filepath.Base(path) == "namespace-prepared.json" && scenario == "prepared-write" {
						return failure
					}
					if err := writeExclusiveJSON(path, value); err != nil {
						return err
					}
					if filepath.Base(path) == "namespace-prepared.json" {
						return failure
					}
					return nil
				}
			}
			closeCount := 0
			nativeClose := ops.close
			ops.close = func(file *os.File) error {
				closeCount++
				err := nativeClose(file)
				if scenario == fmt.Sprintf("close-%d", closeCount) {
					err = errors.Join(err, failure)
				}
				return err
			}
			var retained *QuotaNamespaceSource
			_, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(source *QuotaNamespaceSource) error {
				retained = source
				if scenario == "no-effect" {
					return nil
				}
				if scenario == "host-namespace" {
					owner.Namespace = source.host
					observed.Namespace = source.host
				}
				if scenario == "wrong-thread" {
					observed.ThreadID = 0
				}
				if scenario == "source-drift" {
					source.identities[1].Generation++
				}
				var effectErr error
				if scenario == "effect-error" {
					effectErr = failure
				}
				err := source.consume(context.Background(), namespaceSourceSession(source, observed), owner, "/target", bare, namespaceSourceTestEffect(t, source, &calls, effectErr))
				if scenario == "callback-error" {
					return errors.Join(err, failure)
				}
				return err
			}, ops)
			if err == nil {
				t.Fatal("fault became success")
			}
			control, readErr := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if readErr != nil || control.Quota.NamespaceOrigin == nil || control.Quota.NamespaceComplete != nil {
				t.Fatalf("fault lost original or published completion: %v", readErr)
			}
			if (scenario == "prepared-write" || scenario == "prepared-response" || scenario == "host-namespace" || scenario == "source-drift" || scenario == "wrong-thread" || scenario == "no-effect") && calls != 0 {
				t.Fatal("rejected boundary reached effect")
			}
			if retained != nil && retained.active {
				t.Fatal("failed callback retained active source")
			}
			if _, err := f.snapshotter.QuotaInventory(context.Background()); err != nil {
				t.Fatalf("read-only discovery discarded partial v5: %v", err)
			}
			before := recoveryTree(t, f.snapshotter.intentRoot)
			if _, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(*QuotaNamespaceSource) error { t.Fatal("unknown key reactivated"); return nil }, ops); err == nil {
				t.Fatal("unknown key retry succeeded")
			}
			if !reflect.DeepEqual(before, recoveryTree(t, f.snapshotter.intentRoot)) {
				t.Fatal("unknown key retry changed originals")
			}
		})
	}
}

// TestQuotaNamespaceOriginCannotRepairLostIntent preserves the pre-intent
// interruption exactly and never reinitializes an origin-only control directory.
func TestQuotaNamespaceOriginCannotRepairLostIntent(t *testing.T) {
	f, ops, _, _, _ := namespaceSourceFixture(t)
	failure := errors.New("origin response lost")
	f.snapshotter.stableWriteFn = func(path string, value any) error {
		if err := writeExclusiveJSON(path, value); err != nil {
			return err
		}
		if filepath.Base(path) == "namespace-origin.json" {
			return failure
		}
		return nil
	}
	if _, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(*QuotaNamespaceSource) error { t.Fatal("partial origin reached callback"); return nil }, ops); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	dir := filepath.Join(f.snapshotter.intentRoot, snapshotDirectoryName(f.request.Key))
	if _, err := os.Stat(filepath.Join(dir, "namespace-origin.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "intent.json")); !os.IsNotExist(err) {
		t.Fatal("intent unexpectedly exists", err)
	}
	before := recoveryTree(t, f.snapshotter.intentRoot)
	f.snapshotter.stableWriteFn = nil
	if _, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(*QuotaNamespaceSource) error { return nil }, ops); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("lost intent repaired: %v", err)
	}
	if !reflect.DeepEqual(before, recoveryTree(t, f.snapshotter.intentRoot)) {
		t.Fatal("origin-only state changed")
	}
}

// TestQuotaNamespaceSourceRejectsHistoricalIncarnations prevents schema 2/3/4
// data from acquiring namespace-only birth, even with the same reservation.
func TestQuotaNamespaceSourceRejectsHistoricalIncarnations(t *testing.T) {
	for _, version := range []uint32{2, 3, 4} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			f, ops, _, _, _ := namespaceSourceFixture(t)
			if _, err := f.snapshotter.prepareQuotaVersion(context.Background(), f.request, version); err != nil {
				t.Fatal(err)
			}
			before := recoveryTree(t, f.snapshotter.intentRoot)
			if _, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(*QuotaNamespaceSource) error { t.Fatal("historical source adopted"); return nil }, ops); err == nil {
				t.Fatal("historical source migrated")
			}
			if !reflect.DeepEqual(before, recoveryTree(t, f.snapshotter.intentRoot)) {
				t.Fatal("historical source changed")
			}
		})
	}
}

// TestQuotaNamespaceSourceLateAsyncUseCannotComplete holds a leaked callback
// until its owner has returned, then proves it cannot consume or publish later.
func TestQuotaNamespaceSourceLateAsyncUseCannotComplete(t *testing.T) {
	f, ops, owner, observed, bare := namespaceSourceFixture(t)
	start := make(chan struct{})
	done := make(chan error, 1)
	calls := 0
	started := false
	_, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(source *QuotaNamespaceSource) error {
		started = true
		go func() {
			<-start
			done <- source.consume(context.Background(), namespaceSourceSession(source, observed), owner, "/target", bare, namespaceSourceTestEffect(t, source, &calls, nil))
		}()
		return nil
	}, ops)
	close(start)
	if !started {
		t.Fatalf("source callback setup failed before async test: %v", err)
	}
	if err == nil || <-done == nil || calls != 0 {
		t.Fatal("late asynchronous source use completed")
	}
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil || control.Quota.NamespacePrepared != nil || control.Quota.NamespaceComplete != nil {
		t.Fatal("late use wrote an effect record", err)
	}
}
