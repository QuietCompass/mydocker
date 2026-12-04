package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/unpack"
)

const (
	testChainID      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testOtherChainID = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// fakeChainStore models the verified immutable-parent boundary while recording every Verify/Get call.
type fakeChainStore struct {
	mu          sync.Mutex
	chains      map[string]unpack.Chain
	verifyErr   error
	getErr      error
	verifyCalls int
	getCalls    int
}

// Verify records parent validation and returns only an explicitly injected error or a not-found result.
func (store *fakeChainStore) Verify(_ context.Context, chainID string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.verifyCalls++
	if store.verifyErr != nil {
		return store.verifyErr
	}
	if _, found := store.chains[chainID]; !found {
		return unpack.ErrNotFound
	}
	return nil
}

// Get records parent resolution and returns a copy of one immutable test chain.
func (store *fakeChainStore) Get(_ context.Context, chainID string) (unpack.Chain, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.getCalls++
	if store.getErr != nil {
		return unpack.Chain{}, store.getErr
	}
	chain, found := store.chains[chainID]
	if !found {
		return unpack.Chain{}, unpack.ErrNotFound
	}
	return chain, nil
}

// calls reports synchronized parent-boundary call counts for assertions that both verification stages ran.
func (store *fakeChainStore) calls() (int, int) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.verifyCalls, store.getCalls
}

// newTestSnapshotter creates private snapshot and lower roots with two verified parent identities.
func newTestSnapshotter(t *testing.T) (*FileSnapshotter, *fakeChainStore, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("make snapshot root private: %v", err)
	}
	firstLower := filepath.Join(t.TempDir(), "first-lower")
	secondLower := filepath.Join(t.TempDir(), "second-lower")
	for _, lower := range []string{firstLower, secondLower} {
		if err := os.Mkdir(lower, 0o700); err != nil {
			t.Fatalf("create lower rootfs %q: %v", lower, err)
		}
	}
	store := &fakeChainStore{chains: map[string]unpack.Chain{
		testChainID:      {ID: testChainID, RootFS: firstLower},
		testOtherChainID: {ID: testOtherChainID, RootFS: secondLower},
	}}
	snapshotter, err := NewFileSnapshotter(root, store)
	if err != nil {
		t.Fatalf("new snapshotter: %v", err)
	}
	return snapshotter, store, root
}

// prepareTestSnapshot publishes the conventional fixture and fails the calling test on any setup error.
func prepareTestSnapshot(t *testing.T, snapshotter *FileSnapshotter) Snapshot {
	t.Helper()
	snapshot, err := snapshotter.Prepare(context.Background(), "snapshot-one", testChainID, domain.AttemptID("attempt/one"))
	if err != nil {
		t.Fatalf("prepare snapshot: %v", err)
	}
	return snapshot
}

// TestNewFileSnapshotterRejectsUnsafeRoots verifies only a clean, real, exact-0700, current-user root is accepted.
func TestNewFileSnapshotterRejectsUnsafeRoots(t *testing.T) {
	lower := filepath.Join(t.TempDir(), "lower")
	if err := os.Mkdir(lower, 0o700); err != nil {
		t.Fatalf("create lower: %v", err)
	}
	store := &fakeChainStore{chains: map[string]unpack.Chain{testChainID: {ID: testChainID, RootFS: lower}}}
	private := t.TempDir()
	if err := os.Chmod(private, 0o700); err != nil {
		t.Fatalf("make root private: %v", err)
	}
	shared := t.TempDir()
	if err := os.Chmod(shared, 0o755); err != nil {
		t.Fatalf("make shared root: %v", err)
	}
	symlink := filepath.Join(t.TempDir(), "snapshot-link")
	if err := os.Symlink(private, symlink); err != nil {
		t.Fatalf("create root symlink: %v", err)
	}
	for name, root := range map[string]string{
		"empty":    "",
		"relative": "relative",
		"root":     string(filepath.Separator),
		"dirty":    private + string(filepath.Separator) + ".",
		"shared":   shared,
		"symlink":  symlink,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewFileSnapshotter(root, store); err == nil {
				t.Fatalf("NewFileSnapshotter(%q) unexpectedly succeeded", root)
			}
		})
	}
	if _, err := NewFileSnapshotter(private, nil); err == nil {
		t.Fatal("nil chain store unexpectedly succeeded")
	}
}

// TestNewFileSnapshotterRequiresDurableFixedLayout verifies creation and reopening both synchronize the managed parent.
func TestNewFileSnapshotterRequiresDurableFixedLayout(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("make root private: %v", err)
	}
	lower := filepath.Join(t.TempDir(), "lower")
	if err := os.Mkdir(lower, 0o700); err != nil {
		t.Fatalf("create lower: %v", err)
	}
	store := &fakeChainStore{chains: map[string]unpack.Chain{testChainID: {ID: testChainID, RootFS: lower}}}
	_, err := newFileSnapshotter(root, store, func(path string) error {
		if path == root {
			return errors.New("injected root sync failure")
		}
		return nil
	}, publishNoReplace)
	if !errors.Is(err, ErrDurability) {
		t.Fatalf("constructor error = %v, want ErrDurability", err)
	}
	for _, child := range []string{"snapshots", ".staging"} {
		if err := validateOwnedDirectory(filepath.Join(root, child)); err != nil {
			t.Fatalf("fixed child %q after uncertain construction: %v", child, err)
		}
	}
	syncCalls := 0
	if _, err := newFileSnapshotter(root, store, func(path string) error {
		if path == root {
			syncCalls++
		}
		return nil
	}, publishNoReplace); err != nil {
		t.Fatalf("reopen managed layout: %v", err)
	}
	if syncCalls != 1 {
		t.Fatalf("reopen root sync calls = %d, want 1", syncCalls)
	}
}

// TestNewFileSnapshotterRejectsSymlinkManagedChild verifies a fixed child cannot redirect snapshot writes.
func TestNewFileSnapshotterRejectsSymlinkManagedChild(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("make root private: %v", err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "snapshots")); err != nil {
		t.Fatalf("create managed-child symlink: %v", err)
	}
	lower := filepath.Join(t.TempDir(), "lower")
	if err := os.Mkdir(lower, 0o700); err != nil {
		t.Fatalf("create lower: %v", err)
	}
	store := &fakeChainStore{chains: map[string]unpack.Chain{testChainID: {ID: testChainID, RootFS: lower}}}
	if _, err := NewFileSnapshotter(root, store); err == nil {
		t.Fatal("symlink managed child unexpectedly succeeded")
	}
}

// TestPreparePublishesVerifiedSnapshotAndStructuredMounts verifies fresh v2 permissions, owner identities, parent validation, and path structure.
func TestPreparePublishesVerifiedSnapshotAndStructuredMounts(t *testing.T) {
	snapshotter, store, root := newTestSnapshotter(t)
	snapshot := prepareTestSnapshot(t, snapshotter)
	if snapshot.SchemaVersion != metadataSchemaVersion || snapshot.Key != "snapshot-one" || snapshot.ParentChainID != testChainID ||
		snapshot.AttemptID != domain.AttemptID("attempt/one") || snapshot.State != StatePrepared {
		t.Fatalf("snapshot identity = %+v", snapshot)
	}
	if snapshot.UpperIdentity.Name != "upper" || snapshot.WorkIdentity.Name != "work" || snapshot.UpperDir == snapshot.WorkDir {
		t.Fatalf("writable directory identities = %+v / %+v", snapshot.UpperIdentity, snapshot.WorkIdentity)
	}
	if err := validateRootAccess(filepath.Dir(snapshot.UpperDir), snapshot.RootAccess); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{filepath.Dir(snapshot.UpperDir), snapshot.WorkDir} {
		if err := validateOwnedDirectory(directory); err != nil {
			t.Fatalf("validate writable directory %q: %v", directory, err)
		}
	}
	metadata, err := readPrepared(filepath.Dir(snapshot.UpperDir))
	if err != nil {
		t.Fatalf("read durable prepared metadata: %v", err)
	}
	if metadata.SchemaVersion != metadataSchemaVersion || metadata.Upper != snapshot.UpperIdentity || metadata.Work != snapshot.WorkIdentity {
		t.Fatalf("durable metadata = %+v", metadata)
	}
	stagingEntries, err := os.ReadDir(filepath.Join(root, ".staging"))
	if err != nil || len(stagingEntries) != 0 {
		t.Fatalf("staging entries after publish = %v, %v", stagingEntries, err)
	}
	mount, err := snapshotter.Mounts(context.Background(), snapshot.Key)
	if err != nil {
		t.Fatalf("resolve mounts: %v", err)
	}
	if mount.Filesystem != FilesystemOverlay || mount.SnapshotKey != snapshot.Key || mount.ParentChainID != testChainID ||
		mount.AttemptID != snapshot.AttemptID || len(mount.LowerDirs) != 1 || mount.LowerDirs[0] != store.chains[testChainID].RootFS ||
		mount.UpperDir != snapshot.UpperDir || mount.WorkDir != snapshot.WorkDir || len(mount.Options) != 0 {
		t.Fatalf("mount spec = %+v", mount)
	}
	verifyCalls, getCalls := store.calls()
	if verifyCalls == 0 || getCalls == 0 {
		t.Fatalf("parent calls verify/get = %d/%d, want both nonzero", verifyCalls, getCalls)
	}
}

// TestPrepareReplayAndConflict verifies exact retries reuse inodes while parent or owner changes fail closed.
func TestPrepareReplayAndConflict(t *testing.T) {
	snapshotter, _, _ := newTestSnapshotter(t)
	first := prepareTestSnapshot(t, snapshotter)
	replayed, err := snapshotter.Prepare(context.Background(), first.Key, testChainID, first.AttemptID)
	if err != nil {
		t.Fatalf("replay exact snapshot: %v", err)
	}
	if replayed.UpperIdentity != first.UpperIdentity || replayed.WorkIdentity != first.WorkIdentity {
		t.Fatalf("replay changed writable identities: first=%+v/%+v replay=%+v/%+v",
			first.UpperIdentity, first.WorkIdentity, replayed.UpperIdentity, replayed.WorkIdentity)
	}
	if _, err := snapshotter.Prepare(context.Background(), first.Key, testOtherChainID, first.AttemptID); !errors.Is(err, ErrConflict) {
		t.Fatalf("different parent error = %v, want ErrConflict", err)
	}
	if _, err := snapshotter.Prepare(context.Background(), first.Key, testChainID, domain.AttemptID("attempt/two")); !errors.Is(err, ErrConflict) {
		t.Fatalf("different owner error = %v, want ErrConflict", err)
	}
}

// TestPrepareConcurrentReplayPublishesOneIdentity verifies same-key races never replace or multiply prepared snapshots.
func TestPrepareConcurrentReplayPublishesOneIdentity(t *testing.T) {
	snapshotter, _, root := newTestSnapshotter(t)
	const workers = 24
	results := make(chan Snapshot, workers)
	errorsSeen := make(chan error, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			snapshot, err := snapshotter.Prepare(context.Background(), "snapshot-race", testChainID, domain.AttemptID("attempt/race"))
			if err != nil {
				errorsSeen <- err
				return
			}
			results <- snapshot
		}()
	}
	group.Wait()
	close(results)
	close(errorsSeen)
	for err := range errorsSeen {
		t.Fatalf("concurrent Prepare: %v", err)
	}
	var expected DirectoryIdentity
	count := 0
	for snapshot := range results {
		count++
		if expected == (DirectoryIdentity{}) {
			expected = snapshot.UpperIdentity
		}
		if snapshot.UpperIdentity != expected {
			t.Fatalf("concurrent replay identities differ: %v and %v", expected, snapshot.UpperIdentity)
		}
	}
	if count != workers {
		t.Fatalf("successful concurrent results = %d, want %d", count, workers)
	}
	published, err := os.ReadDir(filepath.Join(root, "snapshots"))
	if err != nil || len(published) != 1 {
		t.Fatalf("published entries = %v, %v", published, err)
	}
}

// TestPrepareRejectsTraversalAndInvalidIdentities verifies malformed input cannot create staging or published state.
func TestPrepareRejectsTraversalAndInvalidIdentities(t *testing.T) {
	snapshotter, _, root := newTestSnapshotter(t)
	invalidKeys := []string{"", "../escape", "/absolute", `back\\slash`, "has space", "line\nbreak", string([]byte{0xff}), string(make([]byte, 257))}
	for _, key := range invalidKeys {
		if _, err := snapshotter.Prepare(context.Background(), key, testChainID, domain.AttemptID("attempt-safe")); err == nil {
			t.Fatalf("invalid key %q unexpectedly succeeded", key)
		}
	}
	if _, err := snapshotter.Prepare(context.Background(), "snapshot-safe", "sha256:short", domain.AttemptID("attempt-safe")); err == nil {
		t.Fatal("invalid parent digest unexpectedly succeeded")
	}
	if _, err := snapshotter.Prepare(context.Background(), "snapshot-safe", testChainID, domain.AttemptID("attempt with space")); err == nil {
		t.Fatal("invalid Attempt owner unexpectedly succeeded")
	}
	for _, child := range []string{"snapshots", ".staging"} {
		entries, err := os.ReadDir(filepath.Join(root, child))
		if err != nil || len(entries) != 0 {
			t.Fatalf("%s entries after rejected inputs = %v, %v", child, entries, err)
		}
	}
}

// TestPrepareRejectsUnverifiedOrUnsafeParent verifies Verify/Get failures and path-shaped parent results stop before publication.
func TestPrepareRejectsUnverifiedOrUnsafeParent(t *testing.T) {
	snapshotter, store, root := newTestSnapshotter(t)
	store.verifyErr = errors.New("injected verification failure")
	if _, err := snapshotter.Prepare(context.Background(), "snapshot-parent", testChainID, domain.AttemptID("attempt-parent")); err == nil {
		t.Fatal("parent verification failure unexpectedly succeeded")
	}
	store.verifyErr = nil
	outside := t.TempDir()
	link := filepath.Join(t.TempDir(), "lower-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("create lower symlink: %v", err)
	}
	store.chains[testChainID] = unpack.Chain{ID: testChainID, RootFS: link}
	if _, err := snapshotter.Prepare(context.Background(), "snapshot-parent", testChainID, domain.AttemptID("attempt-parent")); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("symlink parent error = %v, want ErrCorrupt", err)
	}
	store.chains[testChainID] = unpack.Chain{ID: testOtherChainID, RootFS: outside}
	if _, err := snapshotter.Prepare(context.Background(), "snapshot-parent", testChainID, domain.AttemptID("attempt-parent")); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("mismatched parent error = %v, want ErrCorrupt", err)
	}
	entries, err := os.ReadDir(filepath.Join(root, "snapshots"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("published entries after unsafe parents = %v, %v", entries, err)
	}
}

// TestGetRejectsLayoutModeIdentityAndMetadataTampering verifies fresh v2 paths, permissions and metadata cannot be replaced by apparently owned alternatives.
func TestGetRejectsLayoutModeIdentityAndMetadataTampering(t *testing.T) {
	for name, tamper := range map[string]func(*testing.T, Snapshot){
		"upper mode": func(t *testing.T, snapshot Snapshot) {
			if err := os.Chmod(snapshot.UpperDir, 0o700); err != nil {
				t.Fatalf("tamper upper mode: %v", err)
			}
		},
		"upper inode": func(t *testing.T, snapshot Snapshot) {
			old := snapshot.UpperDir + ".old"
			if err := os.Rename(snapshot.UpperDir, old); err != nil {
				t.Fatalf("rename original upper: %v", err)
			}
			if err := os.Mkdir(snapshot.UpperDir, 0o700); err != nil {
				t.Fatalf("replace upper directory: %v", err)
			}
		},
		"owner hard link": func(t *testing.T, snapshot Snapshot) {
			owner := filepath.Join(filepath.Dir(snapshot.UpperDir), "owner.json")
			if err := os.Link(owner, filepath.Join(t.TempDir(), "owner-link")); err != nil {
				t.Fatalf("hard-link owner metadata: %v", err)
			}
		},
		"extra layout entry": func(t *testing.T, snapshot Snapshot) {
			if err := os.WriteFile(filepath.Join(filepath.Dir(snapshot.UpperDir), "unexpected"), []byte("foreign"), 0o600); err != nil {
				t.Fatalf("add unexpected layout entry: %v", err)
			}
		},
		"metadata schema": func(t *testing.T, snapshot Snapshot) {
			directory := filepath.Dir(snapshot.UpperDir)
			metadata, err := readPrepared(directory)
			if err != nil {
				t.Fatalf("read metadata before tamper: %v", err)
			}
			if err := os.Remove(filepath.Join(directory, "metadata.json")); err != nil {
				t.Fatalf("remove original metadata: %v", err)
			}
			metadata.SchemaVersion = 3
			if err := writePrepared(directory, metadata); err != nil {
				t.Fatalf("write unknown-schema metadata: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			snapshotter, _, _ := newTestSnapshotter(t)
			snapshot := prepareTestSnapshot(t, snapshotter)
			tamper(t, snapshot)
			if _, err := snapshotter.Get(context.Background(), snapshot.Key); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Get after tamper error = %v, want ErrCorrupt", err)
			}
		})
	}
}

// TestUsageCountsWritableUniqueInodesOnly verifies hard links do not inflate usage and the shared lower is excluded.
func TestUsageCountsWritableUniqueInodesOnly(t *testing.T) {
	snapshotter, store, _ := newTestSnapshotter(t)
	lowerPayload := filepath.Join(store.chains[testChainID].RootFS, "large-lower")
	if err := os.WriteFile(lowerPayload, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatalf("write lower payload: %v", err)
	}
	snapshot := prepareTestSnapshot(t, snapshotter)
	payload := filepath.Join(snapshot.UpperDir, "payload")
	if err := os.WriteFile(payload, []byte("unique writable bytes"), 0o600); err != nil {
		t.Fatalf("write upper payload: %v", err)
	}
	if err := os.Link(payload, filepath.Join(snapshot.UpperDir, "payload-link")); err != nil {
		t.Fatalf("hard-link upper payload: %v", err)
	}
	usage, err := snapshotter.Usage(context.Background(), snapshot.Key)
	if err != nil {
		t.Fatalf("snapshot usage: %v", err)
	}
	if usage.Inodes != 2 {
		t.Fatalf("unique writable inodes = %d, want upper root + payload = 2", usage.Inodes)
	}
	if usage.ApparentBytes >= 1<<20 {
		t.Fatalf("apparent bytes %d unexpectedly include shared lower payload", usage.ApparentBytes)
	}
	payloadInfo, err := os.Lstat(payload)
	if err != nil {
		t.Fatalf("stat upper payload: %v", err)
	}
	upperInfo, err := os.Lstat(snapshot.UpperDir)
	if err != nil {
		t.Fatalf("stat upper root: %v", err)
	}
	expectedApparent := uint64(payloadInfo.Sys().(*syscall.Stat_t).Size + upperInfo.Sys().(*syscall.Stat_t).Size)
	if usage.ApparentBytes != expectedApparent {
		t.Fatalf("apparent bytes = %d, want unique-inode sum %d", usage.ApparentBytes, expectedApparent)
	}
}

// TestWritableUsageEnforcesTraversalBudgetAndCancellation verifies the hard
// entry limit bounds even duplicate-inode walks and cancellation remains a
// distinct caller-controlled termination rather than a partial measurement.
func TestWritableUsageEnforcesTraversalBudgetAndCancellation(t *testing.T) {
	root := t.TempDir()
	payload := filepath.Join(root, "payload")
	if err := os.WriteFile(payload, []byte("bounded"), 0o600); err != nil {
		t.Fatalf("write bounded usage payload: %v", err)
	}
	if err := os.Link(payload, filepath.Join(root, "payload-link")); err != nil {
		t.Fatalf("hard-link bounded usage payload: %v", err)
	}
	if _, err := writableUsageWithLimit(context.Background(), root, 2); !errors.Is(err, ErrUsageLimit) {
		t.Fatalf("writableUsageWithLimit(over budget) error = %v, want ErrUsageLimit", err)
	}
	if usage, err := writableUsageWithLimit(context.Background(), root, 3); err != nil || usage.Inodes != 2 {
		t.Fatalf("writableUsageWithLimit(at budget) = (%+v, %v), want root plus one unique payload inode", usage, err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := writableUsageWithLimit(canceled, root, 3); !errors.Is(err, context.Canceled) {
		t.Fatalf("writableUsageWithLimit(canceled) error = %v, want context.Canceled", err)
	}
}

// TestRemoveRequiresAbsentMountAndIsIdempotent verifies busy/unknown snapshots remain intact and only absent permits deletion.
func TestRemoveRequiresAbsentMountAndIsIdempotent(t *testing.T) {
	snapshotter, _, _ := newTestSnapshotter(t)
	snapshot := prepareTestSnapshot(t, snapshotter)
	sentinel := filepath.Join(snapshot.UpperDir, "sentinel")
	if err := os.WriteFile(sentinel, []byte("retain"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	for _, state := range []MountState{MountStateMounted, MountStateUnknown, MountState("invalid")} {
		err := snapshotter.Remove(context.Background(), snapshot.Key, state)
		if state == MountStateMounted && !errors.Is(err, ErrBusy) {
			t.Fatalf("mounted removal error = %v, want ErrBusy", err)
		}
		if state != MountStateMounted && !errors.Is(err, ErrMountStateUnknown) {
			t.Fatalf("%q removal error = %v, want ErrMountStateUnknown", state, err)
		}
		if got, readErr := os.ReadFile(sentinel); readErr != nil || string(got) != "retain" {
			t.Fatalf("unsafe removal changed sentinel = %q, %v", got, readErr)
		}
	}
	if err := snapshotter.Remove(context.Background(), snapshot.Key, MountStateAbsent); err != nil {
		t.Fatalf("remove absent snapshot: %v", err)
	}
	if _, err := snapshotter.Get(context.Background(), snapshot.Key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after removal error = %v, want ErrNotFound", err)
	}
	if err := snapshotter.Remove(context.Background(), snapshot.Key, MountStateAbsent); err != nil {
		t.Fatalf("repeat absent removal: %v", err)
	}
}

// TestRemoveRetainsCorruptSnapshot verifies absent-mount evidence does not authorize deleting an unverified owner tree.
func TestRemoveRetainsCorruptSnapshot(t *testing.T) {
	snapshotter, _, _ := newTestSnapshotter(t)
	snapshot := prepareTestSnapshot(t, snapshotter)
	if err := os.Chmod(snapshot.WorkDir, 0o755); err != nil {
		t.Fatalf("tamper work mode: %v", err)
	}
	if err := snapshotter.Remove(context.Background(), snapshot.Key, MountStateAbsent); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt removal error = %v, want ErrCorrupt", err)
	}
	if _, err := os.Lstat(filepath.Dir(snapshot.UpperDir)); err != nil {
		t.Fatalf("corrupt snapshot was deleted: %v", err)
	}
}

// TestPreparePublicationDurabilityRetry verifies a post-rename sync failure is uncertain and an exact retry confirms it.
func TestPreparePublicationDurabilityRetry(t *testing.T) {
	snapshotter, _, root := newTestSnapshotter(t)
	originalSync := snapshotter.syncDirectoryFn
	failed := false
	snapshotter.syncDirectoryFn = func(path string) error {
		if path == snapshotter.snapshotsRoot && !failed {
			failed = true
			return errors.New("injected publication sync failure")
		}
		return originalSync(path)
	}
	_, err := snapshotter.Prepare(context.Background(), "snapshot-durable", testChainID, domain.AttemptID("attempt-durable"))
	if !errors.Is(err, ErrDurability) {
		t.Fatalf("publication error = %v, want ErrDurability", err)
	}
	snapshotter.syncDirectoryFn = originalSync
	if _, err := snapshotter.Prepare(context.Background(), "snapshot-durable", testChainID, domain.AttemptID("attempt-durable")); err != nil {
		t.Fatalf("confirm uncertain publication: %v", err)
	}
	staging, err := os.ReadDir(filepath.Join(root, ".staging"))
	if err != nil || len(staging) != 0 {
		t.Fatalf("staging after confirmed publication = %v, %v", staging, err)
	}
}

// TestPreparePublicationFailureRetainsOriginalStaging verifies failed publication
// keeps the sole original inode graph and reopening publishes those exact leaves.
func TestPreparePublicationFailureRetainsOriginalStaging(t *testing.T) {
	snapshotter, store, root := newTestSnapshotter(t)
	snapshotter.publishFn = func(_, _ string) error { return errors.New("injected publish failure") }
	if _, err := snapshotter.Prepare(context.Background(), "snapshot-fail", testChainID, domain.AttemptID("attempt-fail")); err == nil {
		t.Fatal("injected publication failure unexpectedly succeeded")
	}
	control, err := snapshotter.readStableControl(context.Background(), "snapshot-fail")
	if err != nil {
		t.Fatal(err)
	}
	stage, published := snapshotter.stablePaths(control)
	if _, err := os.Stat(published); !os.IsNotExist(err) {
		t.Fatalf("failed publish exposed destination: %v", err)
	}
	if err := identityMatches(stage, control.Fresh[0].Directory); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(snapshotter.stagingRoot)
	if err != nil || len(entries) != 1 {
		t.Fatalf("original staging count: %v %v", entries, err)
	}
	reopened, err := NewFileSnapshotter(root, store)
	if err != nil {
		t.Fatal(err)
	}
	result, err := reopened.Prepare(context.Background(), "snapshot-fail", testChainID, domain.AttemptID("attempt-fail"))
	if err != nil {
		t.Fatal(err)
	}
	if result.UpperIdentity != control.Fresh[1].Directory || result.WorkIdentity != control.Fresh[2].Directory || result.RootAccess.Parent != control.Fresh[0].Directory {
		t.Fatal("retry replaced original inode graph")
	}
}

// TestRemoveDurabilityRetry verifies a failed parent sync is reported and an absent retry re-confirms deletion durability.
func TestRemoveDurabilityRetry(t *testing.T) {
	snapshotter, _, _ := newTestSnapshotter(t)
	snapshot := prepareTestSnapshot(t, snapshotter)
	originalSync := snapshotter.syncDirectoryFn
	failed := false
	snapshotter.syncDirectoryFn = func(path string) error {
		if path == snapshotter.snapshotsRoot && !failed {
			failed = true
			return errors.New("injected remove sync failure")
		}
		return originalSync(path)
	}
	if err := snapshotter.Remove(context.Background(), snapshot.Key, MountStateAbsent); !errors.Is(err, ErrDurability) {
		t.Fatalf("remove durability error = %v, want ErrDurability", err)
	}
	snapshotter.syncDirectoryFn = originalSync
	if err := snapshotter.Remove(context.Background(), snapshot.Key, MountStateAbsent); err != nil {
		t.Fatalf("confirm uncertain removal: %v", err)
	}
}

// createRecoverableStaging writes only the immutable owner proof that Recover requires before deleting unpublished state.
func createRecoverableStaging(t *testing.T, snapshotter *FileSnapshotter, key string) string {
	t.Helper()
	name, err := newStagingName(key)
	if err != nil {
		t.Fatalf("new staging name: %v", err)
	}
	directory := filepath.Join(snapshotter.stagingRoot, name)
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatalf("create stale staging: %v", err)
	}
	identity, err := directoryIdentity(directory, ".")
	if err != nil {
		t.Fatalf("read stale staging identity: %v", err)
	}
	metadata := ownerMetadata{SchemaVersion: metadataSchemaVersion, SnapshotKey: key, ParentChainID: testChainID,
		AttemptID: domain.AttemptID("attempt-recover"), StagingName: name, Directory: identity}
	if err := writeOwner(directory, metadata); err != nil {
		t.Fatalf("write stale staging owner: %v", err)
	}
	if err := syncDirectory(directory); err != nil {
		t.Fatalf("sync stale staging: %v", err)
	}
	return directory
}

// TestRecoverRemovesOnlyProvenStagingAndVerifiesPublished verifies safe stale cleanup and published reconciliation.
func TestRecoverRemovesOnlyProvenStagingAndVerifiesPublished(t *testing.T) {
	snapshotter, _, _ := newTestSnapshotter(t)
	prepareTestSnapshot(t, snapshotter)
	stale := createRecoverableStaging(t, snapshotter, "snapshot-stale")
	report, err := snapshotter.Recover(context.Background())
	if err != nil {
		t.Fatalf("recover owned state: %v", err)
	}
	if report.RemovedStaging != 1 || report.SkippedStaging != 0 || report.VerifiedSnapshots != 1 {
		t.Fatalf("recovery report = %+v", report)
	}
	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned stale staging still exists: %v", err)
	}
}

// TestRecoverRetainsUnknownOrModifiedStaging verifies strict names, owner proofs, and empty unpublished children gate cleanup.
func TestRecoverRetainsUnknownOrModifiedStaging(t *testing.T) {
	for name, arrange := range map[string]func(*testing.T, *FileSnapshotter) string{
		"foreign name": func(t *testing.T, snapshotter *FileSnapshotter) string {
			directory := filepath.Join(snapshotter.stagingRoot, "foreign")
			if err := os.Mkdir(directory, 0o700); err != nil {
				t.Fatalf("create foreign staging: %v", err)
			}
			return directory
		},
		"missing owner": func(t *testing.T, snapshotter *FileSnapshotter) string {
			name, err := newStagingName("snapshot-unowned")
			if err != nil {
				t.Fatalf("new unowned name: %v", err)
			}
			directory := filepath.Join(snapshotter.stagingRoot, name)
			if err := os.Mkdir(directory, 0o700); err != nil {
				t.Fatalf("create unowned staging: %v", err)
			}
			return directory
		},
		"nonempty upper": func(t *testing.T, snapshotter *FileSnapshotter) string {
			directory := createRecoverableStaging(t, snapshotter, "snapshot-modified")
			upper := filepath.Join(directory, "upper")
			if err := os.Mkdir(upper, 0o700); err != nil {
				t.Fatalf("create stale upper: %v", err)
			}
			if err := os.WriteFile(filepath.Join(upper, "unknown"), []byte("retain"), 0o600); err != nil {
				t.Fatalf("write unknown upper entry: %v", err)
			}
			return directory
		},
	} {
		t.Run(name, func(t *testing.T) {
			snapshotter, _, _ := newTestSnapshotter(t)
			directory := arrange(t, snapshotter)
			report, err := snapshotter.Recover(context.Background())
			if !errors.Is(err, ErrUnsafeStaging) {
				t.Fatalf("Recover error = %v, want ErrUnsafeStaging", err)
			}
			if report.RemovedStaging != 0 || report.SkippedStaging != 1 {
				t.Fatalf("recovery report = %+v", report)
			}
			if _, err := os.Lstat(directory); err != nil {
				t.Fatalf("unsafe staging was removed: %v", err)
			}
		})
	}
}

// TestRecoverReportsCorruptPublishedWithoutDeleting verifies a v2 upper with legacy permissions remains corrupt and is not adopted or removed.
func TestRecoverReportsCorruptPublishedWithoutDeleting(t *testing.T) {
	snapshotter, _, _ := newTestSnapshotter(t)
	snapshot := prepareTestSnapshot(t, snapshotter)
	if err := os.Chmod(snapshot.UpperDir, 0o700); err != nil {
		t.Fatalf("tamper published upper: %v", err)
	}
	report, err := snapshotter.Recover(context.Background())
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Recover error = %v, want ErrCorrupt", err)
	}
	if report.VerifiedSnapshots != 0 {
		t.Fatalf("recovery report = %+v", report)
	}
	if _, err := os.Lstat(filepath.Dir(snapshot.UpperDir)); err != nil {
		t.Fatalf("corrupt published snapshot was removed: %v", err)
	}
}

// TestCanceledContextsPreventSnapshotMutation verifies cancellation is checked before creating or deleting managed paths.
func TestCanceledContextsPreventSnapshotMutation(t *testing.T) {
	snapshotter, _, root := newTestSnapshotter(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := snapshotter.Prepare(ctx, "snapshot-canceled", testChainID, domain.AttemptID("attempt-canceled")); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Prepare error = %v, want context.Canceled", err)
	}
	if err := snapshotter.Remove(ctx, "snapshot-canceled", MountStateAbsent); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Remove error = %v, want context.Canceled", err)
	}
	for _, child := range []string{"snapshots", ".staging"} {
		entries, err := os.ReadDir(filepath.Join(root, child))
		if err != nil || len(entries) != 0 {
			t.Fatalf("%s entries after canceled calls = %v, %v", child, entries, err)
		}
	}
}

// TestSnapshotErrorsRemainClassifiable verifies a missing required metadata entry is reported as published corruption.
func TestSnapshotErrorsRemainClassifiable(t *testing.T) {
	snapshotter, _, _ := newTestSnapshotter(t)
	snapshot := prepareTestSnapshot(t, snapshotter)
	if err := os.Remove(filepath.Join(filepath.Dir(snapshot.UpperDir), "metadata.json")); err != nil {
		t.Fatalf("remove metadata: %v", err)
	}
	_, err := snapshotter.Get(context.Background(), snapshot.Key)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("missing metadata error = %v, want classifiable ErrCorrupt", err)
	}
}
