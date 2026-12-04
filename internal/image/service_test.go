//go:build linux

package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mydocker/internal/content"
	"mydocker/internal/operation"
	"mydocker/internal/state"
	"mydocker/internal/unpack"
)

// testLayerFile describes one regular-file tar entry owned by the current test user.
type testLayerFile struct {
	Name string
	Body string
}

// testLayerSpec describes one uncompressed or gzip-compressed OCI layer fixture.
type testLayerSpec struct {
	Files       []testLayerFile
	Gzip        bool
	UnsafeName  string
	WrongDiffID bool
}

// testLayout records the stable identities and paths needed to exercise one generated OCI layout.
type testLayout struct {
	ID             LayoutID
	Root           string
	ManifestDigest string
	BlobCount      int
	ManifestPath   string
}

// serviceFixture owns the real content and unpack stores used by an Image service integration test.
type serviceFixture struct {
	Service   *Service
	State     *state.MemoryStore
	Content   *content.FileStore
	Chains    *unpack.FileUnpacker
	ImageRoot string
}

// TestServiceImportReplayDeduplicateAndReadAPIs verifies the complete tar/tar+gzip happy path and read-side invariants.
func TestServiceImportReplayDeduplicateAndReadAPIs(t *testing.T) {
	workspace := privateTempDir(t)
	first := writeTestLayout(t, workspace, "first", []testLayerSpec{
		{Files: []testLayerFile{{Name: "etc/base", Body: "base\n"}}},
		{Gzip: true, Files: []testLayerFile{{Name: "app/run", Body: "#!/bin/sh\necho ready\n"}}},
	})
	second := writeTestLayout(t, workspace, "second", []testLayerSpec{
		{Gzip: true, Files: []testLayerFile{{Name: "other/value", Body: "two\n"}}},
	})
	fixture := newServiceFixture(t, workspace, map[LayoutID]string{first.ID: first.Root, second.ID: second.Root}, nil)

	request := ImportRequest{OperationID: "import-first", LayoutID: first.ID, Reference: "example.test/demo:latest"}
	created, err := fixture.Service.Import(context.Background(), request)
	if err != nil {
		t.Fatalf("Import returned error: %v", err)
	}
	if created.Resolution != operation.ResolutionNew || created.Operation.Result != operation.ResultSucceeded || created.Image == nil {
		t.Fatalf("first Import = %#v, want new succeeded Image", created)
	}
	if created.Image.Digest() != first.ManifestDigest || len(created.Image.Layers) != 2 || created.Image.Layers[0].MediaType != MediaTypeLayerTar || created.Image.Layers[1].MediaType != MediaTypeLayerGzip {
		t.Fatalf("published Image lost OCI identity or layer order: %#v", created.Image)
	}
	chain, err := fixture.Chains.Get(context.Background(), created.Image.ChainID)
	if err != nil {
		t.Fatalf("Get final chain: %v", err)
	}
	assertFileBody(t, filepath.Join(chain.RootFS, "etc", "base"), "base\n")
	assertFileBody(t, filepath.Join(chain.RootFS, "app", "run"), "#!/bin/sh\necho ready\n")

	replayed, err := fixture.Service.Import(context.Background(), request)
	if err != nil {
		t.Fatalf("replayed Import returned error: %v", err)
	}
	if replayed.Resolution != operation.ResolutionReplay || replayed.Image == nil || replayed.Image.Digest() != created.Image.Digest() || !bytes.Equal(replayed.Operation.Response, created.Operation.Response) {
		t.Fatalf("replayed Import = %#v, want exact durable success", replayed)
	}

	deduplicated, err := fixture.Service.Import(context.Background(), ImportRequest{OperationID: "import-first-again", LayoutID: first.ID})
	if err != nil {
		t.Fatalf("deduplicated Import returned error: %v", err)
	}
	if deduplicated.Operation.Result != operation.ResultNoop || deduplicated.Image == nil || deduplicated.Image.Digest() != created.Image.Digest() {
		t.Fatalf("deduplicated Import = %#v, want noop over same Image", deduplicated)
	}
	assertPublishedBlobCount(t, filepath.Join(fixture.ImageRoot, "content", "blobs", "sha256"), first.BlobCount)

	byDigest, err := fixture.Service.Get(context.Background(), Selector{Digest: first.ManifestDigest})
	if err != nil || byDigest.Digest() != first.ManifestDigest {
		t.Fatalf("Get by digest = %#v, %v", byDigest, err)
	}
	byReference, err := fixture.Service.Get(context.Background(), Selector{Reference: request.Reference})
	if err != nil || byReference.Digest() != first.ManifestDigest {
		t.Fatalf("Get by reference = %#v, %v", byReference, err)
	}
	ensured, err := fixture.Service.Ensure(context.Background(), first.ManifestDigest)
	if err != nil || ensured.ChainID != created.Image.ChainID {
		t.Fatalf("Ensure = %#v, %v", ensured, err)
	}
	ensured, inventory, err := fixture.Service.EnsureWithInventory(context.Background(), first.ManifestDigest)
	if err != nil || ensured.ChainID != created.Image.ChainID {
		t.Fatalf("EnsureWithInventory = %#v, %#v, %v", ensured, inventory, err)
	}
	wantLogical := uint64(created.Image.Manifest.Size + created.Image.Config.Size)
	for _, descriptor := range created.Image.Layers {
		wantLogical += uint64(descriptor.Size)
	}
	if inventory.ContentLogicalBytes != wantLogical || inventory.ContentUniqueBytes != wantLogical ||
		inventory.UnpackedInodes == 0 || inventory.UnpackedApparentBytes == 0 {
		t.Fatalf("Image inventory = %#v, want %d unique compressed bytes and non-empty unpacked usage", inventory, wantLogical)
	}

	other, err := fixture.Service.Import(context.Background(), ImportRequest{OperationID: "import-second", LayoutID: second.ID})
	if err != nil || other.Image == nil {
		t.Fatalf("second Import = %#v, %v", other, err)
	}
	page, more, err := fixture.Service.List(context.Background(), "", 1)
	if err != nil || len(page) != 1 || !more {
		t.Fatalf("first List page = %#v, more=%v, err=%v", page, more, err)
	}
	digests := []string{first.ManifestDigest, second.ManifestDigest}
	sort.Strings(digests)
	if page[0].Digest() != digests[0] {
		t.Fatalf("first List digest = %q, want %q", page[0].Digest(), digests[0])
	}
	page, more, err = fixture.Service.List(context.Background(), page[0].Digest(), 1)
	if err != nil || len(page) != 1 || more || page[0].Digest() != digests[1] {
		t.Fatalf("second List page = %#v, more=%v, err=%v", page, more, err)
	}
}

// TestServiceReferenceConflictAndRemovalProtection verifies global reference ownership and explicit untag-before-delete behavior.
func TestServiceReferenceConflictAndRemovalProtection(t *testing.T) {
	workspace := privateTempDir(t)
	first := writeTestLayout(t, workspace, "first", []testLayerSpec{{Files: []testLayerFile{{Name: "value", Body: "one"}}}})
	second := writeTestLayout(t, workspace, "second", []testLayerSpec{{Files: []testLayerFile{{Name: "value", Body: "two"}}}})
	store, err := state.NewMemoryStoreWithRetention(state.RetentionPolicy{TerminalOperationLimit: 1, OperationIdentityLimit: 16, EventLimit: 64})
	if err != nil {
		t.Fatalf("NewMemoryStoreWithRetention: %v", err)
	}
	fixture := newServiceFixture(t, workspace, map[LayoutID]string{first.ID: first.Root, second.ID: second.Root}, store)
	reference := "example.test/demo:stable"

	initial, err := fixture.Service.Import(context.Background(), ImportRequest{OperationID: "import-owned-reference", LayoutID: first.ID, Reference: reference})
	if err != nil || initial.Image == nil {
		t.Fatalf("initial Import = %#v, %v", initial, err)
	}
	conflicted, err := fixture.Service.Import(context.Background(), ImportRequest{OperationID: "import-reference-conflict", LayoutID: second.ID, Reference: reference})
	var failure *OperationFailure
	if !errors.As(err, &failure) || failure.Kind != FailureKindConflict || failure.Reason != operation.ReasonConflict || conflicted.Operation.State != operation.StateFailed {
		t.Fatalf("conflicting Import = %#v, %v, want durable OperationFailure", conflicted, err)
	}
	owner, err := fixture.Service.Get(context.Background(), Selector{Reference: reference})
	if err != nil || owner.Digest() != first.ManifestDigest {
		t.Fatalf("reference owner after conflict = %#v, %v", owner, err)
	}

	protected, err := fixture.Service.Remove(context.Background(), "remove-still-referenced", Selector{Digest: first.ManifestDigest})
	if !errors.As(err, &failure) || protected.Operation.State != operation.StateFailed || protected.Operation.Reason != operation.ReasonPrecondition {
		t.Fatalf("protected Remove = %#v, %v, want failed precondition", protected, err)
	}
	if _, err := fixture.Service.Get(context.Background(), Selector{Digest: first.ManifestDigest}); err != nil {
		t.Fatalf("protected Image disappeared: %v", err)
	}

	untagged, err := fixture.Service.Remove(context.Background(), "remove-reference", Selector{Reference: reference})
	if err != nil || untagged.Operation.State != operation.StateSucceeded {
		t.Fatalf("reference Remove = %#v, %v", untagged, err)
	}
	untagReplay, err := fixture.Service.Remove(context.Background(), "remove-reference", Selector{Reference: reference})
	if err != nil || untagReplay.Resolution != operation.ResolutionReplay || !bytes.Equal(untagReplay.Operation.Response, untagged.Operation.Response) {
		t.Fatalf("replayed reference Remove = %#v, %v", untagReplay, err)
	}
	if _, err := fixture.Service.Get(context.Background(), Selector{Reference: reference}); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("removed reference Get error = %v, want state.ErrNotFound", err)
	}
	deleted, err := fixture.Service.Remove(context.Background(), "remove-image", Selector{Digest: first.ManifestDigest})
	if err != nil || deleted.Operation.State != operation.StateSucceeded {
		t.Fatalf("Image Remove = %#v, %v", deleted, err)
	}
	if _, err := fixture.Service.Get(context.Background(), Selector{Digest: first.ManifestDigest}); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("removed Image Get error = %v, want state.ErrNotFound", err)
	}
	replayed, err := fixture.Service.Remove(context.Background(), "remove-image", Selector{Digest: first.ManifestDigest})
	if err != nil || replayed.Resolution != operation.ResolutionReplay || !bytes.Equal(replayed.Operation.Response, deleted.Operation.Response) {
		t.Fatalf("replayed Image Remove = %#v, %v", replayed, err)
	}
}

// TestServiceAbsentReferenceRemovalRetainsExactNoop verifies an operation that
// first observes no reference cannot later follow and delete a newly created
// mapping when the same operation ID is retried.
func TestServiceAbsentReferenceRemovalRetainsExactNoop(t *testing.T) {
	workspace := privateTempDir(t)
	layout := writeTestLayout(t, workspace, "absent-reference", []testLayerSpec{{Files: []testLayerFile{{Name: "value", Body: "one"}}}})
	fixture := newServiceFixture(t, workspace, map[LayoutID]string{layout.ID: layout.Root}, nil)
	reference := "example.test/demo:created-later"

	first, err := fixture.Service.Remove(context.Background(), "remove-absent-reference", Selector{Reference: reference})
	if err != nil || first.Operation.State != operation.StateSucceeded || first.Operation.Result != operation.ResultNoop ||
		first.Operation.Target != (operation.Target{Kind: operation.TargetImageReference, ID: reference}) {
		t.Fatalf("first absent reference Remove = %#v, %v, want retained selector noop", first, err)
	}
	if _, err := fixture.Service.Import(context.Background(), ImportRequest{OperationID: "import-created-reference", LayoutID: layout.ID, Reference: reference}); err != nil {
		t.Fatalf("Import(created reference) error = %v", err)
	}
	replayed, err := fixture.Service.Remove(context.Background(), "remove-absent-reference", Selector{Reference: reference})
	if err != nil || replayed.Resolution != operation.ResolutionReplay || replayed.Operation.Target != first.Operation.Target ||
		!bytes.Equal(replayed.Operation.Response, first.Operation.Response) {
		t.Fatalf("replayed absent reference Remove = %#v, %v, want exact noop replay", replayed, err)
	}
	image, err := fixture.Service.Get(context.Background(), Selector{Reference: reference})
	if err != nil || image.Digest() != layout.ManifestDigest {
		t.Fatalf("same operation followed newly created reference: image=%#v err=%v", image, err)
	}
}

// TestServiceRetainedImportReplayProtectsImageDeletion verifies digest removal
// cannot leave an exact successful Import retry promising an Image absent from state.
func TestServiceRetainedImportReplayProtectsImageDeletion(t *testing.T) {
	workspace := privateTempDir(t)
	layout := writeTestLayout(t, workspace, "replay-guard", []testLayerSpec{{Files: []testLayerFile{{Name: "value", Body: "one"}}}})
	fixture := newServiceFixture(t, workspace, map[LayoutID]string{layout.ID: layout.Root}, nil)
	reference := "example.test/demo:replay-guard"
	request := ImportRequest{OperationID: "import-replay-guard", LayoutID: layout.ID, Reference: reference}
	created, err := fixture.Service.Import(context.Background(), request)
	if err != nil || created.Image == nil {
		t.Fatalf("Import = %#v, %v", created, err)
	}
	if _, err := fixture.Service.Remove(context.Background(), "remove-replay-guard-reference", Selector{Reference: reference}); err != nil {
		t.Fatalf("remove reference: %v", err)
	}
	removed, err := fixture.Service.Remove(context.Background(), "remove-replay-guard-image", Selector{Digest: layout.ManifestDigest})
	var failure *OperationFailure
	if !errors.As(err, &failure) || failure.Reason != operation.ReasonPrecondition || removed.Operation.State != operation.StateFailed {
		t.Fatalf("Remove(replay-protected Image) = %#v, %v, want failed precondition", removed, err)
	}
	replayed, err := fixture.Service.Import(context.Background(), request)
	if err != nil || replayed.Resolution != operation.ResolutionReplay || replayed.Image == nil || replayed.Image.Digest() != layout.ManifestDigest {
		t.Fatalf("Import replay after protected removal = %#v, %v", replayed, err)
	}
	if _, err := fixture.Service.Ensure(context.Background(), layout.ManifestDigest); err != nil {
		t.Fatalf("Ensure after protected removal: %v", err)
	}
}

// TestServiceRemoveReferenceDoesNotFollowConcurrentRebinding verifies a remove intent cannot delete a reference from a different digest.
func TestServiceRemoveReferenceDoesNotFollowConcurrentRebinding(t *testing.T) {
	workspace := privateTempDir(t)
	first := writeTestLayout(t, workspace, "first", []testLayerSpec{{Files: []testLayerFile{{Name: "value", Body: "one"}}}})
	second := writeTestLayout(t, workspace, "second", []testLayerSpec{{Files: []testLayerFile{{Name: "value", Body: "two"}}}})
	layouts := map[LayoutID]string{first.ID: first.Root, second.ID: second.Root}
	fixture := newServiceFixture(t, workspace, layouts, nil)
	reference := "example.test/demo:moving"
	if _, err := fixture.Service.Import(context.Background(), ImportRequest{OperationID: "moving-import-first", LayoutID: first.ID, Reference: reference}); err != nil {
		t.Fatalf("import first reference owner: %v", err)
	}
	if _, err := fixture.Service.Import(context.Background(), ImportRequest{OperationID: "moving-import-second", LayoutID: second.ID}); err != nil {
		t.Fatalf("import second Image: %v", err)
	}

	blocking := &blockSecondViewStore{delegate: fixture.State, resolved: make(chan struct{}), release: make(chan struct{})}
	service, err := NewService(blocking, mustCatalog(t, layouts), fixture.Content, fixture.Chains)
	if err != nil {
		t.Fatalf("NewService with blocking state store: %v", err)
	}
	removeDone := make(chan error, 1)
	go func() {
		_, err := service.Remove(context.Background(), "moving-stale-remove", Selector{Reference: reference})
		removeDone <- err
	}()
	<-blocking.resolved

	if _, err := service.Remove(context.Background(), "moving-current-remove", Selector{Reference: reference}); err != nil {
		t.Fatalf("remove original reference owner: %v", err)
	}
	if _, err := service.Import(context.Background(), ImportRequest{OperationID: "moving-bind-second", LayoutID: second.ID, Reference: reference}); err != nil {
		t.Fatalf("bind reference to second Image: %v", err)
	}
	close(blocking.release)
	<-removeDone

	owner, err := fixture.Service.Get(context.Background(), Selector{Reference: reference})
	if err != nil || owner.Digest() != second.ManifestDigest {
		t.Fatalf("stale remove changed rebound reference owner: owner=%#v, err=%v", owner, err)
	}
}

// TestServiceRejectsDigestDiffIDAndUnsafeTar verifies failed inputs never publish Image metadata or escape the managed unpack root.
func TestServiceRejectsDigestDiffIDAndUnsafeTar(t *testing.T) {
	tests := []struct {
		name   string
		layers []testLayerSpec
		mutate func(*testing.T, testLayout)
	}{
		{
			name:   "manifest digest mismatch",
			layers: []testLayerSpec{{Files: []testLayerFile{{Name: "safe", Body: "data"}}}},
			mutate: func(t *testing.T, layout testLayout) {
				payload, err := os.ReadFile(layout.ManifestPath)
				if err != nil {
					t.Fatalf("read manifest for mutation: %v", err)
				}
				payload[len(payload)-2] ^= 1
				if err := os.WriteFile(layout.ManifestPath, payload, 0o600); err != nil {
					t.Fatalf("mutate manifest: %v", err)
				}
			},
		},
		{
			name:   "wrong diff ID",
			layers: []testLayerSpec{{Files: []testLayerFile{{Name: "safe", Body: "data"}}, WrongDiffID: true}},
		},
		{
			name:   "unsafe tar path",
			layers: []testLayerSpec{{UnsafeName: "../../../escape-marker"}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			workspace := privateTempDir(t)
			layout := writeTestLayout(t, workspace, "bad", test.layers)
			if test.mutate != nil {
				test.mutate(t, layout)
			}
			fixture := newServiceFixture(t, workspace, map[LayoutID]string{layout.ID: layout.Root}, nil)
			result, err := fixture.Service.Import(context.Background(), ImportRequest{OperationID: operation.OperationID("reject-" + strings.ReplaceAll(test.name, " ", "-")), LayoutID: layout.ID})
			var failure *OperationFailure
			if !errors.As(err, &failure) || failure.Kind != FailureKindContentInvalid || failure.Reason != operation.ReasonInvalidRequest || result.Operation.State != operation.StateFailed || result.Image != nil {
				t.Fatalf("invalid Import = %#v, %v, want failed operation without Image", result, err)
			}
			if _, err := fixture.Service.Get(context.Background(), Selector{Digest: layout.ManifestDigest}); !errors.Is(err, state.ErrNotFound) {
				t.Fatalf("invalid layout published Image: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(fixture.ImageRoot, "unpacked", "escape-marker")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unsafe tar escaped managed root, lstat error = %v", err)
			}
		})
	}
}

// TestServiceRejectsInconsistentUnpackerIdentity verifies a faulty ChainStore
// cannot make Image metadata authoritative for a chain step it did not return faithfully.
func TestServiceRejectsInconsistentUnpackerIdentity(t *testing.T) {
	workspace := privateTempDir(t)
	layout := writeTestLayout(t, workspace, "inconsistent-chain", []testLayerSpec{{Files: []testLayerFile{{Name: "safe", Body: "data"}}}})
	fixture := newServiceFixture(t, workspace, map[LayoutID]string{layout.ID: layout.Root}, nil)
	service, err := NewService(fixture.State, mustCatalog(t, map[LayoutID]string{layout.ID: layout.Root}), fixture.Content, &inconsistentChainStore{delegate: fixture.Chains})
	if err != nil {
		t.Fatalf("NewService with inconsistent ChainStore: %v", err)
	}
	result, err := service.Import(context.Background(), ImportRequest{OperationID: "reject-inconsistent-chain", LayoutID: layout.ID})
	var failure *OperationFailure
	if !errors.As(err, &failure) || failure.Kind != FailureKindContentInvalid || result.Operation.State != operation.StateFailed || result.Image != nil {
		t.Fatalf("Import with inconsistent ChainStore = %#v, %v, want content-invalid failure", result, err)
	}
	if _, err := fixture.Service.Get(context.Background(), Selector{Digest: layout.ManifestDigest}); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("inconsistent ChainStore published Image metadata: %v", err)
	}
}

// TestServiceRecoverResumesCanceledImport verifies an active durable intent can finish after process-equivalent service reconstruction.
func TestServiceRecoverResumesCanceledImport(t *testing.T) {
	workspace := privateTempDir(t)
	layout := writeTestLayout(t, workspace, "recover", []testLayerSpec{{Gzip: true, Files: []testLayerFile{{Name: "recovered", Body: "yes\n"}}}})
	fixture := newServiceFixture(t, workspace, map[LayoutID]string{layout.ID: layout.Root}, nil)
	interrupting := &cancelOnceChainStore{delegate: fixture.Chains}
	interrupted, err := NewService(fixture.State, mustCatalog(t, map[LayoutID]string{layout.ID: layout.Root}), fixture.Content, interrupting)
	if err != nil {
		t.Fatalf("NewService with interrupting chain store: %v", err)
	}

	request := ImportRequest{OperationID: "recover-canceled-import", LayoutID: layout.ID, Reference: "example.test/recover:latest"}
	if _, err := interrupted.Import(context.Background(), request); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted Import error = %v, want context.Canceled", err)
	}
	assertOperationActive(t, fixture.State, request.OperationID)

	report, err := fixture.Service.Recover(context.Background())
	if err != nil {
		t.Fatalf("Recover returned error: %v", err)
	}
	if report.OperationsResumed != 1 {
		t.Fatalf("Recover report = %#v, want one resumed operation", report)
	}
	replayed, err := fixture.Service.Import(context.Background(), request)
	if err != nil || replayed.Resolution != operation.ResolutionReplay || replayed.Image == nil || replayed.Image.Digest() != layout.ManifestDigest {
		t.Fatalf("Import after Recover = %#v, %v", replayed, err)
	}
}

// TestServiceRecoverResumesUncertainUnpackDurability verifies an uncertain chain publication never becomes a false terminal failure.
func TestServiceRecoverResumesUncertainUnpackDurability(t *testing.T) {
	workspace := privateTempDir(t)
	layout := writeTestLayout(t, workspace, "durability", []testLayerSpec{{Files: []testLayerFile{{Name: "durable", Body: "eventually\n"}}}})
	fixture := newServiceFixture(t, workspace, map[LayoutID]string{layout.ID: layout.Root}, nil)
	uncertain := &durabilityOnceChainStore{delegate: fixture.Chains}
	interrupted, err := NewService(fixture.State, mustCatalog(t, map[LayoutID]string{layout.ID: layout.Root}), fixture.Content, uncertain)
	if err != nil {
		t.Fatalf("NewService with uncertain chain store: %v", err)
	}

	request := ImportRequest{OperationID: "recover-uncertain-unpack", LayoutID: layout.ID}
	if _, err := interrupted.Import(context.Background(), request); !errors.Is(err, unpack.ErrDurability) {
		t.Fatalf("uncertain Import error = %v, want unpack.ErrDurability", err)
	}
	assertOperationActive(t, fixture.State, request.OperationID)
	if _, err := fixture.Service.Recover(context.Background()); err != nil {
		t.Fatalf("Recover uncertain unpack: %v", err)
	}
	image, err := fixture.Service.Ensure(context.Background(), layout.ManifestDigest)
	if err != nil || image.Digest() != layout.ManifestDigest {
		t.Fatalf("Ensure after uncertain unpack recovery = %#v, %v", image, err)
	}
}

// cancelOnceChainStore injects one cancellation after content acquisition while delegating all recovery-safe chain operations.
type cancelOnceChainStore struct {
	delegate *unpack.FileUnpacker
	canceled bool
}

// durabilityOnceChainStore injects one publication-uncertainty result before allowing recovery to retry safely.
type durabilityOnceChainStore struct {
	delegate  *unpack.FileUnpacker
	uncertain bool
}

// inconsistentChainStore corrupts one returned parent identity while retaining
// a real underlying chain, simulating a broken unpacker implementation boundary.
type inconsistentChainStore struct {
	delegate *unpack.FileUnpacker
}

// blockSecondViewStore pauses one remove call after it resolved a mutable reference but before it acquires the target lock.
type blockSecondViewStore struct {
	delegate state.Store
	resolved chan struct{}
	release  chan struct{}
	views    atomic.Int32
}

// View delegates one consistent snapshot and pauses after the second call returns its reference resolution.
func (store *blockSecondViewStore) View(ctx context.Context, fn func(state.Reader) error) error {
	err := store.delegate.View(ctx, fn)
	if store.views.Add(1) == 2 {
		close(store.resolved)
		select {
		case <-store.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

// Update delegates one atomic mutation without delaying concurrent test setup operations.
func (store *blockSecondViewStore) Update(ctx context.Context, fn func(state.Tx) error) error {
	return store.delegate.Update(ctx, fn)
}

// Unpack returns unpack.ErrDurability once without claiming whether the requested chain became visible.
func (store *durabilityOnceChainStore) Unpack(ctx context.Context, parent string, descriptor content.Descriptor, diffID string) (unpack.Chain, error) {
	if !store.uncertain {
		store.uncertain = true
		return unpack.Chain{}, unpack.ErrDurability
	}
	return store.delegate.Unpack(ctx, parent, descriptor, diffID)
}

// Get delegates immutable chain retrieval.
func (store *durabilityOnceChainStore) Get(ctx context.Context, chainID string) (unpack.Chain, error) {
	return store.delegate.Get(ctx, chainID)
}

// Verify delegates immutable chain verification.
func (store *durabilityOnceChainStore) Verify(ctx context.Context, chainID string) error {
	return store.delegate.Verify(ctx, chainID)
}

// Usage delegates path-free final-chain storage inventory.
func (store *durabilityOnceChainStore) Usage(ctx context.Context, chainID string) (unpack.Usage, error) {
	return store.delegate.Usage(ctx, chainID)
}

// Recover delegates stale staging cleanup.
func (store *durabilityOnceChainStore) Recover(ctx context.Context) (unpack.RecoverReport, error) {
	return store.delegate.Recover(ctx)
}

// Unpack delegates materialization and changes only the returned parent identity.
func (store *inconsistentChainStore) Unpack(ctx context.Context, parent string, descriptor content.Descriptor, diffID string) (unpack.Chain, error) {
	chain, err := store.delegate.Unpack(ctx, parent, descriptor, diffID)
	if err == nil {
		chain.ParentID = "sha256:" + strings.Repeat("0", 64)
	}
	return chain, err
}

// Get delegates immutable chain retrieval without changing persisted metadata.
func (store *inconsistentChainStore) Get(ctx context.Context, chainID string) (unpack.Chain, error) {
	return store.delegate.Get(ctx, chainID)
}

// Verify delegates immutable chain verification without masking storage errors.
func (store *inconsistentChainStore) Verify(ctx context.Context, chainID string) error {
	return store.delegate.Verify(ctx, chainID)
}

// Usage delegates path-free final-chain storage inventory.
func (store *inconsistentChainStore) Usage(ctx context.Context, chainID string) (unpack.Usage, error) {
	return store.delegate.Usage(ctx, chainID)
}

// Recover delegates stale staging cleanup without introducing new mutations.
func (store *inconsistentChainStore) Recover(ctx context.Context) (unpack.RecoverReport, error) {
	return store.delegate.Recover(ctx)
}

// Unpack returns context.Canceled once so the Image operation intentionally remains active for recovery.
func (store *cancelOnceChainStore) Unpack(ctx context.Context, parent string, descriptor content.Descriptor, diffID string) (unpack.Chain, error) {
	if !store.canceled {
		store.canceled = true
		return unpack.Chain{}, context.Canceled
	}
	return store.delegate.Unpack(ctx, parent, descriptor, diffID)
}

// Get delegates immutable chain retrieval.
func (store *cancelOnceChainStore) Get(ctx context.Context, chainID string) (unpack.Chain, error) {
	return store.delegate.Get(ctx, chainID)
}

// Verify delegates immutable chain verification.
func (store *cancelOnceChainStore) Verify(ctx context.Context, chainID string) error {
	return store.delegate.Verify(ctx, chainID)
}

// Usage delegates path-free final-chain storage inventory.
func (store *cancelOnceChainStore) Usage(ctx context.Context, chainID string) (unpack.Usage, error) {
	return store.delegate.Usage(ctx, chainID)
}

// Recover delegates stale staging cleanup.
func (store *cancelOnceChainStore) Recover(ctx context.Context) (unpack.RecoverReport, error) {
	return store.delegate.Recover(ctx)
}

// newServiceFixture constructs real owner-only content and unpack stores around one in-memory durable state boundary.
func newServiceFixture(t *testing.T, workspace string, layouts map[LayoutID]string, store *state.MemoryStore) serviceFixture {
	t.Helper()
	imageRoot := filepath.Join(workspace, "managed-"+strings.ReplaceAll(t.Name(), "/", "-"))
	contentRoot := filepath.Join(imageRoot, "content")
	unpackRoot := filepath.Join(imageRoot, "unpacked")
	for _, directory := range []string{imageRoot, contentRoot, unpackRoot} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatalf("create managed directory %q: %v", directory, err)
		}
	}
	blobs, err := content.NewFileStore(contentRoot)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() {
		if err := blobs.Close(); err != nil {
			t.Errorf("close content store: %v", err)
		}
	})
	chains, err := unpack.NewFileUnpacker(unpackRoot, blobs)
	if err != nil {
		t.Fatalf("NewFileUnpacker: %v", err)
	}
	if store == nil {
		store = state.NewMemoryStore()
	}
	service, err := NewService(store, mustCatalog(t, layouts), blobs, chains)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return serviceFixture{Service: service, State: store, Content: blobs, Chains: chains, ImageRoot: imageRoot}
}

// mustCatalog validates generated owner-controlled layout roots for a test service.
func mustCatalog(t *testing.T, layouts map[LayoutID]string) *StaticCatalog {
	t.Helper()
	catalog, err := NewStaticCatalog(layouts)
	if err != nil {
		t.Fatalf("NewStaticCatalog: %v", err)
	}
	return catalog
}

// privateTempDir returns a canonical owner-only directory suitable for every filesystem trust boundary.
func privateTempDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("chmod temporary root: %v", err)
	}
	return root
}

// writeTestLayout emits an OCI Image Layout with exact descriptor sizes and digests for the requested layers.
func writeTestLayout(t *testing.T, workspace, name string, layers []testLayerSpec) testLayout {
	t.Helper()
	root := filepath.Join(workspace, "layout-"+name)
	blobRoot := filepath.Join(root, "blobs", "sha256")
	if err := os.MkdirAll(blobRoot, 0o700); err != nil {
		t.Fatalf("create OCI layout directories: %v", err)
	}
	for _, directory := range []string{root, filepath.Join(root, "blobs"), blobRoot} {
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatalf("chmod OCI layout directory: %v", err)
		}
	}

	descriptors := make([]Descriptor, len(layers))
	diffIDs := make([]string, len(layers))
	for index, spec := range layers {
		raw := writeLayerTar(t, spec)
		diffIDs[index] = digestBytes(raw)
		if spec.WrongDiffID {
			diffIDs[index] = digestBytes([]byte("wrong-diff-id"))
		}
		payload := raw
		mediaType := MediaTypeLayerTar
		if spec.Gzip {
			payload = gzipBytes(t, raw)
			mediaType = MediaTypeLayerGzip
		}
		descriptors[index] = writeLayoutBlob(t, blobRoot, mediaType, payload)
	}
	configPayload, err := json.Marshal(map[string]any{
		"architecture": runtime.GOARCH,
		"os":           "linux",
		"rootfs":       map[string]any{"type": "layers", "diff_ids": diffIDs},
		"config":       map[string]any{"Env": []string{"PATH=/usr/bin"}, "Cmd": []string{"/bin/true"}},
	})
	if err != nil {
		t.Fatalf("marshal OCI config: %v", err)
	}
	config := writeLayoutBlob(t, blobRoot, MediaTypeImageConfig, configPayload)
	manifestPayload, err := json.Marshal(Manifest{SchemaVersion: 2, MediaType: MediaTypeImageManifest, Config: config, Layers: descriptors})
	if err != nil {
		t.Fatalf("marshal OCI manifest: %v", err)
	}
	manifest := writeLayoutBlob(t, blobRoot, MediaTypeImageManifest, manifestPayload)
	indexPayload, err := json.Marshal(Index{SchemaVersion: 2, Manifests: []Descriptor{manifest}})
	if err != nil {
		t.Fatalf("marshal OCI index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.json"), indexPayload, 0o600); err != nil {
		t.Fatalf("write OCI index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600); err != nil {
		t.Fatalf("write OCI layout marker: %v", err)
	}
	return testLayout{
		ID: LayoutID(name), Root: root, ManifestDigest: manifest.Digest, BlobCount: len(layers) + 2,
		ManifestPath: filepath.Join(blobRoot, strings.TrimPrefix(manifest.Digest, "sha256:")),
	}
}

// writeLayerTar returns a deterministic tar stream whose entries use the effective test owner.
func writeLayerTar(t *testing.T, spec testLayerSpec) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	files := append([]testLayerFile(nil), spec.Files...)
	if spec.UnsafeName != "" {
		files = append(files, testLayerFile{Name: spec.UnsafeName, Body: "must-not-escape"})
	}
	for _, file := range files {
		header := &tar.Header{
			Name: file.Name, Mode: 0o600, Size: int64(len(file.Body)), Typeflag: tar.TypeReg,
			Uid: os.Geteuid(), Gid: os.Getegid(), ModTime: time.Unix(1, 0).UTC(),
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatalf("write tar header %q: %v", file.Name, err)
		}
		if _, err := io.WriteString(writer, file.Body); err != nil {
			t.Fatalf("write tar body %q: %v", file.Name, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close tar fixture: %v", err)
	}
	return output.Bytes()
}

// gzipBytes returns a deterministic gzip encoding of one uncompressed layer stream.
func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := gzip.NewWriter(&output)
	writer.Header.ModTime = time.Unix(1, 0).UTC()
	writer.Header.OS = 255
	if _, err := writer.Write(raw); err != nil {
		t.Fatalf("write gzip fixture: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close gzip fixture: %v", err)
	}
	return output.Bytes()
}

// writeLayoutBlob publishes one test blob at its canonical SHA-256 OCI path.
func writeLayoutBlob(t *testing.T, blobRoot, mediaType string, payload []byte) Descriptor {
	t.Helper()
	digest := digestBytes(payload)
	path := filepath.Join(blobRoot, strings.TrimPrefix(digest, "sha256:"))
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatalf("write OCI blob: %v", err)
	}
	return Descriptor{MediaType: mediaType, Digest: digest, Size: int64(len(payload))}
}

// digestBytes returns the canonical content identity using the parser test helper.
func digestBytes(payload []byte) string {
	return testDigest(string(payload))
}

// assertFileBody verifies one materialized rootfs file without retaining an open handle.
func assertFileBody(t *testing.T, name, expected string) {
	t.Helper()
	payload, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read materialized file %q: %v", name, err)
	}
	if string(payload) != expected {
		t.Fatalf("materialized file %q = %q, want %q", name, payload, expected)
	}
}

// assertPublishedBlobCount verifies same-content re-import did not create additional published identities.
func assertPublishedBlobCount(t *testing.T, root string, expected int) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read published content blobs: %v", err)
	}
	if len(entries) != expected {
		t.Fatalf("published blob count = %d, want %d", len(entries), expected)
	}
}

// assertOperationActive verifies interruption retained a resumable operation instead of fabricating terminal failure.
func assertOperationActive(t *testing.T, store state.Store, id operation.OperationID) {
	t.Helper()
	if err := store.View(context.Background(), func(reader state.Reader) error {
		record, err := reader.GetOperation(id)
		if err != nil {
			return err
		}
		if !record.Operation.State.Active() {
			t.Fatalf("interrupted operation state = %q, want active", record.Operation.State)
		}
		return nil
	}); err != nil {
		t.Fatalf("inspect interrupted operation: %v", err)
	}
}

// Discover delegates original inventory acquisition without bypassing startup verification.
func (store *cancelOnceChainStore) Discover(ctx context.Context) (unpack.RecoveryDiscovery, error) {
	return store.delegate.Discover(ctx)
}

// Discover delegates original inventory acquisition without bypassing startup verification.
func (store *durabilityOnceChainStore) Discover(ctx context.Context) (unpack.RecoveryDiscovery, error) {
	return store.delegate.Discover(ctx)
}

// Discover delegates original inventory acquisition without bypassing startup verification.
func (store *inconsistentChainStore) Discover(ctx context.Context) (unpack.RecoveryDiscovery, error) {
	return store.delegate.Discover(ctx)
}
