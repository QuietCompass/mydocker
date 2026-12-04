package image

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/content"
	"mydocker/internal/state"
	"mydocker/internal/unpack"
)

// recoveryContentStore forwards real disk operations and injects only the
// discovery callback used to test composition between independently owned stores.
type recoveryContentStore struct {
	ContentStore
	discover func(context.Context) (content.RecoveryDiscovery, error)
}

// Discover lets tests wrap a real original inventory at the public boundary.
func (store recoveryContentStore) Discover(ctx context.Context) (content.RecoveryDiscovery, error) {
	return store.discover(ctx)
}

// recoveryChainStore retains actual chain operations while injecting one
// callback after another component has already acquired its original inventory.
type recoveryChainStore struct {
	ChainStore
	discover func(context.Context) (unpack.RecoveryDiscovery, error)
}

// Discover injects observation or recovery callbacks around the true disk gate.
func (store recoveryChainStore) Discover(ctx context.Context) (unpack.RecoveryDiscovery, error) {
	return store.discover(ctx)
}

// recoveryContentHandle delegates original inventory verification and records
// effects only after the real content recovery has returned its actual report.
type recoveryContentHandle struct {
	content.RecoveryDiscovery
	afterRecover func()
	afterClose   func() error
}

// Recover injects a later cross-store mutation without losing real cleanup counts.
func (handle recoveryContentHandle) Recover(ctx context.Context) (content.RecoveryReport, error) {
	report, err := handle.RecoveryDiscovery.Recover(ctx)
	if err == nil && handle.afterRecover != nil {
		handle.afterRecover()
	}
	return report, err
}

// Close reports both the actual descriptor release and an injected close failure.
func (handle recoveryContentHandle) Close() error {
	err := handle.RecoveryDiscovery.Close()
	if handle.afterClose != nil {
		err = errors.Join(err, handle.afterClose())
	}
	return err
}

// recoveryChainHandle permits the final unpack cleanup to mutate an earlier
// component, proving its surviving original witness is still mandatory.
type recoveryChainHandle struct {
	unpack.RecoveryDiscovery
	afterRecover func()
}

// Recover retains the real unpack count before invoking a later peer mutation.
func (handle recoveryChainHandle) Recover(ctx context.Context) (unpack.RecoverReport, error) {
	report, err := handle.RecoveryDiscovery.Recover(ctx)
	if err == nil && handle.afterRecover != nil {
		handle.afterRecover()
	}
	return report, err
}

// recoveryCountingStore detects any forbidden state transaction during discovery.
type recoveryCountingStore struct {
	state.Store
	updates int
}

// Update records attempted mutations while preserving the real state semantics.
func (store *recoveryCountingStore) Update(ctx context.Context, callback func(state.Tx) error) error {
	store.updates++
	return store.Store.Update(ctx, callback)
}

// newRecoveryFixture creates one fully imported real OCI Image so every test
// observes immutable blobs and chain metadata rather than synthetic validity.
func newRecoveryFixture(t *testing.T) (serviceFixture, testLayout, string) {
	t.Helper()
	workspace := privateTempDir(t)
	layout := writeTestLayout(t, workspace, "recovery", []testLayerSpec{{Files: []testLayerFile{{Name: "original", Body: "immutable\n"}}}})
	fixture := newServiceFixture(t, workspace, map[LayoutID]string{layout.ID: layout.Root}, nil)
	if _, err := fixture.Service.Import(context.Background(), ImportRequest{OperationID: "recovery-original-import", LayoutID: layout.ID}); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(fixture.ImageRoot, "content", "staging", "put-"+strings.Repeat("a", 64)+"-"+strings.Repeat("b", 32)+".tmp")
	if err := os.WriteFile(staged, []byte("original partial upload"), 0o600); err != nil {
		t.Fatal(err)
	}
	return fixture, layout, staged
}

// replaceRecoveryFile changes inode identity without changing any validated
// bytes, making late-baseline adoption distinguishable from content corruption.
func replaceRecoveryFile(t *testing.T, path string) {
	t.Helper()
	bytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".replacement", bytes, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".replacement", path); err != nil {
		t.Fatal(err)
	}
}

// assertRecoveryStagingPreserved checks the original bytes as well as inode so
// rejection cannot conceal cleanup followed by recreation of a valid candidate.
func assertRecoveryStagingPreserved(t *testing.T, path string, original os.FileInfo) {
	t.Helper()
	current, err := os.Stat(path)
	if err != nil {
		t.Fatalf("original staging was removed: %v", err)
	}
	if !os.SameFile(current, original) {
		t.Error("original staging inode changed")
	}
	assertFileBody(t, path, "original partial upload")
}

// TestServiceRecoveryChecksAllEvidenceBeforeCleanup exercises unrelated corrupt
// or unknown storage and private operation evidence through actual Service.Recover.
func TestServiceRecoveryChecksAllEvidenceBeforeCleanup(t *testing.T) {
	for _, obstruction := range []string{"unknown-chain", "unknown-content", "invalid-terminal-response", "missing-image-layer"} {
		t.Run(obstruction, func(t *testing.T) {
			fixture, layout, staged := newRecoveryFixture(t)
			original, err := os.Stat(staged)
			if err != nil {
				t.Fatal(err)
			}
			switch obstruction {
			case "unknown-chain":
				err = os.Mkdir(filepath.Join(fixture.ImageRoot, "unpacked", "chains", "unknown"), 0o700)
			case "unknown-content":
				err = os.WriteFile(filepath.Join(fixture.ImageRoot, "content", "staging", "unknown"), []byte("foreign"), 0o600)
			case "invalid-terminal-response":
				fixture.Service.store = recoveryProjectionStore{Store: fixture.State, mutate: func(records []state.OperationRecord) {
					for index := range records {
						if records[index].Operation.ID == "recovery-original-import" {
							records[index].Operation.Response = []byte(`{"schema_version":1,"removed":true}`)
						}
					}
				}}

			case "missing-image-layer":
				value, getErr := fixture.Service.Get(context.Background(), Selector{Digest: layout.ManifestDigest})
				if getErr != nil {
					t.Fatal(getErr)
				}
				err = os.Remove(filepath.Join(fixture.ImageRoot, "content", "blobs", "sha256", strings.TrimPrefix(value.Layers[0].Digest, "sha256:")))
			}
			if err != nil {
				t.Fatal(err)
			}
			counting := &recoveryCountingStore{Store: fixture.Service.store}
			fixture.Service.store = counting
			report, err := fixture.Service.Recover(context.Background())
			if err == nil || report.Content.Removed != 0 || report.Unpack.RemovedStaging != 0 || counting.updates != 0 {
				t.Errorf("incomplete graph permitted recovery: report=%+v updates=%d err=%v", report, counting.updates, err)
			}
			if obstruction == "unknown-content" && report.Content.Preserved != 1 {
				t.Errorf("unknown original count was lost: %+v", report)
			}
			assertRecoveryStagingPreserved(t, staged, original)
		})
	}
}

// TestServiceRecoveryRejectsLatePeerDiscoveryReplacement proves a later real
// unpack discovery cannot establish a replacement baseline for original content.
func TestServiceRecoveryRejectsLatePeerDiscoveryReplacement(t *testing.T) {
	fixture, layout, staged := newRecoveryFixture(t)
	original, err := os.Stat(staged)
	if err != nil {
		t.Fatal(err)
	}
	fixture.Service.chains = recoveryChainStore{ChainStore: fixture.Chains, discover: func(ctx context.Context) (unpack.RecoveryDiscovery, error) {
		handle, err := fixture.Chains.Discover(ctx)
		if err == nil {
			replaceRecoveryFile(t, filepath.Join(fixture.ImageRoot, "content", "blobs", "sha256", strings.TrimPrefix(layout.ManifestDigest, "sha256:")))
		}
		return handle, err
	}}
	if handle, err := fixture.Service.Discover(context.Background()); err == nil || handle != nil {
		t.Fatalf("late replacement was adopted: handle=%v err=%v", handle, err)
	}
	assertRecoveryStagingPreserved(t, staged, original)
}

// TestServiceRecoveryKeepsUnactedOriginalsAndPartialCounts replaces an unpack
// original after real content cleanup and requires rejection with its actual count.
func TestServiceRecoveryKeepsUnactedOriginalsAndPartialCounts(t *testing.T) {
	fixture, _, _ := newRecoveryFixture(t)
	unpackStaging := filepath.Join(fixture.ImageRoot, "unpacked", ".staging", "chain-stale")
	if err := os.Mkdir(unpackStaging, 0o700); err != nil {
		t.Fatal(err)
	}
	fixture.Service.content = recoveryContentStore{ContentStore: fixture.Content, discover: func(ctx context.Context) (content.RecoveryDiscovery, error) {
		handle, err := fixture.Content.Discover(ctx)
		return recoveryContentHandle{RecoveryDiscovery: handle, afterRecover: func() {
			if err := os.Mkdir(filepath.Join(fixture.ImageRoot, "unpacked", ".staging", "chain-late"), 0o700); err != nil {
				t.Fatal(err)
			}
		}}, err
	}}
	report, err := fixture.Service.Recover(context.Background())
	if err == nil || report.Content.Removed != 1 || report.Unpack.RemovedStaging != 0 {
		t.Errorf("late unpack mutation result=%+v err=%v", report, err)
	}
	if _, err := os.Stat(unpackStaging); err != nil {
		t.Errorf("untouched unpack staging was removed: %v", err)
	}
}

// TestServiceRecoveryVerifiesContentAfterUnpackCleanup checks that an already
// used content inventory continues to protect its original published objects.
func TestServiceRecoveryVerifiesContentAfterUnpackCleanup(t *testing.T) {
	fixture, layout, _ := newRecoveryFixture(t)
	fixture.Service.chains = recoveryChainStore{ChainStore: fixture.Chains, discover: func(ctx context.Context) (unpack.RecoveryDiscovery, error) {
		handle, err := fixture.Chains.Discover(ctx)
		return recoveryChainHandle{RecoveryDiscovery: handle, afterRecover: func() {
			replaceRecoveryFile(t, filepath.Join(fixture.ImageRoot, "content", "blobs", "sha256", strings.TrimPrefix(layout.ManifestDigest, "sha256:")))
		}}, err
	}}
	report, err := fixture.Service.Recover(context.Background())
	if err == nil || report.Content.Removed != 1 {
		t.Errorf("used content witness was discarded: report=%+v err=%v", report, err)
	}
}

// TestServiceRecoveryAllowsRemovedImageHistory verifies terminal import results
// are evicted before a successful Image deletion and abandoned layout source.
func TestServiceRecoveryAllowsRemovedImageHistory(t *testing.T) {
	workspace := privateTempDir(t)
	layout := writeTestLayout(t, workspace, "history", []testLayerSpec{{Files: []testLayerFile{{Name: "original", Body: "immutable"}}}})
	store, err := state.NewMemoryStoreWithRetention(state.RetentionPolicy{TerminalOperationLimit: 1, OperationIdentityLimit: 16, EventLimit: 64})
	if err != nil {
		t.Fatal(err)
	}
	fixture := newServiceFixture(t, workspace, map[LayoutID]string{layout.ID: layout.Root}, store)
	if _, err := fixture.Service.Import(context.Background(), ImportRequest{OperationID: "history-import", LayoutID: layout.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.Service.Remove(context.Background(), "history-noop", Selector{Reference: "example.test/absent:latest"}); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(fixture.ImageRoot, "content", "staging", "put-"+strings.Repeat("a", 64)+"-"+strings.Repeat("b", 32)+".tmp")
	if err := os.WriteFile(staged, []byte("original partial upload"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := fixture.Service.Remove(context.Background(), "recovery-remove", Selector{Digest: layout.ManifestDigest}); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(layout.Root); err != nil {
		t.Fatal(err)
	}
	report, err := fixture.Service.Recover(context.Background())
	if err != nil || report.Content.Removed != 1 {
		t.Fatalf("legal removed Image history rejected: report=%+v err=%v", report, err)
	}
}

// TestServiceRecoveryCloseSharesOwnership verifies copies cannot revive or
// recover an abandoned inventory, while the borrowed stores remain usable.
func TestServiceRecoveryCloseSharesOwnership(t *testing.T) {
	fixture, layout, staged := newRecoveryFixture(t)
	discovery, err := fixture.Service.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	copy := *discovery
	if err := discovery.Close(); err != nil {
		t.Fatal(err)
	}
	if err := copy.Verify(context.Background()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("closed copy Verify=%v", err)
	}
	if _, err := copy.Recover(context.Background()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("closed copy Recover=%v", err)
	}
	if err := copy.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staged); err != nil {
		t.Error(err)
	}
	if _, err := fixture.Service.Ensure(context.Background(), layout.ManifestDigest); err != nil {
		t.Errorf("borrowed stores were closed: %v", err)
	}
}

// TestServiceRecoveryFreezesOriginalState rejects a valid later transaction
// before cleanup, rather than treating it as the original discovered state.
func TestServiceRecoveryFreezesOriginalState(t *testing.T) {
	fixture, _, staged := newRecoveryFixture(t)
	original, err := os.Stat(staged)
	if err != nil {
		t.Fatal(err)
	}
	discovery, err := fixture.Service.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer discovery.Close()
	if err := fixture.State.Update(context.Background(), func(tx state.Tx) error {
		record, err := tx.GetOperation("recovery-original-import")
		if err != nil {
			return err
		}
		_, err = tx.PutOperation(record, record.Revision)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := discovery.Recover(context.Background()); !errors.Is(err, state.ErrRevisionConflict) {
		t.Errorf("later valid state became baseline: %v", err)
	}
	assertRecoveryStagingPreserved(t, staged, original)
}

// TestServiceRecoveryRejectsActiveIntentMismatch verifies canonical request
// binding errors are rejected before any real staging cleanup or state update.
func TestServiceRecoveryRejectsActiveIntentMismatch(t *testing.T) {
	fixture, layout, staged := newRecoveryFixture(t)
	original, err := os.Stat(staged)
	if err != nil {
		t.Fatal(err)
	}
	interrupted, err := NewService(fixture.State, mustCatalog(t, map[LayoutID]string{layout.ID: layout.Root}), fixture.Content, &cancelOnceChainStore{delegate: fixture.Chains})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := interrupted.Import(context.Background(), ImportRequest{OperationID: "recovery-active", LayoutID: layout.ID}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	fixture.Service.store = recoveryProjectionStore{Store: fixture.State, mutate: func(records []state.OperationRecord) {
		for index := range records {
			if records[index].Operation.ID != "recovery-active" {
				continue
			}
			response, err := decodeDurableResponse(records[index].Operation.Response)
			if err != nil {
				t.Fatal(err)
			}
			response.Intent.Reference = "example.test/changed:latest"
			records[index].Operation.Response, err = encodeDurableResponse(response)
			if err != nil {
				t.Fatal(err)
			}
		}
	}}

	counting := &recoveryCountingStore{Store: fixture.Service.store}
	fixture.Service.store = counting
	if _, err := fixture.Service.Recover(context.Background()); !errors.Is(err, state.ErrInvalidRecord) {
		t.Errorf("mismatched active intent recovered: %v", err)
	}
	if counting.updates != 0 {
		t.Errorf("invalid intent attempted %d state writes", counting.updates)
	}
	assertRecoveryStagingPreserved(t, staged, original)
}

// recoveryProjectionStore injects corrupt private response evidence at the read
// boundary because the genuine state writer correctly rejects such mutations.
type recoveryProjectionStore struct {
	state.Store
	mutate func([]state.OperationRecord)
}

// View preserves a real coherent store view while projecting one bad read fact.
func (store recoveryProjectionStore) View(ctx context.Context, callback func(state.Reader) error) error {
	return store.Store.View(ctx, func(reader state.Reader) error {
		return callback(recoveryProjectionReader{Reader: reader, mutate: store.mutate})
	})
}

// recoveryProjectionReader changes only cloned operations returned by List.
type recoveryProjectionReader struct {
	state.Reader
	mutate func([]state.OperationRecord)
}

// ListOperations presents deterministic bad private evidence without disk writes.
func (reader recoveryProjectionReader) ListOperations() ([]state.OperationRecord, error) {
	records, err := reader.Reader.ListOperations()
	if err == nil {
		reader.mutate(records)
	}
	return records, err
}

// TestServiceRecoveryFailureConsumesHandlesAndKeepsCounts checks cancellation
// after real cleanup and final Close failure both retain effects and drain handles.
func TestServiceRecoveryFailureConsumesHandlesAndKeepsCounts(t *testing.T) {
	for _, fault := range []string{"cancel-after-content", "close-error"} {
		t.Run(fault, func(t *testing.T) {
			fixture, _, _ := newRecoveryFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			closed := 0
			closeErr := errors.New("injected content discovery close error")
			fixture.Service.content = recoveryContentStore{ContentStore: fixture.Content, discover: func(ctx context.Context) (content.RecoveryDiscovery, error) {
				handle, err := fixture.Content.Discover(ctx)
				return recoveryContentHandle{RecoveryDiscovery: handle, afterRecover: func() {
					if fault == "cancel-after-content" {
						cancel()
					}
				}, afterClose: func() error {
					closed++
					if fault == "close-error" {
						return closeErr
					}
					return nil
				}}, err
			}}
			discovery, err := fixture.Service.Discover(ctx)
			if err != nil {
				t.Fatal(err)
			}
			copy := *discovery
			report, err := discovery.Recover(ctx)
			want := context.Canceled
			if fault == "close-error" {
				want = closeErr
			}
			if !errors.Is(err, want) || report.Content.Removed != 1 || closed != 1 {
				t.Errorf("failed recovery lost ownership/count: report=%+v closed=%d err=%v", report, closed, err)
			}
			if err := copy.Close(); err != nil || closed != 1 {
				t.Errorf("copy closed owned handle again: count=%d err=%v", closed, err)
			}
			if err := copy.Verify(context.Background()); !errors.Is(err, os.ErrClosed) {
				t.Errorf("failed recovery left live witness: %v", err)
			}
		})
	}
}

// TestServiceRecoveryRejectsCanceledOrMissingInventories ensures no optional
// dependency fallback or invalid context can permit real staging cleanup.
func TestServiceRecoveryRejectsCanceledOrMissingInventories(t *testing.T) {
	for _, fault := range []string{"nil-context", "canceled-context", "nil-content", "nil-unpack"} {
		t.Run(fault, func(t *testing.T) {
			fixture, _, staged := newRecoveryFixture(t)
			original, err := os.Stat(staged)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			switch fault {
			case "nil-context":
				ctx = nil
			case "canceled-context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-content":
				fixture.Service.content = recoveryContentStore{ContentStore: fixture.Content, discover: func(context.Context) (content.RecoveryDiscovery, error) { return nil, nil }}
			case "nil-unpack":
				fixture.Service.chains = recoveryChainStore{ChainStore: fixture.Chains, discover: func(context.Context) (unpack.RecoveryDiscovery, error) { return nil, nil }}
			}
			if discovery, err := fixture.Service.Discover(ctx); err == nil || discovery != nil {
				t.Errorf("incomplete discovery accepted: handle=%v err=%v", discovery, err)
			}
			assertRecoveryStagingPreserved(t, staged, original)
		})
	}
}

// TestServiceRecoveryFinalContentCloseCannotReplaceUnpackOriginal exercises a
// same-byte metadata replacement after the unpack witness has closed, requiring
// the cross-component final native gate to reject it and retain actual cleanup.
func TestServiceRecoveryFinalContentCloseCannotReplaceUnpackOriginal(t *testing.T) {
	fixture, layout, _ := newRecoveryFixture(t)
	value, err := fixture.Service.Get(context.Background(), Selector{Digest: layout.ManifestDigest})
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fixture.Chains.Get(context.Background(), value.ChainID)
	if err != nil {
		t.Fatal(err)
	}
	metadata := filepath.Join(filepath.Dir(chain.RootFS), "metadata.json")
	fixture.Service.content = recoveryContentStore{ContentStore: fixture.Content, discover: func(ctx context.Context) (content.RecoveryDiscovery, error) {
		handle, err := fixture.Content.Discover(ctx)
		return recoveryContentHandle{RecoveryDiscovery: handle, afterClose: func() error {
			replaceRecoveryFile(t, metadata)
			return nil
		}}, err
	}}
	report, err := fixture.Service.Recover(context.Background())
	if err == nil || report.Content.Removed != 1 {
		t.Errorf("final content Close replaced a closed unpack original: report=%+v err=%v", report, err)
	}
}
