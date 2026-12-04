package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"mydocker/internal/bundle"
	"mydocker/internal/content"
	"mydocker/internal/filesystem"
	imagepkg "mydocker/internal/image"
	"mydocker/internal/mount"
	"mydocker/internal/snapshot"
	"mydocker/internal/state"
)

// storageFreshReadHook models a late filesystem change after a real state View,
// without giving a production callback permission to write durable state.
type storageFreshReadHook struct {
	state.Store
	after func()
}

// View performs the original immutable state read before the one-shot test hook.
func (store *storageFreshReadHook) View(ctx context.Context, read func(state.Reader) error) error {
	err := store.Store.View(ctx, read)
	if store.after != nil {
		after := store.after
		store.after = nil
		after()
	}
	return err
}

// freshStorageOpenFixture removes only its own initialized temporary children,
// leaving two empty original roots and an untouched dormant legacy state.
func freshStorageOpenFixture(t *testing.T) (storageOpenFixture, *state.FileStore) {
	t.Helper()
	fixture := newStorageOpenFixture(t)
	paths := storageLayoutPaths(fixture.config)
	for index := len(paths) - 1; index >= 0; index-- {
		if paths[index] != fixture.config.imageRoot && paths[index] != fixture.config.runtimeRoot {
			if err := os.RemoveAll(paths[index]); err != nil {
				t.Fatal(err)
			}
		}
	}
	store, err := state.OpenFileStoreForStartup(context.Background(), fixture.config.statePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return fixture, store
}

// TestStorageStartupFreshRechecksEmptyRoots rejects late foreign names written
// during state discovery, and a name introduced after admission but before init.
func TestStorageStartupFreshRechecksEmptyRoots(t *testing.T) {
	for _, name := range []string{".intents", "unknown-file"} {
		t.Run(name, func(t *testing.T) {
			fixture, store := freshStorageOpenFixture(t)
			path := filepath.Join(fixture.config.imageRoot, name)
			hooked := &storageFreshReadHook{Store: store, after: func() {
				var err error
				if name == ".intents" {
					err = os.Mkdir(path, 0o700)
				} else {
					err = os.WriteFile(path, []byte("foreign"), 0o600)
				}
				if err != nil {
					t.Fatal(err)
				}
			}}
			layout, err := discoverStorageStartupLayout(context.Background(), hooked, fixture.config)
			if layout != nil {
				_ = layout.Close()
				t.Fatal("late partial layout was admitted as fresh")
			}
			if err == nil {
				t.Fatal("late entry accepted")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatal("foreign entry was removed", err)
			}
			if _, err := os.Lstat(filepath.Join(fixture.config.imageRoot, "content")); !os.IsNotExist(err) {
				t.Fatal("fresh check initialized storage", err)
			}
		})
	}
	fixture, store := freshStorageOpenFixture(t)
	layout, err := discoverStorageStartupLayout(context.Background(), store, fixture.config)
	if err != nil || layout.existing {
		t.Fatalf("empty fresh layout: %v", err)
	}
	t.Cleanup(func() { _ = layout.Close() })
	if err := os.Mkdir(filepath.Join(fixture.config.runtimeRoot, "mounts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := layout.requireFreshEmpty(context.Background()); err == nil {
		t.Fatal("entry added after admission accepted before init")
	}
}

// newStorageLayoutRecoveryFixture composes real image/snapshot/mount/bundle
// stores and captures their startup originals. An optional unreferenced chain
// and Snapshot provide valid immutable controls for the late replacement test.
func newStorageLayoutRecoveryFixture(t *testing.T, prepareSnapshot bool) (storageOpenFixture, *productionRuntime, string) {
	t.Helper()
	ctx := context.Background()
	fixture := newStorageOpenFixture(t)
	store, err := state.OpenFileStoreForStartup(ctx, fixture.config.statePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	blobs, images, chains, err := openImageRuntimeLayout(store, fixture.config, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blobs.Close() })
	snapshots, err := snapshot.OpenFileSnapshotter(fixture.config.imageRoot, chains)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = snapshots.Close() })
	control := ""
	if prepareSnapshot {
		var layer bytes.Buffer
		writer := tar.NewWriter(&layer)
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256(layer.Bytes()))
		descriptor := content.Descriptor{Digest: content.Digest(digest), Size: int64(layer.Len()), MediaType: "application/vnd.oci.image.layer.v1.tar"}
		if _, err := blobs.Put(ctx, descriptor, bytes.NewReader(layer.Bytes())); err != nil {
			t.Fatal(err)
		}
		chain, err := chains.Unpack(ctx, "", descriptor, digest)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := snapshots.Prepare(ctx, "startup-snapshot", chain.ID, "attempt-startup"); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(filepath.Join(fixture.config.imageRoot, ".intents"))
		if err != nil || len(entries) != 1 {
			t.Fatalf("snapshot control fixture: %v %d", err, len(entries))
		}
		control = filepath.Join(fixture.config.imageRoot, ".intents", entries[0].Name(), "intent.json")
	}
	mounts, err := mount.OpenManager(filepath.Join(fixture.config.runtimeRoot, "mounts"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mounts.Close() })
	bundles, err := bundle.OpenBuilder(filepath.Join(fixture.config.runtimeRoot, "bundles"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bundles.Close() })
	provider, err := filesystem.NewProvider(images, blobs, snapshots, mounts, bundles)
	if err != nil {
		t.Fatal(err)
	}
	layout, err := discoverStorageStartupLayout(ctx, store, fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = layout.Close() })
	for _, inventory := range []struct {
		name string
		read func(context.Context) (string, error)
	}{{"snapshot", snapshots.RecoveryFingerprint}, {"mount", mounts.RecoveryFingerprint}, {"bundle", bundles.RecoveryFingerprint}} {
		if err := layout.bindInventory(ctx, inventory.name, inventory.read); err != nil {
			t.Fatal(err)
		}
	}
	runtime := &productionRuntime{store: store, contentStore: blobs, imageService: images, filesystem: provider, mounts: mounts, bundles: bundles, storageLayout: layout}
	t.Cleanup(func() {
		if err := runtime.Close(); err != nil {
			t.Error(err)
		}
	})
	return fixture, runtime, control
}

// TestStorageStartupDefersSyncUntilCompleteDiscovery verifies unknown image
// inventory blocks every deferred Sync and leaves state migration gated.
func TestStorageStartupDefersSyncUntilCompleteDiscovery(t *testing.T) {
	_, runtime, _ := newStorageLayoutRecoveryFixture(t, false)
	calls := 0
	runtime.storageLayout.syncDirectory = func(*os.File) error { calls++; return nil }
	path := filepath.Join(runtime.contentStoreRootForTest(), "staging", "foreign")
	if err := os.WriteFile(path, []byte("unknown"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runtime.recoverStorage(context.Background()); err == nil {
		t.Fatal("unknown image inventory accepted")
	}
	if calls != 0 {
		t.Fatalf("sync before complete image discovery: %d", calls)
	}
	called := false
	err := runtime.store.Update(context.Background(), func(state.Tx) error { called = true; return nil })
	if !errors.Is(err, state.ErrFileStoreNotActivated) || called {
		t.Fatalf("state activated on discovery failure: %v", err)
	}
}

// contentStoreRootForTest locates the retained configured content directory
// from the startup layout without exporting paths through production APIs.
func (runtime *productionRuntime) contentStoreRootForTest() string {
	for _, entry := range runtime.storageLayout.directories {
		if filepath.Base(entry.file.Name()) == "content" {
			return entry.file.Name()
		}
	}
	return ""
}

// TestStorageStartupSyncKeepsOriginals rejects directory and valid control
// inode replacements during the first Sync, and propagates a real Sync error.
func TestStorageStartupSyncKeepsOriginals(t *testing.T) {
	for _, scenario := range []string{"directory", "snapshot-control", "sync-error"} {
		t.Run(scenario, func(t *testing.T) {
			fixture, runtime, control := newStorageLayoutRecoveryFixture(t, true)
			calls := 0
			injected := errors.New("injected original directory Sync failure")
			runtime.storageLayout.syncDirectory = func(file *os.File) error {
				calls++
				if scenario == "sync-error" {
					return injected
				}
				if err := file.Sync(); err != nil {
					return err
				}
				path := control
				if scenario == "directory" {
					path = filepath.Join(fixture.config.runtimeRoot, "bundles", "published")
				}
				original, err := os.Stat(path)
				if err != nil {
					return err
				}
				if scenario == "directory" {
					if err := os.Rename(path, filepath.Join(filepath.Dir(fixture.config.imageRoot), "original-published")); err != nil {
						return err
					}
					if err := os.Mkdir(path, 0o700); err != nil {
						return err
					}
				} else {
					payload, err := os.ReadFile(path)
					if err != nil {
						return err
					}
					if err := os.WriteFile(path+".replacement", payload, 0o600); err != nil {
						return err
					}
					if err := os.Rename(path+".replacement", path); err != nil {
						return err
					}
				}
				current, err := os.Stat(path)
				if err != nil || os.SameFile(original, current) {
					return errors.Join(errors.New("replacement did not change inode"), err)
				}
				return nil
			}
			err := runtime.recoverStorage(context.Background())
			if err == nil || calls != 1 {
				t.Fatalf("drift accepted or later Sync executed: %d %v", calls, err)
			}
			if scenario == "sync-error" && !errors.Is(err, injected) {
				t.Fatal("lost original Sync failure", err)
			}
			current, err := os.ReadFile(fixture.config.statePath)
			if err != nil || !bytes.Equal(current, fixture.stateRaw) {
				t.Fatal("Sync failure activated durable state", err)
			}
		})
	}
}

// TestStorageStartupValidRecoveryConfirmsAndClosesOnce uses native directory
// Sync and real recovery, proving repeated recovery neither reopens nor resyncs.
func TestStorageStartupValidRecoveryConfirmsAndClosesOnce(t *testing.T) {
	_, runtime, _ := newStorageLayoutRecoveryFixture(t, false)
	layout := runtime.storageLayout
	calls := 0
	layout.syncDirectory = func(file *os.File) error { calls++; return file.Sync() }
	for repeat := 0; repeat < 2; repeat++ {
		if err := runtime.recoverStorage(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if calls != len(layout.directories) || runtime.storageLayout != nil || !layout.closed {
		t.Fatalf("durability or handoff mismatch: calls=%d dirs=%d closed=%v", calls, len(layout.directories), layout.closed)
	}
	for _, entry := range layout.directories {
		if entry.file.Fd() != ^uintptr(0) {
			t.Fatal("startup retained an owned FD")
		}
	}
	if err := runtime.store.Update(context.Background(), func(state.Tx) error { return nil }); err != nil {
		t.Fatal("valid recovery did not activate state", err)
	}
}

// TestStorageStartupFreshCatalogCanRetry proves a purely invalid catalog does
// not leave partially initialized children that block a corrected configuration.
func TestStorageStartupFreshCatalogCanRetry(t *testing.T) {
	fixture, store := freshStorageOpenFixture(t)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	fixture.config.ociLayouts = map[imagepkg.LayoutID]string{"fixture": filepath.Join(filepath.Dir(fixture.config.imageRoot), "missing-layout")}
	runtime, err := openProductionRuntime(context.Background(), fixture.config)
	if runtime != nil {
		_ = runtime.Close()
		t.Fatal("invalid catalog returned runtime")
	}
	if err == nil {
		t.Fatal("invalid catalog accepted")
	}
	for _, root := range []string{fixture.config.imageRoot, fixture.config.runtimeRoot} {
		entries, err := os.ReadDir(root)
		if err != nil || len(entries) != 0 {
			t.Fatalf("catalog failure initialized %s: %d %v", root, len(entries), err)
		}
	}
	fixture.config.ociLayouts = nil
	runtime, err = openProductionRuntime(context.Background(), fixture.config)
	if runtime != nil {
		_ = runtime.Close()
		t.Fatal("invalid cgroup returned runtime")
	}
	if err == nil {
		t.Fatal("invalid cgroup accepted")
	}
	entries, readErr := os.ReadDir(filepath.Join(fixture.config.imageRoot, "content"))
	if readErr != nil || len(entries) != 2 {
		t.Fatalf("corrected catalog did not initialize: %v (%v)", readErr, err)
	}
	fixture.assertStatePreserved(t)
}
