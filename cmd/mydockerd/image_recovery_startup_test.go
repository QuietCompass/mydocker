package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/filesystem"
	"mydocker/internal/state"
)

// imageRecoveryStartupFixture retains actual state and image stores for daemon
// startup tests; only host filesystem observations are replaced by bounded fakes.
type imageRecoveryStartupFixture struct {
	runtime     *productionRuntime
	statePath   string
	stateRaw    []byte
	stateInfo   os.FileInfo
	imageRoot   string
	stagingPath string
	stagingRaw  []byte
	stagingInfo os.FileInfo
}

// newImageRecoveryStartupFixture opens a real dormant schema-14 state and the
// production image composition, then adds one recognizable abandoned content file.
func newImageRecoveryStartupFixture(t *testing.T) *imageRecoveryStartupFixture {
	t.Helper()
	path, raw, info := productionStartupLegacyState(t)
	store, err := state.OpenFileStoreForStartup(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	root := filepath.Join(filepath.Dir(filepath.Dir(path)), "images")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	blobs, images, _, err := openImageRuntime(store, daemonConfig{imageRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := blobs.Close(); err != nil {
			t.Error(err)
		}
	})
	staging := filepath.Join(root, "content", "staging", "put-"+strings.Repeat("a", 64)+"-"+strings.Repeat("b", 32)+".tmp")
	payload := []byte("abandoned content bytes")
	if err := os.WriteFile(staging, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	stagingInfo, err := os.Stat(staging)
	if err != nil {
		t.Fatal(err)
	}
	return &imageRecoveryStartupFixture{
		runtime:   &productionRuntime{store: store, contentStore: blobs, imageService: images},
		statePath: path, stateRaw: raw, stateInfo: info, imageRoot: root,
		stagingPath: staging, stagingRaw: payload, stagingInfo: stagingInfo,
	}
}

// assertDormant checks the exact original state before any migration, retention,
// or transaction callback can be mistaken for a successful startup gate.
func (fixture *imageRecoveryStartupFixture) assertDormant(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(fixture.statePath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(fixture.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, fixture.stateRaw) || !os.SameFile(info, fixture.stateInfo) {
		t.Error("image discovery failure migrated or replaced original durable state")
	}
	called := false
	err = fixture.runtime.store.Update(context.Background(), func(state.Tx) error {
		called = true
		return nil
	})
	if !errors.Is(err, state.ErrFileStoreNotActivated) || called {
		t.Errorf("image discovery failure opened state writes: callback=%v error=%v", called, err)
	}
}

// assertStaging checks retained payload and inode independently of the state
// assertion so an early cleanup cannot be hidden by another startup error.
func (fixture *imageRecoveryStartupFixture) assertStaging(t *testing.T) {
	t.Helper()
	raw, readErr := os.ReadFile(fixture.stagingPath)
	info, statErr := os.Stat(fixture.stagingPath)
	if readErr != nil || statErr != nil {
		t.Errorf("startup removed staging before complete image discovery: read=%v stat=%v", readErr, statErr)
		return
	}
	if !bytes.Equal(raw, fixture.stagingRaw) || !os.SameFile(info, fixture.stagingInfo) {
		t.Error("startup changed the retained staging bytes or inode")
	}
}

// TestImageRecoveryStartupRejectsBadInventoryBeforeStateActivation exercises
// the actual production recoverStorage with unrelated valid cleanup candidates
// and later invalid content, chain, or unknown staging inventory.
func TestImageRecoveryStartupRejectsBadInventoryBeforeStateActivation(t *testing.T) {
	for _, scenario := range []string{"unknown-chain", "corrupt-published-blob", "unknown-content-staging"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newImageRecoveryStartupFixture(t)
			var path string
			switch scenario {
			case "unknown-chain":
				path = filepath.Join(fixture.imageRoot, "unpacked", "chains", "unknown-chain")
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			case "corrupt-published-blob":
				path = filepath.Join(fixture.imageRoot, "content", "blobs", "sha256", strings.Repeat("c", 64))
				if err := os.WriteFile(path, []byte("incorrect digest"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "unknown-content-staging":
				path = filepath.Join(fixture.imageRoot, "content", "staging", "unknown")
				if err := os.WriteFile(path, []byte("unowned"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := fixture.runtime.recoverStorage(context.Background()); err == nil {
				t.Error("invalid complete image inventory did not reject startup")
			}
			fixture.assertDormant(t)
			fixture.assertStaging(t)
			if _, err := os.Lstat(path); err != nil {
				t.Errorf("invalid image original was removed: %v", err)
			}
		})
	}
}

// TestImageRecoveryStartupLateFilesystemObservationKeepsOriginalInventory
// changes image inventory in the actual filesystem provider's last discovery
// callback; daemon must revalidate its original image handle before state activation.
func TestImageRecoveryStartupLateFilesystemObservationKeepsOriginalInventory(t *testing.T) {
	for _, scenario := range []string{"same-bytes-new-inode", "same-inode-new-bytes", "added-valid-blob"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newImageRecoveryStartupFixture(t)
			var order []string
			effects := 0
			observed := false
			late := &stateStartupPeerBundles{order: &order, observe: func() error {
				if observed {
					return errors.New("unexpected repeated final filesystem observation")
				}
				observed = true
				fixture.assertDormant(t)
				switch scenario {
				case "same-bytes-new-inode":
					temporary := fixture.stagingPath + ".replacement"
					if err := os.WriteFile(temporary, fixture.stagingRaw, 0o600); err != nil {
						return err
					}
					if err := os.Rename(temporary, fixture.stagingPath); err != nil {
						return err
					}
					info, err := os.Stat(fixture.stagingPath)
					if err != nil || os.SameFile(info, fixture.stagingInfo) {
						return errors.Join(errors.New("replacement fixture did not change inode"), err)
					}
					fixture.stagingInfo = info
				case "same-inode-new-bytes":
					fixture.stagingRaw = []byte("changed by final filesystem observation")
					if err := os.WriteFile(fixture.stagingPath, fixture.stagingRaw, 0o600); err != nil {
						return err
					}
				case "added-valid-blob":
					payload := []byte("new valid content outside original inventory")
					digest := sha256.Sum256(payload)
					path := filepath.Join(fixture.imageRoot, "content", "blobs", "sha256", hex.EncodeToString(digest[:]))
					if err := os.WriteFile(path, payload, 0o600); err != nil {
						return err
					}
				}
				return nil
			}}
			provider, err := filesystem.NewProvider(
				fixture.runtime.imageService, fixture.runtime.contentStore,
				&stateStartupPeerSnapshots{effects: &effects, order: &order},
				&stateStartupPeerMounts{order: &order}, late,
			)
			if err != nil {
				t.Fatal(err)
			}
			fixture.runtime.filesystem = provider
			if err := fixture.runtime.recoverStorage(context.Background()); err == nil {
				t.Error("changed original image inventory did not reject startup")
			}
			if !observed || effects != 0 {
				t.Errorf("final observation=%v filesystem cleanup calls=%d", observed, effects)
			}
			fixture.assertDormant(t)
			fixture.assertStaging(t)
		})
	}
}

// TestImageRecoveryStartupValidGraphActivatesAndCleans exercises the successful
// daemon path with real state migration and real removal of one known staging file.
func TestImageRecoveryStartupValidGraphActivatesAndCleans(t *testing.T) {
	fixture := newImageRecoveryStartupFixture(t)
	if err := fixture.runtime.recoverStorage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(fixture.stagingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("known staging cleanup error=%v, want absent", err)
	}
	called := false
	if err := fixture.runtime.store.Update(context.Background(), func(state.Tx) error {
		called = true
		return nil
	}); err != nil || !called {
		t.Fatalf("verified image startup did not activate state: called=%v error=%v", called, err)
	}
	if err := fixture.runtime.recoverStorage(context.Background()); err != nil {
		t.Fatalf("repeated successful recovery: %v", err)
	}
}
