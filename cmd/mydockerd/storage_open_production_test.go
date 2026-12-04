package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/bundle"
	"mydocker/internal/mount"
	"mydocker/internal/snapshot"
	"mydocker/internal/state"
)

// storageOpenFixture retains a real empty legacy state and complete storage
// layout. The intentionally invalid cgroup config stops before privileged work.
type storageOpenFixture struct {
	config        daemonConfig
	stateRaw      []byte
	stateIdentity os.FileInfo
}

// newStorageOpenFixture keeps the protected legacy state at its original path
// and builds independent image/runtime roots beneath a readable test directory.
// The real initializers exercise storage without requiring native host resources.
func newStorageOpenFixture(t *testing.T) storageOpenFixture {
	t.Helper()
	path, raw, identity := productionStartupLegacyState(t)
	base := t.TempDir()
	config := daemonConfig{statePath: path, imageRoot: filepath.Join(base, "images"), runtimeRoot: filepath.Join(base, "runtime"), cgroupRoot: "invalid-relative-cgroup"}
	for _, root := range []string{config.imageRoot, config.runtimeRoot} {
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	store, err := state.OpenFileStoreForStartup(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	blobs, _, chains, err := openImageRuntime(store, config)
	if err != nil {
		t.Fatal(err)
	}
	defer blobs.Close()
	snapshots, err := snapshot.NewFileSnapshotter(config.imageRoot, chains)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshots.Close()
	if err := ensureRuntimeFilesystemDirectories(config.runtimeRoot); err != nil {
		t.Fatal(err)
	}
	mounts, err := mount.NewManager(filepath.Join(config.runtimeRoot, "mounts"))
	if err != nil {
		t.Fatal(err)
	}
	if err := mounts.Close(); err != nil {
		t.Fatal(err)
	}
	bundles, err := bundle.NewBuilder(filepath.Join(config.runtimeRoot, "bundles"))
	if err != nil {
		t.Fatal(err)
	}
	if err := bundles.Close(); err != nil {
		t.Fatal(err)
	}
	return storageOpenFixture{config: config, stateRaw: raw, stateIdentity: identity}
}

// assertStatePreserved checks both disk identity and release of the real state
// writer locks after a production constructor error.
func (fixture storageOpenFixture) assertStatePreserved(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(fixture.config.statePath)
	info, statErr := os.Stat(fixture.config.statePath)
	if err != nil || statErr != nil || !bytes.Equal(raw, fixture.stateRaw) || !os.SameFile(info, fixture.stateIdentity) {
		t.Fatalf("startup changed dormant state: %v %v", err, statErr)
	}
	store, err := state.OpenFileStoreForStartup(context.Background(), fixture.config.statePath)
	if err != nil {
		t.Fatalf("failed startup retained state lock: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestProductionStartupDoesNotRepairPartialStorage removes each required fixed
// directory in turn. The real opener must reject without recreating any of it.
func TestProductionStartupDoesNotRepairPartialStorage(t *testing.T) {
	for _, name := range []string{"images/content", "images/content/blobs", "images/content/blobs/sha256", "images/content/staging", "images/unpacked", "images/unpacked/chains", "images/unpacked/.staging", "images/snapshots", "images/.staging", "images/.intents", "runtime/mounts", "runtime/mounts/targets", "runtime/mounts/intents", "runtime/bundles", "runtime/bundles/published", "runtime/bundles/staging"} {
		t.Run(name, func(t *testing.T) {
			fixture := newStorageOpenFixture(t)
			missing := filepath.Join(filepath.Dir(fixture.config.imageRoot), name)
			if err := os.RemoveAll(missing); err != nil {
				t.Fatal(err)
			}
			runtime, err := openProductionRuntime(context.Background(), fixture.config)
			if runtime != nil {
				_ = runtime.Close()
				t.Fatal("partial storage returned a runtime")
			}
			if err == nil {
				t.Fatal("partial storage accepted")
			}
			if _, statErr := os.Lstat(missing); !os.IsNotExist(statErr) {
				t.Fatalf("production startup repaired missing original directory %s: %v", missing, statErr)
			}
			fixture.assertStatePreserved(t)
		})
	}
}

// TestProductionStartupCompleteStorageReachesHostValidation proves the existing
// path reaches the deliberate cgroup error and preserves original storage inodes.
func TestProductionStartupCompleteStorageReachesHostValidation(t *testing.T) {
	fixture := newStorageOpenFixture(t)
	path := filepath.Join(fixture.config.imageRoot, "content", "staging", "unknown-original")
	if err := os.WriteFile(path, []byte("retain until complete discovery"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := openProductionRuntime(context.Background(), fixture.config)
	if runtime != nil {
		_ = runtime.Close()
		t.Fatal("invalid host configuration returned a runtime")
	}
	if err == nil || !strings.Contains(err.Error(), "cgroup") {
		t.Fatalf("complete storage did not reach host validation: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("early open changed unknown original: %v", err)
	}
	fixture.assertStatePreserved(t)
}
