//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/storagequota"
)

// storageActorFreshManagerFixture retains observable original/Close results;
// ordinary tests cannot reach quota syscalls or an actor constructor.
type storageActorFreshManagerFixture struct {
	original                      storagequota.ManagerOriginal
	allocations                   []storagequota.Allocation
	observeErr, listErr, closeErr error
	closes                        int
}

// ObserveOriginal returns the injected original for exact preflight join tests.
func (manager *storageActorFreshManagerFixture) ObserveOriginal(context.Context) (storagequota.ManagerOriginal, error) {
	return manager.original, manager.observeErr
}

// List exposes historical allocations without granting any write interface.
func (manager *storageActorFreshManagerFixture) List(context.Context) ([]storagequota.Allocation, error) {
	return manager.allocations, manager.listErr
}

// Close records each actual consumption, including an unknown close result.
func (manager *storageActorFreshManagerFixture) Close() error {
	manager.closes++
	return manager.closeErr
}

// storageActorInitializeFixture uses real temporary file inventories with fake
// native identities; logical operator paths stay distinct from test directories.
func storageActorInitializeFixture(t *testing.T) (StorageActorConfig, storageActorInitializeOps, *storageActorFreshManagerFixture, map[string]string, *int) {
	t.Helper()
	config := storageActorOperatorFixture()
	paths := map[string]string{}
	identities := map[string]quotaPinIdentity{}
	for index, path := range []string{config.ControllerRoot, filepath.Join(config.ControllerRoot, "journal"), filepath.Join(config.ControllerRoot, "pins"), config.BundleRoot, config.RuntimeRoot, config.QuotaRoot} {
		physical := filepath.Join(t.TempDir(), "private")
		if index == 1 || index == 2 {
			physical = filepath.Join(paths[config.ControllerRoot], filepath.Base(path))
		}
		if err := os.Mkdir(physical, 0700); err != nil {
			t.Fatal(err)
		}
		paths[path] = physical
		identity := quotaPinIdentity{Device: 1, Inode: uint64(100 + index), Generation: 7, MountID: 3, UniqueMountID: 300, Mode: unix.S_IFDIR | 0700, Magic: unix.EXT4_SUPER_MAGIC}
		if path == config.QuotaRoot {
			identity.Device = 2
			identity.Inode = 2
			identity.MountID = 4
			identity.UniqueMountID = 400
		}
		identities[physical] = identity
	}
	original := storagequota.ManagerOriginal{SchemaVersion: 1, Config: config.QuotaManager}
	original.Root.FilesystemUUID = strings.Repeat("1", 32)
	original.Root.Inode = 2
	original.Root.Generation = 7
	original.Epoch.BootID = "12345678-1234-1234-1234-123456789abc"
	original.Epoch.Device = 2
	original.Epoch.MountID = 4
	original.Epoch.UniqueMountID = 400
	manager := &storageActorFreshManagerFixture{original: original}
	calls := new(int)
	staticPath := filepath.Join(t.TempDir(), "shim")
	if err := os.WriteFile(staticPath, []byte("fixture-original"), 0600); err != nil {
		t.Fatal(err)
	}
	var preflightRoot *os.File
	ops := storageActorInitializeOps{
		root: func() bool { return true }, load: func(string, string) (StorageActorConfig, error) { return config, nil },
		open: func(path string) (*os.File, error) {
			physical, ok := paths[path]
			if !ok {
				return nil, errors.New("unexpected path")
			}
			file, err := os.Open(physical)
			if path == config.QuotaRoot && preflightRoot == nil && err == nil {
				preflightRoot = file
			}
			return file, err
		},
		identity: func(file *os.File) (quotaPinIdentity, error) {
			value, ok := identities[file.Name()]
			if !ok {
				return value, errors.New("unexpected identity")
			}
			return value, nil
		},
		lock: func(*os.File) error { return nil }, close: func(file *os.File) error { return file.Close() },
		static: func(string, string) (*os.File, error) { return os.Open(staticPath) }, self: func(*os.File, string, string) error { return nil },
		initialize: func(_ context.Context, path string, original *os.File, managerConfig storagequota.ManagerConfig) (storageActorFreshManager, error) {
			if path != config.QuotaRoot || original == nil || original != preflightRoot || managerConfig != config.QuotaManager {
				t.Fatal("allocator did not receive the retained preflight root and configuration")
			}
			*calls++
			return manager, nil
		},
	}
	return config, ops, manager, paths, calls
}

// TestStorageActorInitializeFreshPreflight verifies the only mutation follows
// complete original checks and leaves the snapshot child for explicit setup.
func TestStorageActorInitializeFreshPreflight(t *testing.T) {
	config, ops, manager, paths, calls := storageActorInitializeFixture(t)
	if err := initializeStorageActorNodeWith(context.Background(), "config", "digest", ops); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 || manager.closes != 1 {
		t.Fatal("initializer or Close repeated", *calls, manager.closes)
	}
	if _, err := os.Lstat(filepath.Join(paths[config.QuotaRoot], filepath.Base(config.SnapshotRoot))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("initializer created snapshot implicitly", err)
	}
}

// TestStorageActorInitializeRejectsBeforeEffects covers unsafe control history,
// config and filesystem replacements without invoking the allocator at all.
func TestStorageActorInitializeRejectsBeforeEffects(t *testing.T) {
	for _, fault := range []string{"not-root", "config", "lock", "journal", "pins", "controller-unknown", "bundle", "runtime", "snapshot", "snapshot-symlink", "shared-device", "not-filesystem-root", "mount-change", "self", "temporary-close"} {
		t.Run(fault, func(t *testing.T) {
			config, ops, manager, paths, calls := storageActorInitializeFixture(t)
			failure := errors.New("injected preflight failure")
			switch fault {
			case "not-root":
				ops.root = func() bool { return false }
			case "config":
				ops.load = func(string, string) (StorageActorConfig, error) { return config, failure }
			case "lock":
				ops.lock = func(*os.File) error { return failure }
			case "self":
				ops.self = func(*os.File, string, string) error { return failure }
			case "journal", "pins", "controller-unknown", "bundle", "runtime":
				path := map[string]string{"journal": filepath.Join(config.ControllerRoot, "journal"), "pins": filepath.Join(config.ControllerRoot, "pins"), "controller-unknown": config.ControllerRoot, "bundle": config.BundleRoot, "runtime": config.RuntimeRoot}[fault]
				if err := os.WriteFile(filepath.Join(paths[path], "prior"), []byte("original"), 0600); err != nil {
					t.Fatal(err)
				}
			case "snapshot":
				if err := os.Mkdir(filepath.Join(paths[config.QuotaRoot], "snapshots"), 0700); err != nil {
					t.Fatal(err)
				}
			case "snapshot-symlink":
				if err := os.Symlink("missing", filepath.Join(paths[config.QuotaRoot], "snapshots")); err != nil {
					t.Fatal(err)
				}
			case "shared-device", "not-filesystem-root", "mount-change":
				identity := ops.identity
				reads := 0
				ops.identity = func(file *os.File) (quotaPinIdentity, error) {
					value, err := identity(file)
					if file.Name() == paths[config.QuotaRoot] {
						reads++
						switch fault {
						case "shared-device":
							value.Device = 1
						case "not-filesystem-root":
							value.Inode = 8
						case "mount-change":
							if reads > 1 {
								value.UniqueMountID++
							}
						}
					}
					return value, err
				}
			case "temporary-close":
				closeOriginal := ops.close
				ops.close = func(file *os.File) error { return errors.Join(closeOriginal(file), failure) }
			}
			if err := initializeStorageActorNodeWith(context.Background(), "config", "digest", ops); err == nil || *calls != 0 || manager.closes != 0 {
				t.Fatal("preflight reached allocator", err, *calls, manager.closes)
			}
		})
	}
}

// TestStorageActorInitializeLateFailuresRetainUnknown checks all post-write
// readback and Close failures; no retry, cleanup or second initializer is called.
func TestStorageActorInitializeLateFailuresRetainUnknown(t *testing.T) {
	for _, fault := range []string{"mutation-error", "nil-manager", "observe", "foreign-original", "list", "old-allocation", "manager-close", "directory-change", "config-change", "late-self"} {
		t.Run(fault, func(t *testing.T) {
			config, ops, manager, paths, calls := storageActorInitializeFixture(t)
			failure := errors.New("injected late failure")
			initialize := ops.initialize
			ops.initialize = func(ctx context.Context, path string, original *os.File, configuration storagequota.ManagerConfig) (storageActorFreshManager, error) {
				value, err := initialize(ctx, path, original, configuration)
				switch fault {
				case "mutation-error":
					return value, failure
				case "nil-manager":
					return nil, nil
				case "directory-change":
					if writeErr := os.WriteFile(filepath.Join(paths[config.BundleRoot], "late-original"), []byte("preserve"), 0600); writeErr != nil {
						t.Fatal(writeErr)
					}
				}
				return value, err
			}
			switch fault {
			case "observe":
				manager.observeErr = failure
			case "foreign-original":
				manager.original.Epoch.UniqueMountID++
			case "list":
				manager.listErr = failure
			case "old-allocation":
				manager.allocations = []storagequota.Allocation{{}}
			case "manager-close":
				manager.closeErr = failure
			case "config-change":
				ops.load = func(string, string) (StorageActorConfig, error) {
					copy := config
					if *calls > 0 {
						copy.StaticShimSHA256 = strings.Repeat("9", 64)
					}
					return copy, nil
				}
			case "late-self":
				ops.self = func(*os.File, string, string) error {
					if *calls > 0 {
						return failure
					}
					return nil
				}
			}
			err := initializeStorageActorNodeWith(context.Background(), "config", "digest", ops)
			wantCloses := 1
			if fault == "nil-manager" {
				wantCloses = 0
			}
			if err == nil || *calls != 1 || manager.closes != wantCloses {
				t.Fatal("late unknown passed or repeated", err, *calls, manager.closes)
			}
		})
	}
}
