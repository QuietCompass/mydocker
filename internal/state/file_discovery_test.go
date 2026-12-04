package state

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// startupExistingState creates a real complete current state and historical
// lock using the unchanged initializer, then releases both before discovery.
func startupExistingState(t *testing.T) string {
	t.Helper()
	path := filepath.Join(secureStateTestDir(t), "state.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// rejectStartupEffects installs failing observable mutation primitives while
// retaining native read, lock and descriptor behavior for readonly assertions.
func rejectStartupEffects(t *testing.T) filePrimitives {
	t.Helper()
	files := defaultFilePrimitives()
	files.mkdirAll = func(string, os.FileMode) error { t.Error("unexpected startup mkdir"); return unix.EPERM }
	files.chmodFile = func(*os.File, os.FileMode) error { t.Error("unexpected startup chmod"); return unix.EPERM }
	files.writeFile = func(*os.File, []byte) error { t.Error("unexpected startup write"); return unix.EPERM }
	files.syncFile = func(*os.File) error { t.Error("unexpected startup file sync"); return unix.EPERM }
	files.syncDirectory = func(*os.File) error { t.Error("unexpected startup directory sync"); return unix.EPERM }
	files.renameAt = func(*os.File, string, string) error { t.Error("unexpected startup rename"); return unix.EPERM }
	files.removeAt = func(*os.File, string) error { t.Error("unexpected startup removal"); return unix.EPERM }
	return files
}

// TestFileStartupFreshStillRequiresActivation verifies first initialization
// acquires original locks and creates state, then holds writes until the same
// returned FileStore crosses explicit activation, including nested fresh paths.
func TestFileStartupFreshStillRequiresActivation(t *testing.T) {
	for _, nested := range []bool{false, true} {
		t.Run(map[bool]string{false: "existing-directory", true: "nested-new-directory"}[nested], func(t *testing.T) {
			root := secureStateTestDir(t)
			path := filepath.Join(root, "state.json")
			if nested {
				path = filepath.Join(root, "nested", "state", "state.json")
			}
			store, err := OpenFileStoreForStartup(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			if store.discovery == nil || store.discovery.state.file == nil {
				t.Fatal("fresh store bypassed discovered state")
			}
			stateFD, lockFD, directoryFD := store.discovery.state.file, store.lockHandle, store.directoryHandle
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			called := false
			if err := store.Update(context.Background(), func(Tx) error { called = true; return nil }); !errors.Is(err, ErrFileStoreNotActivated) || called {
				t.Fatalf("fresh startup Update: called=%v err=%v", called, err)
			}
			if err := store.View(context.Background(), func(reader Reader) error {
				operations, err := reader.ListOperations()
				if err == nil && len(operations) != 0 {
					t.Error("fresh state was not empty")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if other, err := OpenFileStoreForStartup(context.Background(), path); !errors.Is(err, ErrFileStoreLocked) || other != nil {
				t.Fatalf("second startup acquired original locks: %v", err)
			}
			if err := store.ActivateDiscovered(context.Background()); err != nil {
				t.Fatal(err)
			}
			if store.discovery != nil || store.lockHandle != lockFD || store.directoryHandle != directoryFD {
				t.Fatal("activation reacquired or changed original daemon locks")
			}
			if _, err := stateFD.Stat(); err == nil || stateFD.Fd() != ^uintptr(0) {
				t.Fatal("activation did not close its retained state FD")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("activation changed already-current bytes: %v", err)
			}
			if err := store.Update(context.Background(), func(Tx) error { return nil }); err != nil {
				t.Fatal(err)
			}
			if err := store.ActivateDiscovered(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestFileStartupHistoryAndMalformedStateNeverInitialize refuses missing state
// with original lock history, missing locks beside state, malformed originals,
// and invalid input without reaching creation or durability primitives.
func TestFileStartupHistoryAndMalformedStateNeverInitialize(t *testing.T) {
	for _, scenario := range []string{"missing-state", "missing-directory", "missing-lock", "corrupt-state", "nil-context", "canceled-context", "invalid-retention"} {
		t.Run(scenario, func(t *testing.T) {
			path := startupExistingState(t)
			ctx := context.Background()
			policy := DefaultRetentionPolicy()
			switch scenario {
			case "missing-state":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "missing-directory":
				if err := os.RemoveAll(filepath.Dir(path)); err != nil {
					t.Fatal(err)
				}
			case "missing-lock":
				if err := os.Remove(stateLockPath(path)); err != nil {
					t.Fatal(err)
				}
			case "corrupt-state":
				if err := os.WriteFile(path, []byte("{invalid"), filePermission); err != nil {
					t.Fatal(err)
				}
			case "nil-context":
				ctx = nil
			case "canceled-context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "invalid-retention":
				policy.EventLimit = 0
			}
			store, err := openFileStoreForStartupWithRetentionAndPrimitives(ctx, path, policy, rejectStartupEffects(t))
			if err == nil || store != nil {
				t.Fatalf("%s initialized or opened unusable state: %v", scenario, err)
			}
			if scenario == "missing-lock" {
				if _, err := os.Lstat(stateLockPath(path)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("missing historical lock recreated: %v", err)
				}
			}
			if scenario == "missing-state" || scenario == "missing-directory" {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("missing historical state recreated: %v", err)
				}
			}
		})
	}
}

// TestFileStartupFreshSelectionDoesNotAdoptRacedHistory uses real lock/state
// creation after initial absence discovery to prove O_EXCL and final absence
// prevent another owner's state from being overwritten or adopted.
func TestFileStartupFreshSelectionDoesNotAdoptRacedHistory(t *testing.T) {
	for _, raced := range []string{"lock", "state"} {
		t.Run(raced, func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			files := defaultFilePrimitives()
			mkdir := files.mkdirAll
			foreign := []byte("preserve raced historical bytes")
			created := false
			files.mkdirAll = func(directory string, mode os.FileMode) error {
				if err := mkdir(directory, mode); err != nil {
					return err
				}
				target := path
				if raced == "lock" {
					target = stateLockPath(path)
				}
				created = true
				return os.WriteFile(target, foreign, filePermission)
			}
			store, err := openFileStoreForStartupWithRetentionAndPrimitives(context.Background(), path, DefaultRetentionPolicy(), files)
			if !created || err == nil || store != nil {
				t.Fatalf("raced %s accepted: created=%v err=%v", raced, created, err)
			}
			target := path
			if raced == "lock" {
				target = stateLockPath(path)
			}
			actual, err := os.ReadFile(target)
			if err != nil || !bytes.Equal(actual, foreign) {
				t.Fatalf("raced original %s changed: %v", raced, err)
			}
		})
	}
}

// TestFileStartupCloseAndCanceledActivationDrainOwnedFDs verifies abandonment,
// cancellation and injected original-state Close failure consume all three
// original descriptors while preserving data and permitting explicit reopen.
func TestFileStartupCloseAndCanceledActivationDrainOwnedFDs(t *testing.T) {
	for _, scenario := range []string{"abandon", "cancel", "nil-context", "state-close-error"} {
		t.Run(scenario, func(t *testing.T) {
			path := startupExistingState(t)
			store, err := OpenFileStoreForStartup(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			handles := []*os.File{store.discovery.state.file, store.lockHandle, store.directoryHandle}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var activationErr error
			switch scenario {
			case "abandon":
				activationErr = store.Close()
			case "cancel":
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				activationErr = store.ActivateDiscovered(ctx)
				if !errors.Is(activationErr, context.Canceled) {
					t.Fatalf("lost cancellation: %v", activationErr)
				}
			case "nil-context":
				activationErr = store.ActivateDiscovered(nil)
			case "state-close-error":
				closeFile := store.files.closeFile
				store.files.closeFile = func(file *os.File) error {
					if file == handles[0] {
						return unix.EIO
					}
					return closeFile(file)
				}
				activationErr = store.ActivateDiscovered(context.Background())
				if !errors.Is(activationErr, unix.EIO) {
					t.Fatalf("lost close error: %v", activationErr)
				}
			}
			if scenario != "abandon" && activationErr == nil {
				t.Fatal("failed activation succeeded")
			}
			for _, handle := range handles {
				if _, err := handle.Stat(); err == nil || handle.Fd() != ^uintptr(0) {
					t.Fatal("failed/abandoned activation retained an owned FD")
				}
			}
			called := false
			if err := store.View(context.Background(), func(Reader) error { called = true; return nil }); !errors.Is(err, ErrFileStoreClosed) || called {
				t.Fatalf("closed startup invoked callback: %v", err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("failed activation changed current bytes: %v", err)
			}
			reopened, err := OpenFileStoreForStartup(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			if err := reopened.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestFileStartupReadonlyOpeningAndViewCheckOriginals proves existing opening
// never reaches mutation primitives and post-callback raw-byte drift fails closed
// even when the state inode and all structured record semantics remain the same.
func TestFileStartupReadonlyOpeningAndViewCheckOriginals(t *testing.T) {
	path := startupExistingState(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	store, err := openFileStoreForStartupWithRetentionAndPrimitives(context.Background(), path, DefaultRetentionPolicy(), rejectStartupEffects(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := store.View(context.Background(), func(reader Reader) error { _, err := reader.ListOperations(); return err }); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("readonly opening changed original bytes")
	}
	changed := false
	err = store.View(context.Background(), func(Reader) error {
		changed = true
		return os.WriteFile(path, append(append([]byte(nil), before...), ' '), filePermission)
	})
	if err == nil || !changed {
		t.Fatalf("View accepted callback mutation: %v", err)
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, current) {
		t.Fatal("raw drift fixture did not preserve inode")
	}
}

// TestFileStartupAnchorDurabilityPrecedesStatePublication injects lock and
// lock-parent durability failures using real descriptors. Fresh failures must
// leave no state, existing failures preserve exact original bytes and inode,
// and both paths release every descriptor without reaching state effects.
func TestFileStartupAnchorDurabilityPrecedesStatePublication(t *testing.T) {
	for _, existing := range []bool{false, true} {
		for _, fault := range []string{"lock-sync", "parent-sync", "parent-close", "none"} {
			t.Run(map[bool]string{false: "fresh", true: "existing"}[existing]+"/"+fault, func(t *testing.T) {
				path := filepath.Join(secureStateTestDir(t), "state.json")
				if existing {
					path = startupExistingState(t)
				}
				var before []byte
				var original os.FileInfo
				var err error
				if existing {
					before, err = os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					original, err = os.Lstat(path)
					if err != nil {
						t.Fatal(err)
					}
				}
				files := defaultFilePrimitives()
				openDirectory, syncFile, syncDirectory, closeFile, writeFile := files.openDirectory, files.syncFile, files.syncDirectory, files.closeFile, files.writeFile
				var lock, parent *os.File
				var order []string
				stateEffects := 0
				parentClosed := false
				files.openDirectory = func(directory string) (*os.File, error) {
					file, err := openDirectory(directory)
					if err == nil && directory == filepath.Dir(stateLockPath(path)) {
						parent = file
					}
					return file, err
				}
				files.syncFile = func(file *os.File) error {
					if file.Name() == stateLockPath(path) {
						lock = file
						order = append(order, "lock-sync")
						if fault == "lock-sync" {
							return unix.EIO
						}
					} else {
						stateEffects++
						if !parentClosed {
							t.Error("state sync preceded durable original lock and parent Close")
						}
					}
					return syncFile(file)
				}
				files.syncDirectory = func(file *os.File) error {
					if file == parent {
						order = append(order, "parent-sync")
						if fault == "parent-sync" {
							return unix.EIO
						}
					} else {
						stateEffects++
					}
					return syncDirectory(file)
				}
				files.closeFile = func(file *os.File) error {
					if file == parent {
						order = append(order, "parent-close")
						parentClosed = true
						if fault == "parent-close" {
							return unix.EIO
						}
					}
					return closeFile(file)
				}
				files.writeFile = func(file *os.File, raw []byte) error {
					stateEffects++
					if !parentClosed {
						t.Error("state write preceded durable original lock and parent Close")
					}
					return writeFile(file, raw)
				}
				store, resultErr := openFileStoreForStartupWithRetentionAndPrimitives(context.Background(), path, DefaultRetentionPolicy(), files)
				if existing && resultErr == nil {
					if len(order) != 0 || parent != nil || stateEffects != 0 {
						t.Fatal("readonly discovery attempted anchor durability")
					}
					resultErr = store.ActivateDiscovered(context.Background())
				}
				if store != nil {
					if closeErr := store.Close(); closeErr != nil {
						t.Error(closeErr)
					}
				}
				if fault == "none" {
					if resultErr != nil || !reflect.DeepEqual(order, []string{"lock-sync", "parent-sync", "parent-close"}) || stateEffects == 0 {
						t.Fatalf("missing ordered durability: order=%v effects=%d err=%v", order, stateEffects, resultErr)
					}
				} else if !errors.Is(resultErr, unix.EIO) || stateEffects != 0 {
					t.Fatalf("anchor failure published/touched state: effects=%d err=%v", stateEffects, resultErr)
				}
				for _, file := range []*os.File{lock, parent} {
					if file == nil || file.Fd() != ^uintptr(0) {
						t.Fatal("anchor durability descriptor was not closed")
					}
				}
				if _, err := os.Lstat(stateLockPath(path)); err != nil {
					t.Fatalf("failed initialization removed historical lock: %v", err)
				}
				if existing {
					after, readErr := os.ReadFile(path)
					current, statErr := os.Lstat(path)
					if readErr != nil || statErr != nil || !bytes.Equal(before, after) || !os.SameFile(original, current) {
						t.Fatal("anchor durability changed original state")
					}
				} else if fault != "none" {
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("failed anchor durability published fresh state: %v", err)
					}
				}
			})
		}
	}
}
