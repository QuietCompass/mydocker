//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// activatedManagerFixture produces a real promoted allocator through its
// original discovery, retaining fake-only ext4 and quota kernel operations.
func activatedManagerFixture(t *testing.T, stage string) (*managerFixture, *ManagerDiscovery, *Manager) {
	t.Helper()
	f := newManagerFixture(t)
	source := f.initialize()
	switch stage {
	case "head":
		if _, err := source.Reserve(context.Background(), f.intent("head", AttemptUpperWork)); err != nil {
			t.Fatal(err)
		}
	case "initial-next":
		if err := os.Rename(filepath.Join(f.path, journalName), filepath.Join(f.path, nextJournalName)); err != nil {
			t.Fatal(err)
		}
	case "next":
		source.files.rename = func(*os.File, bool) error { return unix.EIO }
		if _, err := source.Reserve(context.Background(), f.intent("next", AttemptUpperWork)); !errors.Is(err, ErrReopenRequired) {
			t.Fatalf("pending journal fixture: %v", err)
		}
	case "empty":
	default:
		t.Fatalf("unknown activation fixture stage %q", stage)
	}
	discovery, err := discoveryTestOpen(t, f, source, context.Background(), nativeJournalIO())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := discovery.Close(); err != nil {
			t.Error(err)
		}
	})
	manager, err := discovery.Activate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f.manager = manager
	return f, discovery, manager
}

// verifyActivationWithoutEffects rejects every quota/configuration call and
// durability mutation while proving successful or failed verification keeps
// current journal files and the borrowed active root descriptor unchanged.
func verifyActivationWithoutEffects(t *testing.T, discovery *ManagerDiscovery, manager *Manager) error {
	t.Helper()
	beforeOwner := mustReadDiscoveryBytes(t, filepath.Join(manager.path, ownerMarkerName))
	beforeHead := mustReadDiscoveryBytes(t, filepath.Join(manager.path, journalName))
	root := manager.root
	originalABI, originalFiles := manager.abi, manager.files
	manager.abi.quota = func(int, uint32, uint32, []byte) (uintptr, error) {
		t.Error("activation verification queried or changed quotas")
		return 0, unix.EPERM
	}
	manager.abi.ioctl = func(int, uint32, []byte) (uintptr, error) {
		t.Error("activation verification queried or changed quota attributes")
		return 0, unix.EPERM
	}
	manager.abi.fsync = func(int) error { t.Error("activation verification synchronized a quota descriptor"); return unix.EPERM }
	manager.abi.syncfs = func(int) error { t.Error("activation verification synchronized a filesystem"); return unix.EPERM }
	manager.files.write = func(*os.File, []byte) (int, error) {
		t.Error("activation verification wrote a journal")
		return 0, unix.EPERM
	}
	manager.files.sync = func(*os.File) error { t.Error("activation verification synchronized a file"); return unix.EPERM }
	manager.files.rename = func(*os.File, bool) error { t.Error("activation verification promoted a journal"); return unix.EPERM }
	defer func() { manager.abi, manager.files = originalABI, originalFiles }()
	err := discovery.VerifyActivatedManager(context.Background(), manager)
	if manager.root != root {
		t.Fatal("activation verification changed active root ownership")
	}
	if root != nil {
		if _, err := root.Stat(); err != nil {
			t.Fatalf("activation verification closed borrowed root: %v", err)
		}
	}
	if !reflect.DeepEqual(beforeOwner, mustReadDiscoveryBytes(t, filepath.Join(manager.path, ownerMarkerName))) || !reflect.DeepEqual(beforeHead, mustReadDiscoveryBytes(t, filepath.Join(manager.path, journalName))) {
		t.Fatal("activation verification changed original control bytes")
	}
	return err
}

// TestManagerActivationWitnessOriginalSuccess proves both original-head and
// pending-successor activation produce an idempotent, effect-free exact witness.
func TestManagerActivationWitnessOriginalSuccess(t *testing.T) {
	for _, stage := range []string{"empty", "head", "initial-next", "next"} {
		t.Run(stage, func(t *testing.T) {
			_, discovery, manager := activatedManagerFixture(t, stage)
			originalRoot := manager.root
			copyHandle := *discovery
			for _, handle := range []*ManagerDiscovery{discovery, &copyHandle} {
				if err := verifyActivationWithoutEffects(t, handle, manager); err != nil {
					t.Fatal(err)
				}
				if err := handle.Close(); err != nil {
					t.Fatal(err)
				}
				if err := verifyActivationWithoutEffects(t, handle, manager); err != nil {
					t.Fatal(err)
				}
			}
			if manager.root != originalRoot {
				t.Fatal("copied closed discovery lost active root")
			}
			other, err := os.Open(manager.path)
			if err != nil {
				t.Fatal(err)
			}
			lockErr := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB)
			if err := other.Close(); err != nil {
				t.Fatal(err)
			}
			if lockErr == nil {
				t.Fatal("verification released active manager flock")
			}
		})
	}
}

// TestManagerActivationWitnessRejectsUnavailableOrigin distinguishes exact
// successful activation from nil, unopened, abandoned or failed discovery.
func TestManagerActivationWitnessRejectsUnavailableOrigin(t *testing.T) {
	for _, scenario := range []string{"nil-handle", "empty-handle", "before-activation", "closed-discovery", "sync-failed", "close-failed", "nil-manager", "foreign-manager", "copied-values", "closed-manager", "poisoned-manager", "nil-context", "canceled-context"} {
		t.Run(scenario, func(t *testing.T) {
			if scenario == "nil-handle" || scenario == "empty-handle" {
				var discovery *ManagerDiscovery
				if scenario == "empty-handle" {
					discovery = &ManagerDiscovery{}
				}
				if err := discovery.VerifyActivatedManager(context.Background(), nil); err == nil {
					t.Fatal("missing origin accepted")
				}
				return
			}
			if scenario == "before-activation" || scenario == "closed-discovery" || scenario == "sync-failed" || scenario == "close-failed" {
				f := newManagerFixture(t)
				source := f.initialize()
				files := nativeJournalIO()
				discovery, err := discoveryTestOpen(t, f, source, context.Background(), files)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := discovery.Close(); err != nil {
						t.Error(err)
					}
				})
				dormant := discovery.state.manager
				if scenario == "closed-discovery" {
					if err := discovery.Close(); err != nil {
						t.Fatal(err)
					}
				} else if scenario == "sync-failed" || scenario == "close-failed" {
					if scenario == "sync-failed" {
						dormant.files.sync = func(*os.File) error { return unix.EIO }
					} else {
						fired := false
						dormant.files.close = func(file *os.File) error {
							err := file.Close()
							if !fired && file.Name() == ownerMarkerName {
								fired = true
								return errors.Join(err, unix.EIO)
							}
							return err
						}
					}
					active, err := discovery.Activate(context.Background())
					if err == nil || active != nil {
						t.Fatalf("failed activation published manager: %p %v", active, err)
					}
				}
				if err := discovery.VerifyActivatedManager(context.Background(), dormant); !errors.Is(err, ErrReopenRequired) {
					t.Fatalf("unactivated manager accepted: %v", err)
				}
				return
			}
			_, discovery, manager := activatedManagerFixture(t, "head")
			candidate := manager
			ctx := context.Background()
			switch scenario {
			case "nil-manager":
				candidate = nil
			case "foreign-manager":
				candidate = newManagerFixture(t).initialize()
			case "copied-values":
				candidate = &Manager{root: manager.root, path: manager.path, config: manager.config, identity: manager.identity, epoch: manager.epoch, journal: manager.journal, ownerChecksum: manager.ownerChecksum, files: manager.files, readIdentity: manager.readIdentity, readEpoch: manager.readEpoch, abi: manager.abi}
			case "closed-manager":
				if err := manager.Close(); err != nil {
					t.Fatal(err)
				}
			case "poisoned-manager":
				manager.poisoned = true
			case "nil-context":
				ctx = nil
			case "canceled-context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err := discovery.VerifyActivatedManager(ctx, candidate); err == nil {
				t.Fatalf("%s accepted", scenario)
			}
			if manager.root != nil {
				if _, err := manager.root.Stat(); err != nil {
					t.Fatalf("rejection consumed original manager: %v", err)
				}
			}
		})
	}
}

// TestManagerActivationWitnessRejectsControlAndEpochDrift keeps exact original
// bytes/inodes and the original boot/mount binding without adopting valid updates.
func TestManagerActivationWitnessRejectsControlAndEpochDrift(t *testing.T) {
	for _, mutation := range []string{"owner-replaced", "head-replaced", "owner-removed", "head-removed", "head-symlink", "head-bytes", "next-added", "boot", "mount-epoch", "generation", "root-replaced", "binding", "later-reservation"} {
		t.Run(mutation, func(t *testing.T) {
			f, discovery, manager := activatedManagerFixture(t, "head")
			switch mutation {
			case "owner-replaced", "head-replaced", "owner-removed", "head-removed", "head-symlink", "head-bytes":
				name := journalName
				if strings.HasPrefix(mutation, "owner-") {
					name = ownerMarkerName
				}
				path := filepath.Join(f.path, name)
				payload := mustReadDiscoveryBytes(t, path)
				retained := filepath.Join(t.TempDir(), "original")
				if err := os.Rename(path, retained); err != nil {
					t.Fatal(err)
				}
				if strings.HasSuffix(mutation, "replaced") {
					if err := os.WriteFile(path, payload, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if mutation == "head-symlink" {
					if err := os.Symlink(retained, path); err != nil {
						t.Fatal(err)
					}
				}
				if mutation == "head-bytes" {
					if err := os.WriteFile(path, []byte("{\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			case "next-added":
				discoveryTestJournal(t, filepath.Join(f.path, nextJournalName), manager.journal)
			case "boot":
				f.epochAdjust = func(epoch *quotaMountEpoch) { epoch.BootID = "12345678-1234-1234-1234-123456789abc" }
			case "mount-epoch":
				f.epochAdjust = func(epoch *quotaMountEpoch) { epoch.UniqueMountID++ }
			case "generation":
				f.readAdjust = func(identity *directoryIdentity) { identity.Generation++ }
			case "root-replaced":
				if err := os.Rename(f.path, filepath.Join(t.TempDir(), "original-root")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(f.path, 0700); err != nil {
					t.Fatal(err)
				}
			case "binding":
				manager.config.LastProjectID++
			case "later-reservation":
				if _, err := manager.Reserve(context.Background(), f.intent("after-activation", WorkspaceData)); err != nil {
					t.Fatal(err)
				}
			}
			if err := discovery.VerifyActivatedManager(context.Background(), manager); err == nil {
				t.Fatalf("original handoff accepted %s", mutation)
			}
			if manager.root == nil {
				t.Fatal("failed witness consumed active manager")
			}
			if mutation == "later-reservation" {
				if _, err := manager.List(context.Background()); err != nil {
					t.Fatalf("witness rejection damaged usable later manager: %v", err)
				}
			}
		})
	}
}

// TestManagerActivationWitnessFinalCloseFence detects a later owned Close
// replacing an earlier control, creating a pending slot or moving the root.
func TestManagerActivationWitnessFinalCloseFence(t *testing.T) {
	for _, mutation := range []string{"owner", "head", "pending", "root", "close-error", "cancel"} {
		t.Run(mutation, func(t *testing.T) {
			f, discovery, manager := activatedManagerFixture(t, "head")
			originalClose := manager.files.close
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			roots, fired := 0, false
			manager.files.close = func(file *os.File) error {
				err := originalClose(file)
				if file.Name() != f.path {
					return err
				}
				roots++
				if roots != 2 {
					return err
				}
				fired = true
				switch mutation {
				case "owner", "head":
					name := ownerMarkerName
					if mutation == "head" {
						name = journalName
					}
					path := filepath.Join(f.path, name)
					payload := mustReadDiscoveryBytes(t, path)
					if err := os.Rename(path, filepath.Join(t.TempDir(), "retained-control")); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, payload, 0600); err != nil {
						t.Fatal(err)
					}
				case "pending":
					discoveryTestJournal(t, filepath.Join(f.path, nextJournalName), manager.journal)
				case "root":
					if err := os.Rename(f.path, filepath.Join(t.TempDir(), "retained-root")); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(f.path, 0700); err != nil {
						t.Fatal(err)
					}
				case "close-error":
					return errors.Join(err, unix.EIO)
				case "cancel":
					cancel()
				}
				return err
			}
			if err := discovery.VerifyActivatedManager(ctx, manager); err == nil || !fired {
				t.Fatalf("late close mutation %s accepted: fired=%v err=%v", mutation, fired, err)
			}
			manager.files.close = originalClose
			if manager.root == nil {
				t.Fatal("late rejection consumed borrowed manager")
			}
		})
	}
}

// TestManagerActivationWitnessCopiedHandlesSerialize verifies shared handle
// closure and read-only checks follow the same lock order without racing FDs.
func TestManagerActivationWitnessCopiedHandlesSerialize(t *testing.T) {
	_, discovery, manager := activatedManagerFixture(t, "head")
	copyHandle := *discovery
	var group sync.WaitGroup
	errorsFound := make(chan error, 16)
	for index := 0; index < 8; index++ {
		group.Add(2)
		go func() {
			defer group.Done()
			errorsFound <- discovery.VerifyActivatedManager(context.Background(), manager)
		}()
		go func() { defer group.Done(); errorsFound <- copyHandle.Close() }()
	}
	group.Wait()
	close(errorsFound)
	for err := range errorsFound {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err := discovery.VerifyActivatedManager(context.Background(), manager); !errors.Is(err, ErrReopenRequired) {
		t.Fatalf("closed active manager retained witness: %v", err)
	}
}

// TestManagerActivationWitnessRejectsReopenedSameStore proves that an equal
// reservation and identical original files cannot forge the earlier Go-object
// handoff after its Manager closed and another instance acquired the same root.
func TestManagerActivationWitnessRejectsReopenedSameStore(t *testing.T) {
	f, discovery, original := activatedManagerFixture(t, "head")
	originalConfig, originalRoot, originalEpoch := original.config, original.rootBinding(), original.epoch
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := f.open(false)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.config != originalConfig || reopened.rootBinding() != originalRoot || reopened.epoch != originalEpoch {
		t.Fatal("reopen fixture changed the values the provenance check must not trust alone")
	}
	if err := verifyActivationWithoutEffects(t, discovery, reopened); !errors.Is(err, ErrConflict) {
		t.Fatalf("same-store different Manager accepted: %v", err)
	}
	if _, err := reopened.List(context.Background()); err != nil {
		t.Fatalf("rejected handoff consumed independently reopened Manager: %v", err)
	}
}

// activationHeadCloseCount observes a successful original-head activation's
// deterministic final metadata Close boundary for removable fault injection.
func activationHeadCloseCount(t *testing.T) int {
	t.Helper()
	f := newManagerFixture(t)
	source := f.initialize()
	if _, err := source.Reserve(context.Background(), f.intent("close-boundary", AttemptUpperWork)); err != nil {
		t.Fatal(err)
	}
	discovery, err := discoveryTestOpen(t, f, source, context.Background(), nativeJournalIO())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := discovery.Close(); err != nil {
			t.Error(err)
		}
	})
	count := 0
	originalClose := discovery.state.manager.files.close
	discovery.state.manager.files.close = func(file *os.File) error {
		if file.Name() == journalName {
			count++
		}
		return originalClose(file)
	}
	manager, err := discovery.Activate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f.manager = manager
	if count < 1 {
		t.Fatal("activation did not close a head descriptor")
	}
	return count
}

// TestManagerActivationWitnessActivateFinalCloseOriginals injects real path
// replacements at Activate's last head Close; no active Manager may escape with
// stale original owner/root authority after earlier durability effects succeeded.
func TestManagerActivationWitnessActivateFinalCloseOriginals(t *testing.T) {
	lastClose := activationHeadCloseCount(t)
	for _, mutation := range []string{"owner", "root"} {
		t.Run(mutation, func(t *testing.T) {
			f := newManagerFixture(t)
			source := f.initialize()
			if _, err := source.Reserve(context.Background(), f.intent("close-boundary", AttemptUpperWork)); err != nil {
				t.Fatal(err)
			}
			discovery, err := discoveryTestOpen(t, f, source, context.Background(), nativeJournalIO())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := discovery.Close(); err != nil {
					t.Error(err)
				}
			})
			dormant, root := discovery.state.manager, discovery.state.manager.root
			originalClose := dormant.files.close
			count, fired := 0, false
			dormant.files.close = func(file *os.File) error {
				err := originalClose(file)
				if file.Name() != journalName {
					return err
				}
				count++
				if count != lastClose {
					return err
				}
				fired = true
				path := f.path
				if mutation == "owner" {
					path = filepath.Join(f.path, ownerMarkerName)
					payload := mustReadDiscoveryBytes(t, path)
					if err := os.Rename(path, filepath.Join(t.TempDir(), "original-owner")); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, payload, 0600); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.Rename(path, filepath.Join(t.TempDir(), "original-root")); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				}
				return err
			}
			manager, err := discovery.Activate(context.Background())
			if manager != nil {
				f.manager = manager
			}
			if !fired || err == nil || manager != nil {
				t.Fatalf("last metadata Close replaced original %s but Activate returned a manager: fired=%v manager=%p err=%v", mutation, fired, manager, err)
			}
			if _, err := root.Stat(); err == nil || root.Fd() != ^uintptr(0) {
				t.Fatal("failed activation retained owned root FD")
			}
			if _, err := discovery.Activate(context.Background()); !errors.Is(err, ErrReopenRequired) {
				t.Fatalf("failed activation was not consumed: %v", err)
			}
			if err := discovery.VerifyActivatedManager(context.Background(), dormant); !errors.Is(err, ErrReopenRequired) {
				t.Fatalf("failed activation published provenance: %v", err)
			}
		})
	}
}
