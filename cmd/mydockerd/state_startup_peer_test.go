package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/bundle"
	"mydocker/internal/content"
	"mydocker/internal/engine"
	"mydocker/internal/filesystem"
	"mydocker/internal/mount"
	"mydocker/internal/provider"
	"mydocker/internal/snapshot"
	"mydocker/internal/state"
)

// stateStartupPeerOriginal retains the real legacy envelope and inode that must
// survive every daemon observation until the storage recovery activation gate.
type stateStartupPeerOriginal struct {
	path string
	raw  []byte
	info os.FileInfo
}

// newStateStartupPeerOriginal creates a valid empty production snapshot, then
// projects its empty payload to the exact v14 field order and recomputes the
// legacy checksum. New Executor vocabulary never enters a historical fixture.
func newStateStartupPeerOriginal(t *testing.T) stateStartupPeerOriginal {
	t.Helper()
	directory, err := os.MkdirTemp(".", ".state-startup-peer-")
	if err != nil {
		t.Fatal(err)
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Errorf("remove private state fixture: %v", err)
		}
	})
	path := filepath.Join(directory, "state", "state.json")
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	legacy := emptyLegacyV14StateFixture(t, raw)
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return stateStartupPeerOriginal{path: path, raw: legacy, info: info}
}

// openStateStartupPeer uses the daemon's real startup state boundary; the
// fixture never substitutes an in-memory Store for production persistence.
func openStateStartupPeer(t *testing.T, original stateStartupPeerOriginal) *state.FileStore {
	t.Helper()
	store, err := state.OpenFileStoreForStartup(context.Background(), original.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close startup state: %v", err)
		}
	})
	return store
}

// assertStateStartupPeerOriginal checks bytes and inode independently so an
// equal decoded graph cannot conceal eager migration or same-byte replacement.
func assertStateStartupPeerOriginal(t *testing.T, original stateStartupPeerOriginal) {
	t.Helper()
	raw, err := os.ReadFile(original.path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(original.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, original.raw) || !os.SameFile(info, original.info) {
		t.Fatalf("state changed before recovery activation: bytes_equal=%v inode_equal=%v", bytes.Equal(raw, original.raw), os.SameFile(info, original.info))
	}
}

// assertStateStartupPeerActive requires successful migration and a real durable
// transaction after the production storage recovery gate has accepted startup.
func assertStateStartupPeerActive(t *testing.T, store *state.FileStore, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		SchemaVersion uint32 `json:"schema_version"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.SchemaVersion != rootfulCurrentStateSchema {
		t.Fatalf("activated state schema=%d; want %d", envelope.SchemaVersion, rootfulCurrentStateSchema)
	}
	called := false
	if err := store.Update(context.Background(), func(state.Tx) error { called = true; return nil }); err != nil || !called {
		t.Fatalf("activated state transaction: callback=%v error=%v", called, err)
	}
}

// stateStartupPeerEngine injects one late observation at the actual startup
// helper's Discover boundary while reusing its established plan validation fake.
type stateStartupPeerEngine struct {
	*workspaceStartupEngine
	observe func()
}

// Discover executes a bounded observation callback before returning the exact
// supplied recovery plan; no synthetic activation hook is involved.
func (runtime *stateStartupPeerEngine) Discover(ctx context.Context) (engine.RecoveryPlan, error) {
	if runtime.observe != nil {
		runtime.observe()
	}
	return runtime.workspaceStartupEngine.Discover(ctx)
}

// TestStateStartupPeerMigrationWaitsForRecoveryBarrier proves both configured
// source and source-free startup activate the same real FileStore only after
// accepted engine observations, through productionRuntime.recoverStorage.
func TestStateStartupPeerMigrationWaitsForRecoveryBarrier(t *testing.T) {
	for _, configured := range []bool{false, true} {
		name := "without-workspace"
		if configured {
			name = "with-workspace"
		}
		t.Run(name, func(t *testing.T) {
			original := newStateStartupPeerOriginal(t)
			store := openStateStartupPeer(t, original)
			assertStateStartupPeerOriginal(t, original)
			if err := store.View(context.Background(), func(reader state.Reader) error {
				_, err := reader.ListSandboxes()
				return err
			}); err != nil {
				t.Fatalf("discovery view: %v", err)
			}
			called := false
			if err := store.Update(context.Background(), func(state.Tx) error { called = true; return nil }); err == nil || called {
				t.Fatalf("pre-activation transaction: callback=%v error=%v", called, err)
			}
			var order []string
			observer := &stateStartupPeerEngine{workspaceStartupEngine: &workspaceStartupEngine{order: &order}, observe: func() { assertStateStartupPeerOriginal(t, original) }}
			var sources workspaceSourceReconciler
			if configured {
				sources = &workspaceStartupSources{order: &order}
			}
			production := &productionRuntime{store: store}
			err := reconcileManagedRuntime(context.Background(), store, observer, sources, func(ctx context.Context) error {
				assertStateStartupPeerOriginal(t, original)
				order = append(order, "storage")
				return production.recoverStorage(ctx)
			})
			want := []string{"discover", "storage", "engine"}
			if configured {
				want = []string{"discover", "storage", "source", "engine"}
			}
			if err != nil || !reflect.DeepEqual(order, want) {
				t.Fatalf("startup: calls=%v error=%v; want %v", order, err, want)
			}
			assertStateStartupPeerActive(t, store, original.path)
		})
	}
}

// TestStateStartupPeerUncertainDiscoveryPreservesOriginals requires unknown,
// invalid, failed and canceled observations to leave legacy bytes and inode
// untouched and to prevent both Workspace and engine recovery dispatch.
func TestStateStartupPeerUncertainDiscoveryPreservesOriginals(t *testing.T) {
	for _, test := range []struct {
		name         string
		plan         engine.RecoveryPlan
		err          error
		cancelBefore bool
		cancelAfter  bool
	}{
		{name: "unknown-issue", plan: engine.RecoveryPlan{Issues: []engine.RecoveryIssue{{Presence: provider.PresenceUnknown}}}},
		{name: "invalid-issue", plan: engine.RecoveryPlan{Issues: []engine.RecoveryIssue{{Presence: "invented"}}}},
		{name: "unknown-receipt", plan: engine.RecoveryPlan{Receipts: []engine.ReceiptDiscovery{{Observation: provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "unavailable"}}}}},
		{name: "unverified-receipt", plan: engine.RecoveryPlan{Receipts: []engine.ReceiptDiscovery{{Observation: provider.ResourceObservation{Presence: provider.PresenceAbsent}}}}},
		{name: "observation-error", err: errors.New("injected host observation failure")},
		{name: "canceled-before-discovery", cancelBefore: true},
		{name: "canceled-after-discovery", cancelAfter: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			original := newStateStartupPeerOriginal(t)
			store := openStateStartupPeer(t, original)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if test.cancelBefore {
				cancel()
			}
			var order []string
			observer := &stateStartupPeerEngine{workspaceStartupEngine: &workspaceStartupEngine{order: &order, plan: test.plan, discoverErr: test.err}, observe: func() {
				assertStateStartupPeerOriginal(t, original)
				if test.cancelAfter {
					cancel()
				}
			}}
			production := &productionRuntime{store: store}
			err := reconcileManagedRuntime(ctx, store, observer, &workspaceStartupSources{order: &order}, production.recoverStorage)
			if err == nil {
				t.Fatal("uncertain startup reached recovery")
			}
			assertStateStartupPeerOriginal(t, original)
			for _, call := range order {
				if call != "discover" {
					t.Fatalf("uncertain startup dispatched %q: %v", call, order)
				}
			}
			called := false
			if err := store.Update(context.Background(), func(state.Tx) error { called = true; return nil }); err == nil || called {
				t.Fatalf("rejected startup permits mutation: callback=%v error=%v", called, err)
			}
		})
	}
}

// TestStateStartupPeerLateStateReplacementStopsRecovery rejects a same-byte
// inode replacement and valid in-place raw-byte drift after engine discovery,
// even when there are no Workspace resources or configured storage providers.
func TestStateStartupPeerLateStateReplacementStopsRecovery(t *testing.T) {
	for _, replaceInode := range []bool{false, true} {
		name := "in-place-valid-json"
		if replaceInode {
			name = "same-bytes-new-inode"
		}
		t.Run(name, func(t *testing.T) {
			original := newStateStartupPeerOriginal(t)
			store := openStateStartupPeer(t, original)
			assertStateStartupPeerOriginal(t, original)
			var order []string
			var changed stateStartupPeerOriginal
			observer := &stateStartupPeerEngine{workspaceStartupEngine: &workspaceStartupEngine{order: &order}, observe: func() {
				assertStateStartupPeerOriginal(t, original)
				raw := append(append([]byte(nil), original.raw...), '\n')
				if replaceInode {
					raw = original.raw
					temporary := original.path + ".peer-replacement"
					if err := os.WriteFile(temporary, raw, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(temporary, original.path); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(original.path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(original.path)
				if err != nil {
					t.Fatal(err)
				}
				if os.SameFile(info, original.info) == replaceInode {
					t.Fatal("state replacement fixture did not change the intended identity dimension")
				}
				changed = stateStartupPeerOriginal{path: original.path, raw: raw, info: info}
			}}
			production := &productionRuntime{store: store}
			err := reconcileManagedRuntime(context.Background(), store, observer, nil, production.recoverStorage)
			if err == nil || !reflect.DeepEqual(order, []string{"discover"}) {
				t.Fatalf("late state replacement reached recovery: calls=%v error=%v", order, err)
			}
			assertStateStartupPeerOriginal(t, changed)
		})
	}
}

// stateStartupPeerSnapshots exposes only the existing discovery and cleanup
// contract so any premature cleanup is counted before a bounded error returns.
type stateStartupPeerSnapshots struct {
	filesystem.Snapshotter
	effects *int
	order   *[]string
}

// Discover returns an empty known inventory without manufacturing a snapshot
// resource or allowing the cleanup API to stand in for discovery.
func (snapshots *stateStartupPeerSnapshots) Discover(context.Context) (snapshot.RecoverReport, error) {
	*snapshots.order = append(*snapshots.order, "snapshot-discover")
	return snapshot.RecoverReport{}, nil
}

// QuotaInventory returns the same explicit empty fixture witness on both
// discovery reads; it never delegates to the embedded nil interface or mutates
// resources while the test exercises the later filesystem observation gate.
func (snapshots *stateStartupPeerSnapshots) QuotaInventory(ctx context.Context) (snapshot.QuotaInventory, error) {
	if err := ctx.Err(); err != nil {
		return snapshot.QuotaInventory{}, err
	}
	return snapshot.QuotaInventory{SchemaVersion: 1, EvidenceSHA256: strings.Repeat("a", 64)}, nil
}

// Recover records the first disallowed filesystem cleanup dispatch in these
// failing-startup fixtures, then stops before other fake methods are needed.
func (snapshots *stateStartupPeerSnapshots) Recover(context.Context) (snapshot.RecoverReport, error) {
	*snapshots.effects++
	return snapshot.RecoverReport{}, errors.New("unexpected snapshot cleanup")
}

// stateStartupPeerMounts supplies the mount manager's existing read-only
// Recover inventory API without issuing any host mount operation.
type stateStartupPeerMounts struct {
	filesystem.MountManager
	order *[]string
}

// Recover returns a known empty mount inventory and records its ordering
// between snapshot and bundle discovery in the actual filesystem provider.
func (mounts *stateStartupPeerMounts) Recover(context.Context) ([]mount.Inspection, error) {
	*mounts.order = append(*mounts.order, "mount-discover")
	return nil, nil
}

// stateStartupPeerBundles injects a late observation at the existing final
// filesystem inventory callback, after snapshot and mount reads have returned.
type stateStartupPeerBundles struct {
	filesystem.BundleBuilder
	observe func() error
	order   *[]string
}

// Discover runs one bounded late callback through the real provider's full
// inventory gate and returns no fabricated published bundle resources.
func (bundles *stateStartupPeerBundles) Discover(context.Context) (bundle.RecoveryReport, error) {
	*bundles.order = append(*bundles.order, "bundle-discover")
	return bundle.RecoveryReport{}, bundles.observe()
}

// TestStateStartupPeerFinalFilesystemObservationPrecedesActivation verifies
// the real filesystem composition can still reject startup, or expose replaced
// state originals, before migration and the first component cleanup dispatch.
func TestStateStartupPeerFinalFilesystemObservationPrecedesActivation(t *testing.T) {
	for _, replaceState := range []bool{false, true} {
		name := "bundle-observation-error"
		if replaceState {
			name = "bundle-observer-replaces-state"
		}
		t.Run(name, func(t *testing.T) {
			original := newStateStartupPeerOriginal(t)
			store := openStateStartupPeer(t, original)
			assertStateStartupPeerOriginal(t, original)
			var order []string
			effects := 0
			retained := original
			late := &stateStartupPeerBundles{order: &order, observe: func() error {
				assertStateStartupPeerOriginal(t, original)
				if !replaceState {
					return errors.New("injected final bundle observation failure")
				}
				temporary := original.path + ".bundle-replacement"
				if err := os.WriteFile(temporary, original.raw, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(temporary, original.path); err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(original.path)
				if err != nil {
					t.Fatal(err)
				}
				if os.SameFile(info, original.info) {
					t.Fatal("late bundle callback did not replace the state inode")
				}
				retained.info = info
				return nil
			}}
			storage, err := filesystem.NewProvider(
				struct{ filesystem.ImageStore }{}, struct{ content.BlobReader }{},
				&stateStartupPeerSnapshots{effects: &effects, order: &order},
				&stateStartupPeerMounts{order: &order}, late,
			)
			if err != nil {
				t.Fatal(err)
			}
			production := &productionRuntime{store: store, filesystem: storage}
			observer := &workspaceStartupEngine{order: &order}
			err = reconcileManagedRuntime(context.Background(), store, observer, nil, production.recoverStorage)
			want := []string{"discover", "snapshot-discover", "mount-discover", "bundle-discover"}
			if err == nil || effects != 0 || !reflect.DeepEqual(order, want) {
				t.Fatalf("late filesystem gate: calls=%v cleanup=%d error=%v; want %v", order, effects, err, want)
			}
			assertStateStartupPeerOriginal(t, retained)
		})
	}
}
