//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"mydocker/internal/unpack"
)

// discoveryPeerChain delegates real fixture verification and injects a change
// after one completed parent read; it performs no native mounts or quota calls.
type discoveryPeerChain struct {
	ChainStore
	reads int
	after func(int)
}

// Get returns the original verified chain while allowing a later component's
// callback to expose whether an earlier control is rechecked before success.
func (store *discoveryPeerChain) Get(ctx context.Context, id string) (unpack.Chain, error) {
	chain, err := store.ChainStore.Get(ctx, id)
	store.reads++
	if store.after != nil {
		store.after(store.reads)
	}
	return chain, err
}

// TestSnapshotDiscoveryPeerLateCallbackRechecksEarlierOriginals changes an
// already-observed control or leaf from the final later-control parent callback.
// Both complete semantic passes can otherwise equal the captured inventory even
// though its first original no longer exists when discovery returns success.
func TestSnapshotDiscoveryPeerLateCallbackRechecksEarlierOriginals(t *testing.T) {
	for _, change := range []string{"control-bytes", "control-inode", "leaf-inode"} {
		t.Run(change, func(t *testing.T) {
			s, chains, root := newTestSnapshotter(t)
			controls := []*stableControl{
				stableRecoveryPendingFixture(t, s, "discovery-peer-first"),
				stableRecoveryPendingFixture(t, s, "discovery-peer-second"),
			}
			sort.Slice(controls, func(i, j int) bool { return controls[i].Directory < controls[j].Directory })
			chain := &discoveryPeerChain{ChainStore: chains}
			discovery, err := DiscoverSnapshotStore(context.Background(), root, chain, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer discovery.Close()
			before := chain.reads
			if _, err := discovery.Discover(context.Background()); err != nil {
				t.Fatal(err)
			}
			reads := chain.reads - before
			if reads < 2 {
				t.Fatal("fixture did not observe two separate original controls")
			}
			trigger := chain.reads + reads
			changed := false
			original := filepath.Join(controls[0].Directory, "intent.json")
			payload, err := os.ReadFile(original)
			if err != nil {
				t.Fatal(err)
			}
			backup := filepath.Join(t.TempDir(), "original")
			chain.after = func(read int) {
				if read != trigger {
					return
				}
				changed = true
				switch change {
				case "control-bytes":
					if err := os.WriteFile(original, append(payload, '\n'), 0o600); err != nil {
						t.Fatal(err)
					}
				case "control-inode":
					if err := os.Rename(original, backup); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(original, payload, 0o600); err != nil {
						t.Fatal(err)
					}
				case "leaf-inode":
					stage, _ := s.stablePaths(controls[0])
					upper := filepath.Join(stage, "upper")
					if err := os.Rename(upper, backup); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(upper, 0o755); err != nil {
						t.Fatal(err)
					}
				}
			}
			report, err := discovery.Discover(context.Background())
			if !changed {
				t.Fatal("late parent callback was not reached")
			}
			if err == nil || report != (RecoverReport{}) {
				t.Fatalf("late %s change returned stale original inventory: report=%+v err=%v", change, report, err)
			}
			if change != "control-bytes" {
				if _, err := os.Lstat(backup); err != nil {
					t.Fatalf("discovery removed the displaced original: %v", err)
				}
			}
		})
	}
}

// TestSnapshotDiscoveryPeerLateQuotaObserverKeepsOriginalControls changes an
// earlier generic control from the last quota-parent observation. The supplied
// read-only boundary must not let one creator hide another creator's lost inode.
func TestSnapshotDiscoveryPeerLateQuotaObserverKeepsOriginalControls(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
		t.Fatal(err)
	}
	var key string
	for i := 0; i < 1024; i++ {
		candidate := fmt.Sprintf("discovery-quota-peer-%d", i)
		if snapshotDirectoryName(candidate) < snapshotDirectoryName(f.request.Key) {
			key = candidate
			break
		}
	}
	if key == "" {
		t.Fatal("fixture could not order the earlier generic control")
	}
	control := stableRecoveryIntentFixture(t, f.snapshotter, key)
	parents := 0
	f.manager.observe = func(kind string) {
		if kind == "parent" {
			parents++
		}
	}
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	discovery, err := DiscoverSnapshotStore(context.Background(), filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains, snapshotReadOnlyQuota{f.manager})
	if err != nil {
		t.Fatal(err)
	}
	defer discovery.Close()
	before := parents
	if _, err := discovery.Discover(context.Background()); err != nil {
		t.Fatal(err)
	}
	perCall := parents - before
	if perCall < 2 {
		t.Fatal("fixture did not reach final quota observations")
	}
	trigger, changed := parents+perCall, false
	original := filepath.Join(control.Directory, "intent.json")
	payload, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "original-intent")
	f.manager.observe = func(kind string) {
		if kind != "parent" {
			return
		}
		parents++
		if parents != trigger {
			return
		}
		changed = true
		if err := os.Rename(original, backup); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(original, payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := discovery.Discover(context.Background())
	if !changed || err == nil || report != (RecoverReport{}) {
		t.Fatalf("late quota callback escaped the original inventory: changed=%v report=%+v err=%v", changed, report, err)
	}
	if _, err := os.Lstat(backup); err != nil {
		t.Fatalf("displaced original was removed: %v", err)
	}
}

// TestSnapshotDiscoveryPeerCloseFailureConsumesAllOwnedRoots simulates one
// already-lost retained FD. Close must report that failure, release every other
// owned root, and invalidate copies without requiring a successful discovery.
func TestSnapshotDiscoveryPeerCloseFailureConsumesAllOwnedRoots(t *testing.T) {
	_, chains, root := newTestSnapshotter(t)
	discovery, err := DiscoverSnapshotStore(context.Background(), root, chains, nil)
	if err != nil {
		t.Fatal(err)
	}
	originals := discovery.state.roots
	if err := originals[2].file.Close(); err != nil {
		t.Fatal(err)
	}
	copy := *discovery
	if err := copy.Close(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("owned root Close failure was lost: %v", err)
	}
	for _, original := range originals {
		if original.file.Fd() != ^uintptr(0) {
			t.Fatal("Close failed to release another original root")
		}
	}
	if report, err := discovery.Discover(context.Background()); !errors.Is(err, os.ErrClosed) || report != (RecoverReport{}) {
		t.Fatalf("failed Close left a usable copy: report=%+v err=%v", report, err)
	}
	if err := discovery.Close(); err != nil {
		t.Fatalf("repeated Close tried to consume original descriptors twice: %v", err)
	}
}
