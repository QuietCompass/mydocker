package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// peerRecoveryContext injects an event at a measured read boundary.
type peerRecoveryContext struct {
	context.Context
	calls, trigger int
	hook           func()
}

// Err preserves cancellation while executing a one-shot filesystem fault.
func (ctx *peerRecoveryContext) Err() error {
	ctx.calls++
	if ctx.calls == ctx.trigger && ctx.hook != nil {
		ctx.hook()
	}
	return ctx.Context.Err()
}

// peerRecoveryChains inserts a one-shot change while a published parent chain
// is being verified, after the first complete staging inventory was consumed.
type peerRecoveryChains struct {
	ChainStore
	hook func()
}

// Verify executes the fault once then delegates the original read-only check.
func (chains *peerRecoveryChains) Verify(ctx context.Context, id string) error {
	if chains.hook != nil {
		hook := chains.hook
		chains.hook = nil
		hook()
	}
	return chains.ChainStore.Verify(ctx, id)
}

// TestPeerDiscoverRejectsEarlierRootMutation checks that the confirmation scan
// revisits staging after published-parent verification changes that earlier root.
func TestPeerDiscoverRejectsEarlierRootMutation(t *testing.T) {
	snapshotter, chains, _ := newTestSnapshotter(t)
	stage := createRecoverableStaging(t, snapshotter, "peer-earlier-root")
	prepareTestSnapshot(t, snapshotter)
	path := filepath.Join(stage, "owner.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	snapshotter.chains = &peerRecoveryChains{ChainStore: chains, hook: func() {
		ran = true
		if err := os.Mkdir(filepath.Join(snapshotter.stagingRoot, "foreign-after-read"), 0700); err != nil {
			t.Fatal(err)
		}
	}}
	snapshotter.syncDirectoryFn = func(string) error { t.Fatal("unexpected discovery sync"); return nil }
	report, err := snapshotter.Discover(context.Background())
	if err == nil || !ran || report.RemovedStaging != 0 {
		t.Fatalf("late earlier-root change: %+v, %v, injected=%v", report, err, ran)
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(original, actual) {
		t.Fatalf("original staging changed: %v", err)
	}
}

// TestPeerRecoverRechecksExactBytesBeforeDeletion changes valid owner bytes
// after the global confirmation but before the final per-stage validation.
func TestPeerRecoverRechecksExactBytesBeforeDeletion(t *testing.T) {
	snapshotter, _, _ := newTestSnapshotter(t)
	stage := createRecoverableStaging(t, snapshotter, "peer-at-cleanup")
	counter := &peerRecoveryContext{Context: context.Background()}
	if _, _, err := snapshotter.discoverRecovery(counter); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(stage, "owner.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, original, "", "  "); err != nil {
		t.Fatal(err)
	}
	ran := false
	ctx := &peerRecoveryContext{Context: context.Background(), trigger: 2*counter.calls + 2, hook: func() {
		ran = true
		if err := os.WriteFile(path, indented.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}}
	snapshotter.syncDirectoryFn = func(string) error { t.Fatal("unexpected recovery cleanup/sync"); return nil }
	report, err := snapshotter.Recover(ctx)
	if err == nil || !ran || report.RemovedStaging != 0 {
		t.Fatalf("changed original bytes: %+v, %v, injected=%v", report, err, ran)
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(indented.Bytes(), actual) {
		t.Fatalf("changed proof was deleted or overwritten: %v", err)
	}
}
