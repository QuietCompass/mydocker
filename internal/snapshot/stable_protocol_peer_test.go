package snapshot

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// stableProtocolPeerContext injects one filesystem replacement at the selected
// helper's cancellation check, after its caller has validated original metadata.
type stableProtocolPeerContext struct {
	context.Context
	hook func()
}

// Err executes the one-shot fault and preserves the underlying cancellation
// result; the injected mutation is confined to ordinary temporary test files.
func (ctx *stableProtocolPeerContext) Err() error {
	if ctx.hook != nil {
		hook := ctx.hook
		ctx.hook = nil
		hook()
	}
	return ctx.Context.Err()
}

// TestStableProtocolPeerDeletionRechecksOriginalMetadataAtUnlink proves that a
// previously validated control document cannot be replaced before its final
// unlink and then deleted merely because the replacement has a stable FD/name.
func TestStableProtocolPeerDeletionRechecksOriginalMetadataAtUnlink(t *testing.T) {
	for _, name := range []string{"metadata.json", "owner.json"} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := newTestSnapshotter(t)
			prefix := 2
			if name == "owner.json" {
				prefix = 3
			}
			control := stableRecoveryDeletionFixture(t, s, prefix, false)
			record, err := readSnapshotDeletion(control)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.checkStableDeletionStep(context.Background(), control, record); err != nil {
				t.Fatal(err)
			}
			_, path := s.stablePaths(control)
			parent, err := openStableDeleteParent(path, control.Fresh[0].Directory)
			if err != nil {
				t.Fatal(err)
			}
			defer parent.Close()
			target := filepath.Join(path, name)
			foreign := []byte("changed private metadata must be retained\n")
			ctx := &stableProtocolPeerContext{Context: context.Background(), hook: func() {
				if err := os.Rename(target, filepath.Join(t.TempDir(), "original")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, foreign, 0o600); err != nil {
					t.Fatal(err)
				}
			}}
			err = s.removeStableChild(ctx, parent, name, record, s.deleteOperations())
			if err == nil {
				t.Fatal("changed original metadata was unlinked without rejection")
			}
			actual, readErr := os.ReadFile(target)
			if readErr != nil || string(actual) != string(foreign) {
				t.Fatalf("changed metadata not retained: %q %v", actual, readErr)
			}
		})
	}
}

// TestStableProtocolPeerCreationRechecksUpperBeforeChmod inserts a directory
// replacement after the last chain callback validated the original leaf and
// before permission publication; rejecting it later must not chmod foreign data.
func TestStableProtocolPeerCreationRechecksUpperBeforeChmod(t *testing.T) {
	s, chains, _ := newTestSnapshotter(t)
	control := stableRecoveryPendingFixture(t, s, "stable-peer-chmod")
	stage, _ := s.stablePaths(control)
	upper := filepath.Join(stage, "upper")
	injected := false
	s.chains = &recoveryHookChains{ChainStore: chains, afterVerify: func(n int) {
		if n != 5 {
			return
		}
		injected = true
		if err := os.Rename(upper, filepath.Join(t.TempDir(), "original-upper")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(upper, 0o700); err != nil {
			t.Fatal(err)
		}
	}}
	_, err := s.Prepare(context.Background(), control.Intent.SnapshotKey, control.Intent.ParentChainID, control.Intent.AttemptID)
	if !injected || err == nil {
		t.Fatalf("replacement did not interrupt creation: injected=%v err=%v", injected, err)
	}
	info, err := os.Lstat(upper)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("foreign upper permissions changed to %#o before replacement rejection", info.Mode().Perm())
	}
}
