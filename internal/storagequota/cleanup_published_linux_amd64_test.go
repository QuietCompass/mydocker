//go:build linux && amd64

package storagequota

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestPublishedCleanupPrefixAllowsOnlyFrozenPreparedGraph exercises actual
// payloads and upper permissions through active and read-only pending/head
// observers. No quota query, synchronization, label write or FD transfer occurs.
func TestPublishedCleanupPrefixAllowsOnlyFrozenPreparedGraph(t *testing.T) {
	for _, observer := range []string{"active", "head", "pending"} {
		for _, mode := range []uint32{0o700, 0o755} {
			t.Run(fmt.Sprintf("%s/%o", observer, mode), func(t *testing.T) {
				f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, observer)
				f.graph.Layout, f.graph.UpperMode = CleanupPublishedOverlayV1, mode
				h := f.f.h
				if err := os.Chmod(h.leaves[0].Name(), os.FileMode(mode)); err != nil {
					t.Fatal(err)
				}
				for _, leaf := range h.leaves {
					if err := os.WriteFile(filepath.Join(leaf.Name(), "payload"), []byte("retained"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				sets := h.setAttempts
				if err := f.inspect(context.Background()); err != nil {
					t.Fatal(err)
				}
				f.assertReadOnly(t, sets)
				for len(h.leaves) > 0 {
					last := h.leaves[len(h.leaves)-1]
					if err := os.Remove(filepath.Join(last.Name(), "payload")); err != nil {
						t.Fatal(err)
					}
					f.removeLastLeaf(t)
					if err := f.inspect(context.Background()); err != nil {
						t.Fatal(err)
					}
					f.assertReadOnly(t, sets)
				}
			})
		}
	}
}

// TestPublishedCleanupPrefixRejectsDrift keeps the new payload permission from
// weakening scope, identity, ownership, fixed mode, label or original-stage checks.
func TestPublishedCleanupPrefixRejectsDrift(t *testing.T) {
	for _, mutation := range []string{"wrong-scope", "unprepared", "missing-birth", "bad-mode", "mode-drift", "project", "generation", "extra-child", "private-mode-vocabulary"} {
		t.Run(mutation, func(t *testing.T) {
			f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, "active")
			f.graph.Layout, f.graph.UpperMode = CleanupPublishedOverlayV1, 0o755
			h := f.f.h
			if err := os.Chmod(h.leaves[0].Name(), 0o755); err != nil {
				t.Fatal(err)
			}
			switch mutation {
			case "wrong-scope":
				h.r.Intent.Policy.Scope = WorkspaceData
			case "unprepared":
				f.graph.FromState = AllocationDirectoriesBound
			case "missing-birth":
				f.graph.BirthCount--
			case "bad-mode":
				f.graph.UpperMode = 0o777
			case "mode-drift":
				if err := os.Chmod(h.leaves[0].Name(), 0o700); err != nil {
					t.Fatal(err)
				}
			case "project":
				inode := directoryTestInode(t, h.leaves[0])
				attrs := h.attrs[inode]
				attrs.ProjectID++
				h.attrs[inode] = attrs
			case "generation":
				h.identityAdjust = func(id *directoryIdentity) { id.Generation++ }
			case "extra-child":
				if err := os.Mkdir(filepath.Join(h.parent.Name(), "foreign"), 0o700); err != nil {
					t.Fatal(err)
				}
			case "private-mode-vocabulary":
				f.graph.Layout = CleanupExternalControlsV1
			}
			sets := h.setAttempts
			if err := f.inspect(context.Background()); err == nil {
				t.Fatal("changed published graph was accepted")
			}
			f.assertReadOnly(t, sets)
		})
	}
}
