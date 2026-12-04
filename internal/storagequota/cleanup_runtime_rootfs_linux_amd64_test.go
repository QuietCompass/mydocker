//go:build linux && amd64

package storagequota

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestRuntimeRootfsCleanupKeepsOriginalProject tests the real manager's new
// disjoint fixed-root layout without changing old private-0700 admission.
func TestRuntimeRootfsCleanupKeepsOriginalProject(t *testing.T) {
	for _, observer := range []string{"active", "head", "pending"} {
		for _, fault := range []string{"success", "old-layout", "unprepared", "birth-mode", "actual-mode", "project", "generation"} {
			t.Run(observer+"/"+fault, func(t *testing.T) {
				f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, observer)
				f.graph.Layout = CleanupNamespaceRuntimeRootfsV1
				f.graph.UpperMode = 0755
				h := f.f.h
				if err := os.Chmod(h.leaves[0].Name(), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(h.leaves[0].Name(), "fixed-payload"), []byte("owned"), 0600); err != nil {
					t.Fatal(err)
				}
				switch fault {
				case "old-layout":
					f.graph.Layout = CleanupNamespaceOverlayV1
				case "unprepared":
					f.graph.FromState = AllocationDirectoriesBound
				case "birth-mode":
					f.graph.Leaves[0].Mode = 0040755
				case "actual-mode":
					if err := os.Chmod(h.leaves[0].Name(), 0700); err != nil {
						t.Fatal(err)
					}
				case "project":
					id := directoryTestInode(t, h.leaves[0])
					value := h.attrs[id]
					value.ProjectID++
					h.attrs[id] = value
				case "generation":
					h.identityAdjust = func(id *directoryIdentity) { id.Generation++ }
				}
				before := h.setAttempts
				err := f.inspect(context.Background())
				f.assertReadOnly(t, before)
				if fault == "success" {
					if err != nil {
						t.Fatal(err)
					}
				} else if err == nil {
					t.Fatal("weakened runtime graph accepted")
				}
			})
		}
	}
}
