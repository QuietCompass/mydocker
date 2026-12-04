//go:build linux && amd64

package storagequota

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestNamespaceCleanupPrefixPreservesProjectAuthority checks the disjoint v5
// payload layout and exact prepared predecessor through real temporary inodes.
func TestNamespaceCleanupPrefixPreservesProjectAuthority(t *testing.T) {
	for _, fault := range []string{"success", "upper-mode", "unprepared", "wrong-layout", "birth-drift"} {
		t.Run(fault, func(t *testing.T) {
			f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, "active")
			f.graph.Layout = CleanupNamespaceOverlayV1
			f.graph.UpperMode = 0700
			for _, leaf := range f.f.h.leaves {
				if err := os.WriteFile(filepath.Join(leaf.Name(), "kernel-work-file"), []byte("owned"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch fault {
			case "upper-mode":
				f.graph.UpperMode = 0755
			case "unprepared":
				f.graph.FromState = AllocationDirectoriesBound
			case "wrong-layout":
				f.graph.Layout = CleanupExternalControlsV1
			case "birth-drift":
				f.graph.Leaves[0].Identity.Generation++
			}
			before := f.f.h.setAttempts
			err := f.inspect(context.Background())
			f.assertReadOnly(t, before)
			if fault == "success" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("invalid namespace cleanup predecessor accepted")
			}
		})
	}
}
