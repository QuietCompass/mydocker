//go:build linux && amd64

package slim

import (
	"context"
	"strings"
	"testing"

	providerapi "mydocker/internal/provider"
)

// TestWorkspaceIOMountObservers checks the actual R4 admission row and the pre-pivot
// observer contract. Missing mounts, moved IDs, changed options, another pipe and
// replay of either reader's spelling must remain visible as failed full-table checks.
func TestWorkspaceIOMountObservers(t *testing.T) {
	const birth = "246 245 0:31 / /proc/sys/fs/binfmt_misc rw,relatime - autofs systemd-1 rw,fd=32,pgrp=0,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=2204"
	const workspace = "337 332 253:33 /held-workspaces/quota-data-original/data /workspace rw,nosuid,nodev,relatime - ext4 /dev/vdc1 rw,prjquota,dax=never\n"
	outer := strings.Replace(birth, "pgrp=0", "pgrp=1", 1)
	pivot := func(row string) string {
		return strings.Replace(row, " /proc/sys/fs/binfmt_misc ", " "+storageActorOldRootTarget+"/proc/sys/fs/binfmt_misc ", 1)
	}
	pid1, borrowed := pivot(birth)+"\n"+workspace, pivot(outer)+"\n"+workspace
	original := WorkspaceIOMountObservation{PID1: pid1, BirthPID1Row: birth, BirthBorrowedRow: outer}
	for _, tc := range []struct {
		name  string
		view  WorkspaceIOMountObservation
		raw   string
		valid bool
	}{
		{"paired-originals", original, borrowed, true},
		{"identical-without-pair", WorkspaceIOMountObservation{PID1: workspace}, workspace, true},
		{"different-without-pair", WorkspaceIOMountObservation{PID1: pid1}, borrowed, false},
		{"replayed-pid1-as-outer", original, pid1, false},
		{"unpaired-pgrp", original, strings.Replace(borrowed, "pgrp=1", "pgrp=2", 1), false},
		{"another-pipe", original, strings.Replace(borrowed, "pipe_ino=2204", "pipe_ino=2205", 1), false},
		{"new-mount-id", original, strings.Replace(borrowed, "246 245", "247 245", 1), false},
		{"wrong-parent", original, strings.Replace(borrowed, "246 245", "246 244", 1), false},
		{"changed-workspace", original, strings.Replace(borrowed, "prjquota", "usrquota", 1), false},
		{"missing-row", original, pivot(outer) + "\n", false},
		{"extra-row", original, borrowed + workspace, false},
		{"reordered", original, workspace + pivot(outer) + "\n", false},
		{"truncated", original, strings.TrimSuffix(borrowed, "\n"), false},
		{"unpaired-birth", WorkspaceIOMountObservation{PID1: pid1, BirthPID1Row: birth}, borrowed, false},
		{"changed-birth", WorkspaceIOMountObservation{PID1: pid1, BirthPID1Row: birth, BirthBorrowedRow: strings.Replace(outer, "fd=32", "fd=31", 1)}, borrowed, false},
		{"incorrect-rebase", original, strings.Replace(borrowed, storageActorOldRootTarget, "/elsewhere", 1), false},
		{"missing-in-both", WorkspaceIOMountObservation{PID1: workspace, BirthPID1Row: birth, BirthBorrowedRow: outer}, workspace, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.view.VerifyBorrowed([]byte(tc.raw)); (err == nil) != tc.valid {
				t.Fatalf("verification error = %v", err)
			}
		})
	}
}

// TestWorkspaceIOMountObservationRequiresLiveScope proves that an absent original
// actor or completed I/O request cannot be used to read a cached mount table.
func TestWorkspaceIOMountObservationRequiresLiveScope(t *testing.T) {
	if v, err := (*StorageActorClient)(nil).ObserveWorkspaceIOMounts(context.Background(), providerapi.IOCgroupRequest{}); err == nil || v != (WorkspaceIOMountObservation{}) {
		t.Fatal("missing actor returned mount evidence")
	}
	if v, err := new(storageActorAttempt).observeWorkspaceIOMounts(nil, providerapi.IOCgroupRequest{}, ""); err == nil || v != (WorkspaceIOMountObservation{}) {
		t.Fatal("missing originals returned mount evidence")
	}
}
