//go:build linux && amd64

package slim

import (
	"context"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
)

// TestActorWorkspaceSurvivesReversePivot verifies that the original mount row
// keeps every source and kernel field across the fixed public path relocation.
func TestActorWorkspaceSurvivesReversePivot(t *testing.T) {
	row := "29 20 8:1 /original/data /workspace rw,nodev,nosuid - ext4 /dev/vda1 rw"
	projection := shim.ExecutorWorkspaceProjection{SourceRoot: "/original/data", Tree: ownership.IOObjectIdentity{Device: unix.Mkdev(8, 1), Inode: 551, MountID: 29, UniqueMountID: 304, Mode: 0040700}}
	seal := &storageActorWorkspaceSeal{Projection: projection, Row: row}
	restored := storageActorPivotRows{}
	if err := addStorageActorWorkspaceRow(restored, seal, 20, true); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(restored[29], " "); got != strings.Replace(row, " /workspace ", " "+storageActorRootfsTarget+"/workspace ", 1) {
		t.Fatal("reverse pivot changed source or mount identity", got)
	}
	if err := addStorageActorWorkspaceRow(restored, seal, 20, true); err == nil {
		t.Fatal("duplicated Workspace identity")
	}
	if err := addStorageActorWorkspaceRow(storageActorPivotRows{}, seal, 21, false); err == nil {
		t.Fatal("Workspace accepted another overlay parent")
	}
}

// TestActorOverlayUnmountAfterWorkspace checks the two different complete mount
// tables at reverse pivot and after the original Workspace has been unpinned.
func TestActorOverlayUnmountAfterWorkspace(t *testing.T) {
	base := "20 1 0:42 / /tmp/mydocker-executor/rootfs rw - overlay overlay rw\n"
	row := "29 20 8:1 /original/data /workspace rw,nodev,nosuid - ext4 /dev/vda1 rw"
	projected := strings.Replace(row, " /workspace ", " "+storageActorRootfsTarget+"/workspace ", 1)
	a := &storageActorAttempt{retirement: &storageActorRetirement{}, workspaceSeal: &storageActorWorkspaceSeal{Row: row, Projection: shim.ExecutorWorkspaceProjection{SourceRoot: "/original/data", Tree: ownership.IOObjectIdentity{Device: unix.Mkdev(8, 1), Inode: 551, MountID: 29, UniqueMountID: 304, Mode: 0040700}}}}
	p := &a.retirement.pivot
	p.BeforeMountInfo = base
	p.RestoredMountInfo = base + projected + "\n"
	p.Overlay.MountID = 20
	if err := a.verifyOverlayUnmountInventory([]byte(base)); err == nil {
		t.Fatal("missing original lease retirement")
	}
	a.workspacePinAbsent = &ownership.WorkspacePinAbsenceProof{}
	if err := a.verifyOverlayUnmountInventory([]byte(base)); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{p.RestoredMountInfo, strings.Replace(base, "0:42", "0:43", 1)} {
		if err := a.verifyOverlayUnmountInventory([]byte(wrong)); err == nil {
			t.Fatal("unexpected live mount inventory")
		}
	}
	p.RestoredMountInfo = base
	if err := a.verifyOverlayUnmountInventory([]byte(base)); err == nil {
		t.Fatal("missing original reverse-pivot Workspace")
	}
}

// TestUnsealedWorkspaceRollbackNeedsOriginals requires a returned holder for
// a pin and equal complete mount tables if PID1 never sealed a Workspace row.
func TestUnsealedWorkspaceRollbackNeedsOriginals(t *testing.T) {
	base := "20 1 0:42 / /tmp/mydocker-executor/rootfs rw - overlay overlay rw\n"
	a := &storageActorAttempt{retirement: &storageActorRetirement{}}
	p := &a.retirement.pivot
	p.BeforeMountInfo, p.RestoredMountInfo, p.Overlay.MountID = base, base, 20
	if err := a.verifyUnsealedWorkspaceReturn(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.verifyOverlayUnmountInventory([]byte(base)); err != nil {
		t.Fatal(err)
	}
	a.workspacePinAbsent = &ownership.WorkspacePinAbsenceProof{}
	if err := a.verifyUnsealedWorkspaceReturn(context.Background()); err == nil {
		t.Fatal("pin receipt without the issuing data holder")
	}
	row := "29 20 8:1 /owned /tmp/mydocker-executor/rootfs/workspace rw - ext4 /dev/vda1 rw\n"
	p.RestoredMountInfo += row
	if err := a.verifyOverlayUnmountInventory([]byte(base)); err == nil {
		t.Fatal("unsealed row survived reverse pivot")
	}
}
