//go:build linux && amd64

package slim

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestStorageActorPivotMountInventory checks complete field preservation
// across a forward pivot and proc relocation using a synthetic private graph.
// No namespace or mount syscall runs in an ordinary test.
func TestStorageActorPivotMountInventory(t *testing.T) {
	old := storageActorOldRootTarget
	raw := strings.Join([]string{
		"2 1 8:1 / / rw - ext4 /dev/vda1 rw",
		"3 2 0:3 / /proc rw,nosuid,nodev,noexec - proc proc rw",
		"4 3 0:4 / /proc rw,nosuid,nodev,noexec - proc proc rw",
		"5 2 0:5 / /tmp rw - tmpfs tmpfs rw",
		"6 5 0:6 / " + storageActorRootfsTarget + " rw,nodev,nosuid - overlay overlay rw",
		"7 6 0:7 / " + storageActorRootfsTarget + "/run/with\\040space ro - tmpfs tmpfs ro",
	}, "\n") + "\n"
	pivot, err := expectedStorageActorPivotRows([]byte(raw), 2, 6)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"7 6 0:7 / /run/with\\040space ro - tmpfs tmpfs ro",
		"2 6 8:1 / " + old + " rw - ext4 /dev/vda1 rw",
		"3 2 0:3 / " + old + "/proc rw,nosuid,nodev,noexec - proc proc rw",
		"4 3 0:4 / " + old + "/proc rw,nosuid,nodev,noexec - proc proc rw",
		"5 2 0:5 / " + old + "/tmp rw - tmpfs tmpfs rw",
		"6 1 0:6 / / rw,nodev,nosuid - overlay overlay rw",
	}, "\n") + "\n"
	if err := verifyStorageActorPivotRows(pivot, []byte(want)); err != nil {
		t.Fatal(err)
	}
	procID := func(device, mount uint64) quotaPinIdentity {
		return quotaPinIdentity{Device: device, Inode: 1, MountID: mount, UniqueMountID: mount + 10, Magic: unix.PROC_SUPER_MAGIC, Mode: unix.S_IFDIR | 0555}
	}
	original := storageActorProc{Before: procID(3, 3), Mounted: procID(4, 4)}
	overlay := quotaPinIdentity{MountID: 6, Magic: unix.OVERLAYFS_SUPER_MAGIC}
	projected, err := storageActorProjectedProcRows(pivot, overlay, original)
	if err != nil {
		t.Fatal(err)
	}
	replaced := strings.Replace(want, "4 3 0:4 / "+old+"/proc", "4 6 0:4 / /proc", 1)
	if verifyStorageActorPivotRows(projected, []byte(replaced)) != nil || verifyStorageActorPivotRows(pivot, []byte(want)) != nil {
		t.Fatal("proc move changed an unrelated row or the original graph")
	}
	for _, changed := range []string{
		strings.Replace(want, "4 3 0:4", "4 2 0:4", 1),
		want + "8 4 0:8 / " + old + "/proc/sub rw - tmpfs tmpfs rw\n",
		want + "8 6 0:8 / /proc rw - tmpfs tmpfs rw\n",
		want + "8 3 0:8 / " + old + "/proc rw - tmpfs tmpfs rw\n",
	} {
		rows, err := parseStorageActorPivotRows([]byte(changed))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := storageActorProjectedProcRows(rows, overlay, original); err == nil {
			t.Fatal("moved a non-original or covered mount")
		}
	}
	for _, changed := range []string{
		strings.Replace(raw, "5 2 0:5", "5 5 0:5", 1),
		strings.Replace(raw, "5 2 0:5", "5 24 0:5", 1),
		raw + "8 6 0:8 / /elsewhere rw - tmpfs tmpfs rw\n",
		strings.Replace(raw, "/tmp rw -", "/tmp rw shared:2 -", 1),
	} {
		if _, err := expectedStorageActorPivotRows([]byte(changed), 2, 6); err == nil {
			t.Fatal("accepted inconsistent private mount tree")
		}
	}
}
