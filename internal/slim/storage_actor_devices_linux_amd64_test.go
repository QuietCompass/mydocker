//go:build linux && amd64

package slim

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestStorageActorDeviceRows requires exactly the original private tmpfs and its
// devpts child; a synthetic mount table suffices to check each field boundary.
func TestStorageActorDeviceRows(t *testing.T) {
	base := "2 1 8:1 / / rw - overlay overlay rw\n"
	devRow := "3 2 0:3 / /dev rw,nosuid,noexec - tmpfs tmpfs rw,size=4096k,nr_inodes=1024\n"
	ptsRow := "4 3 0:4 / /dev/pts rw,nosuid,noexec - devpts devpts rw,mode=600,ptmxmode=666,max=32\n"
	rows, err := parseStorageActorPivotRows([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	root := quotaPinIdentity{MountID: 2, UniqueMountID: 12, Device: unix.Mkdev(8, 1)}
	dev := quotaPinIdentity{MountID: 3, UniqueMountID: 13, Device: unix.Mkdev(0, 3), Mode: unix.S_IFDIR | 0755, Magic: unix.TMPFS_MAGIC}
	pts := quotaPinIdentity{MountID: 4, UniqueMountID: 14, Device: unix.Mkdev(0, 4), Magic: unix.DEVPTS_SUPER_MAGIC}
	if err := verifyStorageActorDeviceRows([]byte(base+devRow), rows, root, dev, quotaPinIdentity{}); err != nil {
		t.Fatal(err)
	}
	all := base + devRow + ptsRow
	if err := verifyStorageActorDeviceRows([]byte(all), rows, root, dev, pts); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(all, "4 3", "4 2", 1),
		strings.Replace(all, "0:3", "0:9", 1),
		strings.Replace(all, "/dev rw", "/foreign rw", 1),
		strings.Replace(all, "/dev/pts rw", "/dev/pts ro", 1),
		strings.Replace(all, "nosuid,noexec", "nosuid,nodev,noexec", 1),
		strings.Replace(all, "nosuid,noexec", "nosuid", 1),
		strings.Replace(all, "overlay overlay rw", "overlay overlay ro", 1),
		base + devRow, all + "5 2 0:5 / /extra rw - tmpfs tmpfs rw\n",
	} {
		if verifyStorageActorDeviceRows([]byte(bad), rows, root, dev, pts) == nil {
			t.Fatal("changed device mount accepted")
		}
	}
}
