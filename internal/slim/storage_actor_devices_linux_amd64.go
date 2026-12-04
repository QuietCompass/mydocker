//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// storageActorDevices retains the bare image directory and actual tmpfs/devpts
// roots across the entire command lifetime. No historical value can recreate
// these live originals or authorize another normal unmount.
type storageActorDevices struct {
	bare, dev, pts       *os.File
	bareID, devID, ptsID quotaPinIdentity
	view                 isolation.RootfsViewEvidence
	removed              bool
}

// prepareDevices uses only a protected image /dev within the actual new root.
// A 4 MiB, 1024-inode tmpfs is mounted and read back before any device writes.
func (owner *storageActorPivotOwner) prepareDevices(ctx context.Context) error {
	if owner.devices != nil || owner.bootstrap.Validate() != nil || owner.plan.Validate() != nil {
		return errors.New("actor devices already attempted or missing original rootfs plan")
	}
	if err := owner.verifyRoot(ctx, owner.evidence.Overlay); err != nil {
		return err
	}
	before, err := parseStorageActorPivotRows([]byte(owner.evidence.ProcMountInfo))
	if err != nil {
		return err
	}
	raw, err := owner.task.mounts(ctx)
	if err != nil {
		return err
	}
	if err := verifyStorageActorPivotRows(before, raw); err != nil {
		return err
	}
	for _, row := range before {
		if row[4] == "/dev" || strings.HasPrefix(row[4], "/dev/") {
			return errors.New("actor image device target already covered")
		}
	}
	device := &storageActorDevices{}
	owner.devices = device
	device.bare, err = owner.ops.child(owner.overlay, "dev")
	if err != nil {
		return err
	}
	owner.evidence.OwnedFDs++
	device.bareID, err = owner.ops.identity(device.bare)
	if err != nil {
		return err
	}
	bare := device.bareID
	if !storageActorSpoolSameFilesystem(bare, owner.evidence.Overlay) || bare.Inode == 0 || bare.Inode == owner.evidence.Overlay.Inode || bare.Mode&unix.S_IFMT != unix.S_IFDIR || bare.Mode&0022 != 0 || bare.UID != 0 || bare.GID != 0 {
		return errors.New("actor device target is not an original protected image directory")
	}
	if err := unix.Mount("tmpfs", fmt.Sprintf("/proc/thread-self/fd/%d", device.bare.Fd()), "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "mode=0755,size=4194304,nr_inodes=1024"); err != nil {
		return err
	}
	device.dev, err = owner.ops.child(owner.overlay, "dev")
	if err != nil {
		return err
	}
	owner.evidence.OwnedFDs++
	device.devID, err = owner.ops.identity(device.dev)
	if err != nil {
		return err
	}
	bytes, inodes, err := systemStorageActorScratch().capacity(device.dev)
	if err != nil || bytes != 4<<20 || inodes != 1024 {
		return errors.Join(errors.New("actor private device tmpfs capacity differs"), err)
	}
	raw, err = owner.task.mounts(ctx)
	if err != nil {
		return err
	}
	if err := verifyStorageActorDeviceRows(raw, before, owner.evidence.Overlay, device.devID, quotaPinIdentity{}); err != nil {
		return err
	}
	err = isolation.RunPID1Child(ctx, isolation.NewSystemOps(), owner.bootstrap, func(ctx context.Context, helper *isolation.LockedHelper) error {
		var err error
		device.view, err = helper.PopulateExecutorDevices(ctx, device.dev, owner.plan)
		return err
	})
	if err != nil {
		return err
	}
	device.pts, err = owner.ops.child(device.dev, "pts")
	if err != nil {
		return err
	}
	owner.evidence.OwnedFDs++
	device.ptsID, err = owner.ops.identity(device.pts)
	if err != nil {
		return err
	}
	if !storageActorDeviceObjectMatches(device.view.Dev, device.devID) || !storageActorDeviceObjectMatches(device.view.Devpts, device.ptsID) {
		return errors.New("actor private device observations differ from held originals")
	}
	raw, err = owner.task.mounts(ctx)
	if err != nil {
		return err
	}
	return verifyStorageActorDeviceRows(raw, before, owner.evidence.Overlay, device.devID, device.ptsID)
}

// storageActorDeviceObjectMatches joins the independent devpts observer to the
// same named directory and its mounted filesystem before the view is exposed.
func storageActorDeviceObjectMatches(value isolation.RootfsViewObjectIdentity, id quotaPinIdentity) bool {
	return unix.Mkdev(value.DeviceMajor, value.DeviceMinor) == id.Device && value.Inode == id.Inode && value.MountID == id.MountID &&
		value.Mode == id.Mode && value.UID == id.UID && value.GID == id.GID && value.FilesystemMagic == id.Magic
}

// verifyStorageActorDeviceRows requires just the two known mount additions
// (or only tmpfs before/after devpts), preserving every pre-existing row.
func verifyStorageActorDeviceRows(raw []byte, before storageActorPivotRows, root, dev, pts quotaPinIdentity) error {
	rows, err := parseStorageActorPivotRows(raw)
	if err != nil {
		return err
	}
	mounts, err := parseQuotaPinMounts(raw)
	if err != nil {
		return err
	}
	if dev.Magic != unix.TMPFS_MAGIC || dev.MountID == 0 || dev.UniqueMountID == 0 || dev.MountID == root.MountID || dev.UniqueMountID == root.UniqueMountID || dev.Device == root.Device || dev.Mode != unix.S_IFDIR|0755 || dev.UID != 0 || dev.GID != 0 {
		return errors.New("actor device tmpfs identity invalid")
	}
	count := 1
	if pts != (quotaPinIdentity{}) {
		if pts.Magic != unix.DEVPTS_SUPER_MAGIC || pts.MountID == 0 || pts.UniqueMountID == 0 || pts.MountID == dev.MountID || pts.UniqueMountID == dev.UniqueMountID || pts.Device == dev.Device {
			return errors.New("actor private devpts identity invalid")
		}
		count++
	}
	if len(rows) != len(before)+count {
		return errors.New("actor device mount inventory size changed")
	}
	for id, original := range before {
		if id == dev.MountID || id == pts.MountID || strings.Join(rows[id], " ") != strings.Join(original, " ") {
			return errors.New("actor device mount replaced existing original")
		}
	}
	for _, m := range mounts {
		if _, ok := before[m.ID]; ok {
			continue
		}
		want, target, parent, fs := dev, "/dev", root.MountID, "tmpfs"
		if pts.MountID != 0 && m.ID == pts.MountID {
			want, target, parent, fs = pts, "/dev/pts", dev.MountID, "devpts"
		}
		if m.ID != want.MountID || m.Device != want.Device || m.Target != target || m.Filesystem != fs || m.Root != "/" || rows[m.ID][1] != strconv.FormatUint(parent, 10) || quotaPinOption(m.Options, "nodev") {
			return errors.New("actor device mount is not the original fresh child")
		}
		for _, flag := range []string{"rw", "nosuid", "noexec"} {
			if !quotaPinOption(m.Options, flag) {
				return errors.New("actor device mount flags differ")
			}
		}
	}
	return nil
}

// removeDevices runs only after the same artifact owner closed its session and
// projections. It requires the exact remaining view, closes each mounted-root FD
// before one normal unmount, then compares the named bare target and baseline.
func (owner *storageActorPivotOwner) removeDevices(ctx context.Context, before storageActorPivotRows) error {
	device := owner.devices
	if device == nil || device.bare == nil || device.dev == nil || device.pts == nil || device.removed {
		return errors.New("actor device cleanup lacks original descriptors")
	}
	actual, err := isolation.ObservePrivateDevpts(owner.plan, owner.evidence.Namespace)
	if err != nil || !reflect.DeepEqual(actual, device.view) {
		return errors.Join(errors.New("actor final device view changed"), err)
	}
	for _, held := range []struct {
		file *os.File
		id   quotaPinIdentity
	}{{device.bare, device.bareID}, {device.dev, device.devID}, {device.pts, device.ptsID}} {
		id, err := owner.ops.identity(held.file)
		if err != nil || id != held.id {
			return errors.Join(errors.New("actor device descriptor original changed"), err)
		}
	}
	raw, err := owner.task.mounts(ctx)
	if err != nil {
		return err
	}
	if err := verifyStorageActorDeviceRows(raw, before, owner.evidence.Overlay, device.devID, device.ptsID); err != nil {
		return err
	}
	pts := device.pts
	device.pts = nil
	if err := owner.ops.close(pts); err != nil {
		return err
	}
	owner.evidence.ClosedFDs++
	if err := unix.Unmount("/dev/pts", 0); err != nil {
		return err
	}
	raw, err = owner.task.mounts(ctx)
	if err != nil {
		return err
	}
	if err := verifyStorageActorDeviceRows(raw, before, owner.evidence.Overlay, device.devID, quotaPinIdentity{}); err != nil {
		return err
	}
	dev := device.dev
	device.dev = nil
	if err := owner.ops.close(dev); err != nil {
		return err
	}
	owner.evidence.ClosedFDs++
	if err := unix.Unmount("/dev", 0); err != nil {
		return err
	}
	named, err := owner.ops.child(owner.overlay, "dev")
	if err != nil {
		return err
	}
	id, readErr := owner.ops.identity(named)
	closeErr := owner.ops.close(named)
	if readErr != nil || closeErr != nil || id != device.bareID {
		return errors.Join(errors.New("actor bare device directory was not restored"), readErr, closeErr)
	}
	bare := device.bare
	device.bare = nil
	if err := owner.ops.close(bare); err != nil {
		return err
	}
	owner.evidence.ClosedFDs++
	raw, err = owner.task.mounts(ctx)
	if err != nil {
		return err
	}
	if err := verifyStorageActorPivotRows(before, raw); err != nil {
		return err
	}
	device.removed = true
	return nil
}
