//go:build linux && amd64

package slim

import (
	"context"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/snapshot"
)

// TestStorageActorBorrowedMountView binds the two pre-overlay originals before
// comparing a fresh actor read for bundle, reverse pivot and scratch/proc removal.
func TestStorageActorBorrowedMountView(t *testing.T) {
	ctx := context.Background()
	childAutofs := "243 20 0:31 / /proc/sys/fs/binfmt_misc rw,relatime - autofs systemd-1 rw,fd=32,pgrp=0,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=2146\n"
	actorAutofs := strings.Replace(childAutofs, "pgrp=0", "pgrp=1", 1)
	fixture := newStorageActorScratchFixture(t)
	scratch, err := prepareStorageActorScratch(ctx, 111, fixture.ops)
	if err != nil {
		t.Fatal(err)
	}
	scratch.MountInfo = childAutofs + scratch.MountInfo
	scratch.BeforeMountInfo = childAutofs + scratch.BeforeMountInfo
	born := storageActorNewbornObservation{BootID: "boot-1", PID: 1, Namespaces: map[string]uint64{"mnt": 222}, Root: isolation.MountRootIdentity{Device: 8, Inode: 2, MountID: 20}, Scratch: scratch}
	ns := isolation.MountNamespaceIdentity{Device: 4, Inode: 222}
	exposure := snapshot.QuotaNamespaceExposure{SchemaVersion: 2, Checksum: strings.Repeat("a", 64), Target: storageActorRootfsTarget,
		Owner:      snapshot.QuotaNamespaceOwnerOriginal{BootID: born.BootID, Root: born.Root, Namespace: ns},
		Session:    isolation.BorrowedMountObservation{Root: born.Root, Namespace: ns},
		BareTarget: snapshot.QuotaNamespaceFileIdentity(scratch.Target),
		Borrowed:   &snapshot.QuotaNamespaceBorrowedSources{MountInfo: strings.Replace(scratch.MountInfo, childAutofs, actorAutofs, 1)}}
	overlay := "25 21 0:40 / /tmp/mydocker-executor/rootfs rw,nosuid,nodev - overlay overlay rw"
	c := snapshot.QuotaNamespaceCompletion{PreparedSHA256: exposure.Checksum, Mount: snapshot.QuotaNamespaceMount{Target: storageActorRootfsTarget, MountInfo: overlay, Identity: snapshot.QuotaNamespaceFileIdentity{Device: unix.Mkdev(0, 40), MountID: 25, Magic: unix.OVERLAYFS_SUPER_MAGIC}}}
	reader := &storageActorBundleRows{}
	view, err := newStorageActorBorrowedMountView(reader, born, &exposure, c)
	if err != nil {
		t.Fatal(err)
	}
	// As each separately verified mount is removed, the inherited autofs remains.
	for _, stage := range []string{scratch.MountInfo + overlay + "\n", scratch.MountInfo, scratch.BeforeMountInfo} {
		original := strings.Replace(stage, childAutofs, actorAutofs, 1)
		reader.raw = []byte(original)
		projected, err := view.ReadMountInfo(ctx)
		if err != nil || string(projected) != stage || string(reader.raw) != original {
			t.Fatalf("view changed unrelated data or source: %v", err)
		}
		if strings.Contains(stage, overlay) {
			if err := validateStorageActorBundleInventory(projected, scratch, c); err != nil {
				t.Fatal(err)
			}
			if err := validateStorageActorBundleInventory(reader.raw, scratch, c); err == nil {
				t.Fatal("PID1 verifier accepted the actor's raw table")
			}
		}
	}
	for label, raw := range map[string]string{"child-replay": scratch.MountInfo, "missing": fixture.afterRows, "duplicated": actorAutofs + exposure.Borrowed.MountInfo,
		"new-host-pgrp": strings.Replace(exposure.Borrowed.MountInfo, "pgrp=1", "pgrp=2", 1), "different-pipe": strings.Replace(exposure.Borrowed.MountInfo, "pipe_ino=2146", "pipe_ino=2147", 1)} {
		t.Run(label, func(t *testing.T) {
			reader.raw = []byte(raw)
			if _, err := view.ReadMountInfo(ctx); err == nil {
				t.Fatal("changed borrowed original accepted")
			}
		})
	}
	child := born.Scratch.MountInfo
	actor := exposure.Borrowed.MountInfo
	for label, pair := range map[string][2]string{
		"different-id":     {child, strings.Replace(actor, "243 20", "244 20", 1)},
		"different-parent": {child, strings.Replace(actor, "243 20", "243 21", 1)},
		"different-device": {child, strings.Replace(actor, "0:31", "0:32", 1)},
		"shared":           {child, strings.Replace(actor, " - autofs", " shared:2 - autofs", 1)},
		"other-source":     {child, strings.Replace(actor, "systemd-1", "systemd-2", 1)},
		"other-target":     {strings.ReplaceAll(child, "binfmt_misc", "other"), strings.ReplaceAll(actor, "binfmt_misc", "other")},
		"other-filesystem": {strings.ReplaceAll(child, "autofs", "tmpfs"), strings.ReplaceAll(actor, "autofs", "tmpfs")},
		"mount-options":    {child, strings.Replace(actor, "rw,relatime", "ro,relatime", 1)},
		"super-options":    {child, strings.Replace(actor, "fd=32", "fd=33", 1)},
		"duplicate-group":  {strings.Replace(child, "pgrp=0", "pgrp=0,pgrp=0", 1), strings.Replace(actor, "pgrp=1", "pgrp=1,pgrp=1", 1)},
		"different-group":  {child, strings.Replace(actor, "pgrp=1", "pgrp=2", 1)},
		"extra-mount":      {child, actor + "360 20 0:99 / /new rw - tmpfs tmpfs rw\n"},
	} {
		t.Run(label, func(t *testing.T) {
			otherBorn, otherExposure := born, exposure
			otherBorn.Scratch.MountInfo = pair[0]
			otherExposure.Borrowed = &snapshot.QuotaNamespaceBorrowedSources{MountInfo: pair[1]}
			if _, err := newStorageActorBorrowedMountView(reader, otherBorn, &otherExposure, c); err == nil {
				t.Fatal("unexplained difference in the originals accepted")
			}
		})
	}
	equal := exposure
	equal.Borrowed = &snapshot.QuotaNamespaceBorrowedSources{MountInfo: child}
	original, err := newStorageActorBorrowedMountView(reader, born, &equal, c)
	if err != nil {
		t.Fatal(err)
	}
	reader.raw = []byte(child)
	if raw, err := original.ReadMountInfo(ctx); err != nil || string(raw) != child {
		t.Fatalf("same-view original changed: %v", err)
	}
	wrong := exposure
	wrong.Checksum = strings.Repeat("b", 64)
	if _, err := newStorageActorBorrowedMountView(reader, born, &wrong, c); err == nil {
		t.Fatal("unrelated exposure accepted")
	}
}
