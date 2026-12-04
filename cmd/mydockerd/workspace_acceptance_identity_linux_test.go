//go:build linux && amd64

package main

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
)

// rootfulM5WorkspaceBackendIdentity mirrors the private journal's exact field
// order so its checksum is independently reproducible, including legal zero generation.
type rootfulM5WorkspaceBackendIdentity struct {
	UUID          string `json:"uuid"`
	Inode         uint64 `json:"inode"`
	Generation    uint32 `json:"generation"`
	Device        uint64 `json:"device"`
	MountID       uint64 `json:"mount_id"`
	UniqueMountID uint64 `json:"unique_mount_id"`
	Mode          uint32 `json:"mode"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
	Magic         int64  `json:"magic"`
}

// validateRootfulM5WorkspaceDetachedTree checks only observations available from
// open_tree's O_PATH FD. Complete ext4 UUID/generation remain required on the
// readable source and mounted target by EnsureMount and mountReadback; this
// predicate must never fill absent ioctl results from declared source authority.
func validateRootfulM5WorkspaceDetachedTree(tree rootfulM5WorkspaceBackendIdentity, source ownership.WorkspaceSourceAuthority) error {
	if tree.UUID != "" || tree.Generation != 0 || tree.Inode != source.Data.Inode || tree.Device == 0 || tree.MountID == 0 || tree.UniqueMountID == 0 || tree.Mode != unix.S_IFDIR|0700 || tree.UID != source.UID || tree.GID != source.GID || tree.Magic != unix.EXT4_SUPER_MAGIC {
		return errors.New("detached O_PATH source identity differs or claims unavailable ioctl observations")
	}
	return nil
}

// TestWorkspaceAcceptanceDetachedIdentity reproduces the R2 failed predicate
// using retained kernel observations, without executing a workload or syscall.
// R2 cd3eb10 / m5w-att-r2-cd3eb10-20260908t051232z failed acceptance;
// this test proves only that its detached FD had no ioctl-derived observations.
func TestWorkspaceAcceptanceDetachedIdentity(t *testing.T) {
	tree := rootfulM5WorkspaceBackendIdentity{UUID: "", Inode: 524355, Generation: 0, Device: 64769, MountID: 323, UniqueMountID: 4294968372, Mode: 16832, UID: 65532, GID: 65532, Magic: 61267}
	source := ownership.WorkspaceSourceAuthority{FilesystemUUID: "9d238549a2c441a597def89c4c45ec32", Data: ownership.WorkspaceDirectoryIdentity{Inode: 524355, Generation: 3702160794}, UID: 65532, GID: 65532}
	if tree.UUID == source.FilesystemUUID || tree.Generation == source.Data.Generation {
		t.Fatal("R2 fixture no longer reproduces the old invalid ioctl comparisons")
	}
	if err := validateRootfulM5WorkspaceDetachedTree(tree, source); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*rootfulM5WorkspaceBackendIdentity)
	}{
		{"declared_uuid", func(v *rootfulM5WorkspaceBackendIdentity) { v.UUID = source.FilesystemUUID }},
		{"declared_generation", func(v *rootfulM5WorkspaceBackendIdentity) { v.Generation = source.Data.Generation }},
		{"foreign_inode", func(v *rootfulM5WorkspaceBackendIdentity) { v.Inode++ }},
		{"missing_device", func(v *rootfulM5WorkspaceBackendIdentity) { v.Device = 0 }},
		{"missing_mount", func(v *rootfulM5WorkspaceBackendIdentity) { v.MountID = 0 }},
		{"missing_unique_mount", func(v *rootfulM5WorkspaceBackendIdentity) { v.UniqueMountID = 0 }},
		{"foreign_mode", func(v *rootfulM5WorkspaceBackendIdentity) { v.Mode = unix.S_IFDIR | 0755 }},
		{"foreign_uid", func(v *rootfulM5WorkspaceBackendIdentity) { v.UID++ }},
		{"foreign_gid", func(v *rootfulM5WorkspaceBackendIdentity) { v.GID++ }},
		{"foreign_filesystem", func(v *rootfulM5WorkspaceBackendIdentity) { v.Magic++ }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := tree
			test.change(&changed)
			if err := validateRootfulM5WorkspaceDetachedTree(changed, source); err == nil {
				t.Fatal("unavailable or changed detached identity accepted")
			}
		})
	}
}
