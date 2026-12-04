//go:build linux && amd64

package shim

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/ownership"
)

// TestExecutorWorkspaceProjectionSealsOnlyOriginalTree exercises a fixed
// read-only mount through the real seal, verify and cleanup methods using
// in-memory filesystem operations. Replaced data and unrelated rows fail.
func TestExecutorWorkspaceProjectionSealsOnlyOriginalTree(t *testing.T) {
	for _, fault := range []string{"", "foreign-row", "wrong-source", "wrong-unique", "unexpected-write", "nested", "gate-before-seal"} {
		t.Run(fault, func(t *testing.T) {
			f := newArtifactFake()
			ops := f.ops()
			_, request := testWorkspaceRootfsRequest(t, false)
			b := request.Workspace.Clone()
			b.Mode = domain.WorkspaceReadOnly
			b.Source.SchemaVersion = 2
			b.Source.QuotaSHA256 = strings.Repeat("a", 64)
			digest, err := b.EvidenceDigest()
			if err != nil {
				t.Fatal(err)
			}
			object := artifactTestObject(b.Source.Data.Inode, 25, 125, unix.S_IFDIR|0700)
			object.Object.DeviceMajor, object.Object.DeviceMinor = 8, 1
			object.Object.UID, object.Object.GID, object.Object.FilesystemMagic = b.Source.UID, b.Source.GID, unix.EXT4_SUPER_MAGIC
			child := ops.child
			ops.child = func(parent *os.File, name string, dir bool) (*os.File, error) {
				if name == "workspace" {
					return f.file("workspace", object), nil
				}
				return child(parent, name, dir)
			}
			extra := ""
			ops.inventory = func() (string, error) { return f.raw() + extra, nil }
			owner, err := prepareExecutorArtifact(f.root, f.source, strings.Repeat("a", 64), ops)
			if err != nil {
				t.Fatal(err)
			}
			f.pivot = true
			if err = owner.SealFinalView(); err != nil {
				t.Fatal(err)
			}
			if err = owner.ExpectWorkspace(*b); err != nil {
				t.Fatal(err)
			}
			if fault == "gate-before-seal" {
				if owner.bindSession(&ExecutorSession{}) == nil || owner.Evidence().BirthBound {
					t.Fatal("gate consumed an unmounted Workspace")
				}
				return
			}
			projection := ExecutorWorkspaceProjection{BindingSHA256: digest, Tree: ownership.IOObjectIdentity{Device: unix.Mkdev(8, 1), Inode: b.Source.Data.Inode, MountID: 25, UniqueMountID: 125, Mode: object.Object.Mode, UID: b.Source.UID, GID: b.Source.GID}, SourceRoot: "/quota-data-original/data"}
			extra = "25 1 8:1 /quota-data-original/data /workspace ro,nosuid,nodev - ext4 /dev/vdb1 rw\n"
			switch fault {
			case "foreign-row":
				extra += "24 1 0:1 / /extra rw - tmpfs tmpfs rw\n"
			case "wrong-source":
				extra = strings.Replace(extra, "/quota-data-original/data", "/other", 1)
			case "wrong-unique":
				object.UniqueMountID++
			case "unexpected-write":
				extra = strings.Replace(extra, " ro,", " rw,", 1)
			case "nested":
				extra += "26 25 0:1 / /workspace/other rw - tmpfs tmpfs rw\n"
			}
			row, err := owner.SealWorkspaceProjection(projection)
			if fault != "" {
				if err == nil || row != "" {
					t.Fatal("changed mount accepted", fault)
				}
				return
			}
			if err != nil || row+"\n" != extra {
				t.Fatal(row, err)
			}
			got, actual, err := owner.ReadSealedWorkspace()
			if err != nil || got != projection || actual != row {
				t.Fatal("read-only PID1 Workspace seal", err)
			}
			if err := owner.Verify(); err != nil {
				t.Fatal(err)
			}
			if err := owner.CloseBeforeBirth(); err != nil {
				t.Fatal("artifact inverse lost attached Workspace", err)
			}
		})
	}
}
