//go:build linux && amd64

package slim

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/iobinding"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

// TestIOHostSourceObservationRechecksOriginals injects source FD drift during
// inventory collection without using real mounts or granting path authority.
func TestIOHostSourceObservationRechecksOriginals(t *testing.T) {
	for _, fault := range []string{"", "before", "inventory", "after", "mount", "unique", "inode", "mode", "uid", "device"} {
		t.Run(fault, func(t *testing.T) {
			files := []*os.File{new(os.File), new(os.File)}
			reads, observations := 0, 0
			err := verifyIOHostSourceObservation(files, func(file *os.File) (iobinding.ObjectIdentity, error) {
				reads++
				actual := iobinding.ObjectIdentity{Device: 1, Inode: 2, MountID: 3, UniqueMountID: 4, Mode: 0o40700}
				if (fault == "before" && reads == 1) || (fault == "after" && reads == 3) {
					return actual, errors.New("identity unknown")
				}
				if reads == 4 {
					switch fault {
					case "mount":
						actual.MountID++
					case "unique":
						actual.UniqueMountID++
					case "inode":
						actual.Inode++
					case "mode":
						actual.Mode++
					case "uid":
						actual.UID++
					case "device":
						actual.Device++
					}
				}
				return actual, nil
			}, func() error {
				observations++
				if fault == "inventory" {
					return errors.New("inventory unknown")
				}
				return nil
			})
			if (err != nil) != (fault != "") {
				t.Fatal(reads, observations, err)
			}
			if fault == "before" && observations != 0 || fault == "" && (reads != 4 || observations != 1) {
				t.Fatal(reads, observations)
			}
		})
	}
}

// TestIOHostInventoryUnrelatedStack uses the preserved R2 Ubuntu binfmt stack:
// all rows survive parsing, but no overlapping managed source gains authority.
func TestIOHostInventoryUnrelatedStack(t *testing.T) {
	base := "29 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n60 29 253:17 / /m5-io-a rw,nosuid,nodev,relatime - ext4 /dev/vdb1 rw,dax=never\n133 29 253:32 / /m5-io-b rw,nosuid,nodev,relatime - ext4 /dev/vdc rw,dax=never\n"
	stack := "36 25 0:31 / /proc/sys/fs/binfmt_misc rw,relatime shared:13 - autofs systemd-1 rw,fd=32,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=2204\n48 36 0:34 / /proc/sys/fs/binfmt_misc rw,nosuid,nodev,noexec,relatime shared:46 - binfmt_misc binfmt_misc rw\n"
	roots := []string{"/m5-io-a/i/lower", "/m5-io-a/i/upper", "/m5-io-a/i/work", "/m5-io-b/r/owner", "/m5-io-b/w/data"}
	if err := validateIOHostMountInventory([]byte(base+stack), roots); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"duplicate identity":  base + strings.Replace(stack, "48 36", "36 25", 1),
		"bad unrelated row":   base + stack + "invalid unrelated row\n",
		"source itself":       base + strings.ReplaceAll(stack, "/proc/sys/fs/binfmt_misc", roots[0]),
		"source descendant":   base + strings.ReplaceAll(stack, "/proc/sys/fs/binfmt_misc", roots[3]+"/nested"),
		"source ancestor":     base + strings.ReplaceAll(stack, "/proc/sys/fs/binfmt_misc", "/m5-io-a/i"),
		"root ancestor":       base + strings.ReplaceAll(stack, "/proc/sys/fs/binfmt_misc", "/"),
		"single nested mount": base + "99 60 0:99 / /m5-io-a/i/work/nested rw - tmpfs tmpfs rw\n",
	} {
		t.Run(name, func(t *testing.T) {
			if validateIOHostMountInventory([]byte(raw), roots) == nil {
				t.Fatal("ambiguous or crossing source inventory accepted")
			}
		})
	}
	for _, invalid := range [][]string{nil, {"/"}, {"relative"}, {"/m5-io-a/../m5-io-b"}} {
		if validateIOHostMountInventory([]byte(base+stack), invalid) == nil {
			t.Fatal("invalid source roots accepted")
		}
	}
	// A lexical prefix is not a path ancestor; the full /.../ boundary matters.
	if err := validateIOHostMountInventory([]byte(base+strings.ReplaceAll(stack, "/proc/sys/fs/binfmt_misc", "/m5-io-a/i/lower-other")), roots); err != nil {
		t.Fatal(err)
	}
}

// ioGraphFixture describes only a pure complete-mount predicate input; it is
// never passed to the production observer as substitute native evidence.
func ioGraphFixture() ([]isolation.MountInventoryEntry, iobinding.ObjectIdentity, shim.RootfsPreparation, providerapi.IOStorageReadback) {
	root := iobinding.ObjectIdentity{Device: unix.Mkdev(0, 40), Inode: 1, MountID: 20, UniqueMountID: 2020, Mode: 0o40755}
	mounts := []isolation.MountInventoryEntry{}
	add := func(id, parent uint64, major, minor uint32, target, fs string, options, super []string) {
		mounts = append(mounts, isolation.MountInventoryEntry{Mount: isolation.RootfsViewMountIdentity{MountID: id, ParentMountID: parent, DeviceMajor: major, DeviceMinor: minor, Root: "/", Target: target, Filesystem: fs, Source: fs, MountOptions: options, SuperOptions: super}})
	}
	add(20, 1, 0, 40, "/", "overlay", []string{"nodev", "nosuid", "rw"}, []string{"lowerdir=/managed/lower", "upperdir=/managed/upper", "workdir=/managed/work"})
	add(21, 20, 0, 41, "/proc", "proc", []string{"nodev", "noexec", "nosuid", "rw"}, []string{"rw"})
	add(22, 20, 0, 42, "/dev", "tmpfs", []string{"noexec", "nosuid", "relatime", "rw"}, []string{"rw"})
	add(23, 22, 0, 43, "/dev/pts", "devpts", []string{"noexec", "nosuid", "relatime", "rw"}, []string{"max=256", "mode=600", "ptmxmode=666", "rw"})
	add(24, 20, 8, 1, "/etc/resolv.conf", "ext4", []string{"nodev", "noexec", "nosuid", "ro"}, []string{"rw"})
	ack := shim.RootfsPreparation{IODNS: &ownership.IODNSOrigin{Target: ownership.IOObjectIdentity{Device: unix.Mkdev(8, 1), MountID: 24}}, RootfsView: &isolation.RootfsViewEvidence{Dev: isolation.RootfsViewObjectIdentity{MountID: 22, DeviceMinor: 42}, Mount: mounts[3].Mount}}
	return mounts, root, ack, providerapi.IOStorageReadback{LowerPath: "/managed/lower", UpperPath: "/managed/upper", WorkPath: "/managed/work"}
}

// TestIOFinalMountInventory proves exhaustive coverage and fixed backing paths
// cannot be replaced by a plausible root st_dev or a per-row allowlist.
func TestIOFinalMountInventory(t *testing.T) {
	rows, root, ack, storage := ioGraphFixture()
	if err := validateIOFinalMounts(rows, root, iobinding.ObjectIdentity{}, "", ack, storage); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*[]isolation.MountInventoryEntry){
		"omitted": func(rows *[]isolation.MountInventoryEntry) { *rows = (*rows)[:4] },
		"foreign tmpfs": func(rows *[]isolation.MountInventoryEntry) {
			*rows = append(*rows, isolation.MountInventoryEntry{Mount: isolation.RootfsViewMountIdentity{MountID: 25, Target: "/tmp", Filesystem: "tmpfs"}})
		},
		"same device foreign lower": func(rows *[]isolation.MountInventoryEntry) {
			(*rows)[0].Mount.SuperOptions[0] = "lowerdir=/foreign/lower"
		},
		"extra lower": func(rows *[]isolation.MountInventoryEntry) {
			(*rows)[0].Mount.SuperOptions[0] = "lowerdir=/managed/lower:/foreign/lower"
		},
		"duplicate source": func(rows *[]isolation.MountInventoryEntry) {
			(*rows)[0].Mount.SuperOptions = append((*rows)[0].Mount.SuperOptions, "workdir=/foreign")
		},
		"shared root": func(rows *[]isolation.MountInventoryEntry) { (*rows)[0].Propagation = []string{"shared:3"} },
		"shared DNS":  func(rows *[]isolation.MountInventoryEntry) { (*rows)[4].Propagation = []string{"master:4"} },
		"writable DNS": func(rows *[]isolation.MountInventoryEntry) {
			(*rows)[4].Mount.MountOptions = []string{"nodev", "noexec", "nosuid", "rw"}
		},
		"missing DNS noexec": func(rows *[]isolation.MountInventoryEntry) {
			(*rows)[4].Mount.MountOptions = []string{"nodev", "nosuid", "ro"}
		},
		"root replacement":       func(rows *[]isolation.MountInventoryEntry) { (*rows)[0].Mount.MountID++ },
		"unexpected proc parent": func(rows *[]isolation.MountInventoryEntry) { (*rows)[1].Mount.ParentMountID = 22 },
		"foreign dev":            func(rows *[]isolation.MountInventoryEntry) { (*rows)[2].Mount.DeviceMinor++ },
		"unknown target":         func(rows *[]isolation.MountInventoryEntry) { (*rows)[1].Mount.Target = "/foreign" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			rows, root, ack, storage := ioGraphFixture()
			mutate(&rows)
			if validateIOFinalMounts(rows, root, iobinding.ObjectIdentity{}, "", ack, storage) == nil {
				t.Fatal("incomplete or replaced graph accepted")
			}
		})
	}
}

// TestIOWorkspaceFinalMode retains the existing executable Workspace contract
// and its exact RO/RW mode rather than silently remounting it to pass I/O.
func TestIOWorkspaceFinalMode(t *testing.T) {
	for _, mode := range []domain.WorkspaceMode{domain.WorkspaceReadOnly, domain.WorkspaceReadWrite} {
		t.Run(string(mode), func(t *testing.T) {
			rows, root, ack, storage := ioGraphFixture()
			source := iobinding.ObjectIdentity{Device: unix.Mkdev(8, 2), Inode: 50, MountID: 5, UniqueMountID: 5050, Mode: 0o40755}
			row := isolation.MountInventoryEntry{Mount: isolation.RootfsViewMountIdentity{MountID: 25, ParentMountID: 20, DeviceMajor: 8, DeviceMinor: 2, Target: "/workspace", Root: "/work/data", Filesystem: "ext4", MountOptions: []string{"nodev", "nosuid", string(mode)}}}
			rows = append(rows, row)
			if err := validateIOFinalMounts(rows, root, source, mode, ack, storage); err != nil {
				t.Fatal(err)
			}
			rows[5].Mount.MountOptions = []string{"nodev", "nosuid", "noexec", string(mode)}
			if validateIOFinalMounts(rows, root, source, mode, ack, storage) == nil {
				t.Fatal("changed execution flags accepted")
			}
			opposite := "rw"
			if mode == domain.WorkspaceReadWrite {
				opposite = "ro"
			}
			rows[5].Mount.MountOptions = []string{"nodev", "nosuid", opposite}
			if validateIOFinalMounts(rows, root, source, mode, ack, storage) == nil {
				t.Fatal("changed Workspace mode accepted")
			}
		})
	}
}
