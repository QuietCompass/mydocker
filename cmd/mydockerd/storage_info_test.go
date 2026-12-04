package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	v1 "mydocker/api/runtime/v1"
	imagepkg "mydocker/internal/image"
)

// TestCollectManagedStorageIdentityPublishesPathFreeConfiguredFacts verifies
// each configured root uses stable mount snapshots and sorted opaque layout IDs.
func TestCollectManagedStorageIdentityPublishesPathFreeConfiguredFacts(t *testing.T) {
	workspace := t.TempDir()
	imageRoot := filepath.Join(workspace, "private image")
	layoutRoot := filepath.Join(workspace, "private layout")
	if err := os.Mkdir(imageRoot, 0o700); err != nil {
		t.Fatalf("Mkdir(imageRoot): %v", err)
	}
	if err := os.Mkdir(layoutRoot, 0o700); err != nil {
		t.Fatalf("Mkdir(layoutRoot): %v", err)
	}
	info, err := os.Lstat(imageRoot)
	if err != nil {
		t.Fatalf("Lstat(imageRoot): %v", err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	major := uint32(unix.Major(uint64(stat.Dev)))
	minor := uint32(unix.Minor(uint64(stat.Dev)))
	escapedImage := strings.ReplaceAll(imageRoot, " ", `\040`)
	escapedLayout := strings.ReplaceAll(layoutRoot, " ", `\040`)
	mountInfo := fmt.Sprintf(
		"20 1 %d:%d / %s rw,nosuid - ext4 /dev/private rw,lowerdir=/host/secret\n21 1 %d:%d / %s ro,nodev - ext4 /dev/layout ro\n",
		major, minor, escapedImage, major, minor, escapedLayout,
	)
	mountReads := 0
	directoryReads := make(map[string]int)
	reader := managedStorageHostReader{
		readMountInfo: func() ([]byte, error) {
			mountReads++
			return []byte(mountInfo), nil
		},
		inspectDirectory: func(path string) (managedDirectoryObservation, error) {
			directoryReads[path]++
			switch path {
			case imageRoot:
				return managedDirectoryObservation{major: major, minor: minor, inode: 101, mountID: 20}, nil
			case layoutRoot:
				return managedDirectoryObservation{major: major, minor: minor, inode: 102, mountID: 21}, nil
			default:
				return managedDirectoryObservation{}, errors.New("unexpected configured path")
			}
		},
		deviceModel: func(observedMajor, observedMinor uint32) (string, string, error) {
			if observedMajor != major || observedMinor != minor {
				t.Fatalf("device = %d:%d, want %d:%d", observedMajor, observedMinor, major, minor)
			}
			return "QEMU HARDDISK", v1.ManagedStorageModelSourceSysfs, nil
		},
	}
	identity := collectManagedStorageIdentity(daemonConfig{
		imageRoot: imageRoot,
		ociLayouts: map[imagepkg.LayoutID]string{
			"layout-z": layoutRoot,
			"layout-a": layoutRoot,
		},
	}, reader)
	if err := identity.Validate(); err != nil {
		t.Fatalf("ManagedStorageIdentity.Validate() error = %v; identity=%#v", err, identity)
	}
	if identity.Unavailable || identity.ImageRoot == nil || identity.ImageRoot.Filesystem != "ext4" ||
		strings.Join(identity.ImageRoot.MountOptions, ",") != "nosuid,rw" || len(identity.OCILayouts) != 2 ||
		identity.OCILayouts[0].LayoutID != "layout-a" || identity.OCILayouts[1].LayoutID != "layout-z" ||
		strings.Join(identity.OCILayouts[0].Storage.MountOptions, ",") != "nodev,ro" ||
		identity.ImageRoot.SuperOptionsSHA256 == identity.OCILayouts[0].Storage.SuperOptionsSHA256 {
		t.Fatalf("managed storage identity = %#v", identity)
	}
	if mountReads != 6 || directoryReads[imageRoot] != 2 || directoryReads[layoutRoot] != 4 {
		t.Fatalf("bounded observations: mountinfo=%d image-root=%d layout-root=%d", mountReads, directoryReads[imageRoot], directoryReads[layoutRoot])
	}
	payload, err := json.Marshal(identity)
	if err != nil {
		t.Fatalf("Marshal(identity): %v", err)
	}
	for _, forbidden := range []string{workspace, imageRoot, layoutRoot, "/host/secret", "/dev/private", "/dev/layout"} {
		if strings.Contains(string(payload), forbidden) {
			t.Fatalf("public managed storage leaked path %q: %s", forbidden, payload)
		}
	}
}

// TestCollectManagedStorageIdentityFailsClosed verifies missing image configuration and inconsistent host observations never publish partial facts.
func TestCollectManagedStorageIdentityFailsClosed(t *testing.T) {
	notConfigured := collectManagedStorageIdentity(daemonConfig{}, managedStorageHostReader{})
	if !notConfigured.Unavailable || notConfigured.UnavailableReason != v1.ManagedStorageUnavailableNotConfigured {
		t.Fatalf("unconfigured identity = %#v", notConfigured)
	}
	workspace := t.TempDir()
	reader := managedStorageHostReader{
		readMountInfo:    func() ([]byte, error) { return nil, errors.New("injected read failure") },
		inspectDirectory: inspectManagedStorageDirectory,
		deviceModel: func(uint32, uint32) (string, string, error) {
			return "QEMU HARDDISK", v1.ManagedStorageModelSourceSysfs, nil
		},
	}
	failed := collectManagedStorageIdentity(daemonConfig{imageRoot: workspace}, reader)
	if !failed.Unavailable || failed.UnavailableReason != v1.ManagedStorageUnavailableInspection ||
		failed.ImageRoot != nil || len(failed.OCILayouts) != 0 {
		t.Fatalf("failed identity retained partial facts: %#v", failed)
	}
}

// TestInspectManagedStorageLocationUsesExactMountID proves a nested bind mount
// on the same device cannot be mistaken for a longer textual mountpoint.
func TestInspectManagedStorageLocationUsesExactMountID(t *testing.T) {
	mountInfo := "40 1 8:1 / /longer/textual/prefix rw - tmpfs none rw\n" +
		"41 1 8:1 / / rw,relatime - ext4 /dev/private rw\n"
	reader := managedStorageHostReader{
		readMountInfo: func() ([]byte, error) { return []byte(mountInfo), nil },
		inspectDirectory: func(string) (managedDirectoryObservation, error) {
			return managedDirectoryObservation{major: 8, minor: 1, inode: 99, mountID: 41}, nil
		},
		deviceModel: func(uint32, uint32) (string, string, error) {
			return "QEMU HARDDISK", v1.ManagedStorageModelSourceSysfs, nil
		},
	}
	identity, err := inspectManagedStorageLocation("/opaque/configured/root", reader)
	if err != nil {
		t.Fatalf("inspectManagedStorageLocation() error = %v", err)
	}
	if identity.Filesystem != "ext4" || strings.Join(identity.MountOptions, ",") != "relatime,rw" {
		t.Fatalf("exact mount identity = %#v", identity)
	}
}

// TestInspectManagedStorageLocationRejectsDirectoryIdentityChange verifies a
// path replacement between the bracket observations cannot publish provenance.
func TestInspectManagedStorageLocationRejectsDirectoryIdentityChange(t *testing.T) {
	observations := 0
	reader := managedStorageHostReader{
		readMountInfo: func() ([]byte, error) {
			return []byte("41 1 8:1 / / rw - ext4 /dev/private rw\n"), nil
		},
		inspectDirectory: func(string) (managedDirectoryObservation, error) {
			observations++
			return managedDirectoryObservation{major: 8, minor: 1, inode: uint64(100 + observations), mountID: 41}, nil
		},
		deviceModel: func(uint32, uint32) (string, string, error) {
			return "QEMU HARDDISK", v1.ManagedStorageModelSourceSysfs, nil
		},
	}
	if _, err := inspectManagedStorageLocation("/opaque/configured/root", reader); err == nil {
		t.Fatal("inspectManagedStorageLocation accepted changing directory identity")
	}
}

// TestInspectManagedStorageLocationRejectsChangingMountFacts verifies changed
// mount ID, filesystem, device, or canonical options cannot survive stable
// statx identity observations.
func TestInspectManagedStorageLocationRejectsChangingMountFacts(t *testing.T) {
	before := "41 1 8:1 / / rw,relatime - ext4 /dev/private rw,relatime\n"
	testCases := map[string]string{
		"mount-id":      "42 1 8:1 / / rw,relatime - ext4 /dev/private rw,relatime\n",
		"filesystem":    "41 1 8:1 / / rw,relatime - tmpfs none rw,relatime\n",
		"device":        "41 1 8:2 / / rw,relatime - ext4 /dev/private rw,relatime\n",
		"options":       "41 1 8:1 / / ro,relatime - ext4 /dev/private ro,relatime\n",
		"super-options": "41 1 8:1 / / rw,relatime - ext4 /dev/private rw,data=writeback\n",
	}
	for name, after := range testCases {
		t.Run(name, func(t *testing.T) {
			reads := 0
			reader := managedStorageHostReader{
				readMountInfo: func() ([]byte, error) {
					reads++
					if reads == 1 {
						return []byte(before), nil
					}
					return []byte(after), nil
				},
				inspectDirectory: func(string) (managedDirectoryObservation, error) {
					return managedDirectoryObservation{major: 8, minor: 1, inode: 99, mountID: 41}, nil
				},
				deviceModel: func(uint32, uint32) (string, string, error) {
					return "QEMU HARDDISK", v1.ManagedStorageModelSourceSysfs, nil
				},
			}
			if _, err := inspectManagedStorageLocation("/opaque/configured/root", reader); err == nil {
				t.Fatal("inspectManagedStorageLocation accepted changing mount facts")
			}
		})
	}
}

// TestInspectManagedStorageLocationRejectsDuplicateMountID verifies malformed
// mountinfo cannot make one statx identity select more than one record.
func TestInspectManagedStorageLocationRejectsDuplicateMountID(t *testing.T) {
	reader := managedStorageHostReader{
		readMountInfo: func() ([]byte, error) {
			return []byte("41 1 8:1 / /one rw - ext4 /dev/one rw\n41 1 8:1 / /two rw - ext4 /dev/two rw\n"), nil
		},
		inspectDirectory: func(string) (managedDirectoryObservation, error) {
			return managedDirectoryObservation{major: 8, minor: 1, inode: 99, mountID: 41}, nil
		},
		deviceModel: func(uint32, uint32) (string, string, error) {
			return "QEMU HARDDISK", v1.ManagedStorageModelSourceSysfs, nil
		},
	}
	if _, err := inspectManagedStorageLocation("/opaque/configured/root", reader); err == nil {
		t.Fatal("inspectManagedStorageLocation accepted a duplicate mount ID")
	}
}

// TestInspectManagedStorageDirectoryRejectsParentSymlink verifies provenance
// cannot follow a symlink in an otherwise ordinary configured absolute path.
func TestInspectManagedStorageDirectoryRejectsParentSymlink(t *testing.T) {
	root := t.TempDir()
	realParent := filepath.Join(root, "real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatalf("Mkdir(realParent): %v", err)
	}
	target := filepath.Join(realParent, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatalf("Mkdir(target): %v", err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(realParent, alias); err != nil {
		t.Fatalf("Symlink(realParent): %v", err)
	}
	if _, err := inspectManagedStorageDirectory(filepath.Join(alias, "target")); err == nil {
		t.Fatal("inspectManagedStorageDirectory accepted a parent symlink")
	}
	if observation, err := inspectManagedStorageDirectory(target); err != nil || observation.mountID == 0 || observation.inode == 0 {
		t.Fatalf("real directory observation = %#v, error=%v", observation, err)
	}
}

// TestParseManagedMountInfoRejectsAmbiguity verifies malformed device/path fields cannot be converted into apparently trustworthy provenance.
func TestParseManagedMountInfoRejectsAmbiguity(t *testing.T) {
	for _, payload := range []string{
		"",
		"20 1 bad / / rw - ext4 /dev/x rw\n",
		"20 1 8:1 / /bad\\999 rw - ext4 /dev/x rw\n",
		"20 1 8:1 / / rw ext4 /dev/x rw\n",
	} {
		if _, err := parseManagedMountInfo([]byte(payload)); err == nil {
			t.Fatalf("parseManagedMountInfo(%q) error = nil", payload)
		}
	}
}

// TestReadManagedDeviceModelFailsClosedOnMissingBlockSysfs verifies only anonymous major zero can claim a non-block model exemption.
func TestReadManagedDeviceModelFailsClosedOnMissingBlockSysfs(t *testing.T) {
	model, source, err := readManagedDeviceModel(0, ^uint32(0))
	if err != nil || model != v1.ManagedStorageModelNotApplicable || source != v1.ManagedStorageModelSourceNotApplicable {
		t.Fatalf("anonymous device model = %q source=%q error=%v", model, source, err)
	}
	if _, _, err := readManagedDeviceModel(^uint32(0), ^uint32(0)); err == nil {
		t.Fatal("nonzero device without sysfs block identity was accepted as non-block")
	}
}
