//go:build linux && amd64

package shim

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
	"mydocker/internal/ownership"
)

// TestExecutorDNSOverlayOriginals covers the fixed root-owned 0644 image file
// on a per-layer st_dev and tests both mount IDs independently of that device.
func TestExecutorDNSOverlayOriginals(t *testing.T) {
	root := iobinding.ObjectIdentity{Device: 25, Inode: 100, MountID: 91, UniqueMountID: 501, Mode: unix.S_IFDIR | 0755}
	dir := root
	dir.Inode++
	file := root
	file.Mode = unix.S_IFREG | 0644
	file.Device++
	if !executorDNSBareObject(dir, root, unix.S_IFDIR) || !executorDNSBareObject(file, root, unix.S_IFREG) {
		t.Fatal("fixed overlay objects rejected")
	}
	local := file
	local.Device = root.Device
	local.Inode++
	if !executorDNSBareObject(local, root, unix.S_IFREG) {
		t.Fatal("single-device overlay file rejected")
	}
	if executorDNSBareObject(root, root, unix.S_IFDIR) {
		t.Fatal("same root inode was accepted as a child")
	}
	dir.Device++
	if executorDNSBareObject(dir, root, unix.S_IFDIR) {
		t.Fatal("directory from another device accepted")
	}
	for _, change := range []string{"mount", "unique", "none", "uid", "gid", "type", "writable"} {
		t.Run(change, func(t *testing.T) {
			bad := file
			switch change {
			case "mount":
				bad.MountID++
			case "unique":
				bad.UniqueMountID++
			case "none":
				bad.Device = 0
			case "uid":
				bad.UID++
			case "gid":
				bad.GID++
			case "type":
				bad.Mode = unix.S_IFLNK | 0777
			case "writable":
				bad.Mode |= 0020
			}
			if executorDNSBareObject(bad, root, unix.S_IFREG) {
				t.Fatal("unexpected overlay file identity accepted")
			}
		})
	}
}

// TestExecutorDNSNamespaceAlias checks that the bind source must be the same
// exclusive ext4 file on the verified namespace-local directory's mount.
func TestExecutorDNSNamespaceAlias(t *testing.T) {
	orig := ownership.IOObjectIdentity{Device: 257, Inode: 100, Mode: unix.S_IFDIR | 0700, MountID: 21, UniqueMountID: 421}
	dir := orig
	dir.MountID++
	dir.UniqueMountID++
	join := ownership.IORuntimeJoin{Original: orig, HostAlias: dir, FilesystemUUID: strings.Repeat("a", 32), Generation: 63}
	src := orig
	src.Inode++
	src.Mode = unix.S_IFREG | 0600
	dns := ownership.IODNSOrigin{RuntimeDirectory: orig, Source: src, Generation: 19}
	named := src
	named.MountID = dir.MountID
	named.UniqueMountID = dir.UniqueMountID
	if err := verifyExecutorDNSAlias(join, dns, named, 19); err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"source-dir", "inode", "device", "mount", "unique", "mode", "uid", "generation"} {
		t.Run(change, func(t *testing.T) {
			d, b, g := dns, named, uint32(19)
			switch change {
			case "source-dir":
				d.RuntimeDirectory.Inode++
			case "inode":
				b.Inode++
			case "device":
				b.Device++
			case "mount":
				b.MountID++
			case "unique":
				b.UniqueMountID++
			case "mode":
				b.Mode |= 0020
			case "uid":
				b.UID++
			case "generation":
				g++
			}
			if verifyExecutorDNSAlias(join, d, b, g) == nil {
				t.Fatal("changed DNS original accepted")
			}
		})
	}
}

// TestExecutorDNSRequestWorkspaceAndIO covers the immutable commands presented
// to PID1 after pivot. Validation must reject an incomplete view or binding
// before opening the fixed image file or creating the generated DNS inode.
func TestExecutorDNSRequestWorkspaceAndIO(t *testing.T) {
	view := testRootfsViewRequest(t)
	_, attached := testWorkspaceRootfsRequest(t, true)
	_, noView := testWorkspaceRootfsRequest(t, false)
	policy := strings.Repeat("c", 64)
	plainIO, err := BindRootfsIO(view, policy)
	if err != nil {
		t.Fatal(err)
	}
	attachedIO, err := BindRootfsIO(attached, policy)
	if err != nil {
		t.Fatal(err)
	}
	for name, request := range map[string]RootfsRequest{"view": view, "workspace": attached, "view-with-io": plainIO, "workspace-with-io": attachedIO} {
		t.Run(name, func(t *testing.T) {
			if err := validateExecutorDNSRequest(request); err != nil {
				t.Fatal(err)
			}
		})
	}
	if validateExecutorDNSRequest(noView) == nil || validateExecutorDNSRequest(testRootfsRequest()) == nil {
		t.Fatal("DNS accepted a request without the required private view")
	}
	for name, edit := range map[string]func(*RootfsRequest){
		"legacy-version":  func(r *RootfsRequest) { r.SchemaVersion = 1 },
		"unknown-version": func(r *RootfsRequest) { r.SchemaVersion = 5 },
		"view":            func(r *RootfsRequest) { r.RootfsView = nil },
		"view-digest":     func(r *RootfsRequest) { r.RootfsViewSHA256 = strings.Repeat("d", 64) },
		"lease":           func(r *RootfsRequest) { r.Workspace = nil },
		"lease-digest":    func(r *RootfsRequest) { r.WorkspaceBindingSHA256 = strings.Repeat("d", 64) },
		"bundle":          func(r *RootfsRequest) { r.BundleEvidenceSHA256 = "" },
		"io-policy":       func(r *RootfsRequest) { r.IOPolicySHA256 = "" },
		"dns":             func(r *RootfsRequest) { r.DNS = []string{"invalid"} },
		"namespace":       func(r *RootfsRequest) { r.MountNamespaceInode = 0 },
	} {
		t.Run("reject-"+name, func(t *testing.T) {
			r := attachedIO.Clone()
			edit(&r)
			if validateExecutorDNSRequest(r) == nil {
				t.Fatal("invalid original request accepted")
			}
		})
	}
}
