package isolation

import (
	"os"
	"strings"
	"testing"

	"mydocker/internal/rootfsview"
)

// TestHostMountInventoryNamespaceRoot retains the original R3 nsfs label without
// turning it into a path; unrelated namespace syntax never relaxes final roots.
func TestHostMountInventoryNamespaceRoot(t *testing.T) {
	raw, err := os.ReadFile("testdata/io-mountinfo-r3/failure-host-mountinfo.raw")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := ParseHostMountInventory(raw)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if row.Mount.MountID == 327 {
			found = true
			if row.Mount.Root != "mnt:[4026532353]" || row.Mount.Filesystem != "nsfs" {
				t.Fatal(row)
			}
		}
	}
	if !found {
		t.Fatal("original pin omitted")
	}
	line := "327 132 0:4 mnt:[4026532353] /pin rw,nosuid,nodev,noexec - nsfs nsfs rw\n"
	if _, err := ParseMountInventory([]byte(line)); err == nil {
		t.Fatal("namespace label admitted into strict final view")
	}
	for name, bad := range map[string]string{
		"zero": strings.Replace(line, "4026532353", "0", 1), "leading zero": strings.Replace(line, "4026532353", "04026532353", 1),
		"overflow": strings.Replace(line, "4026532353", "4294967296", 1), "negative": strings.Replace(line, "4026532353", "-1", 1),
		"suffix": strings.Replace(line, "]", "]/x", 1), "namespace type": strings.Replace(line, "mnt:", "unknown:", 1),
		"filesystem": strings.Replace(line, "- nsfs nsfs", "- ext4 nsfs", 1), "source": strings.Replace(line, "- nsfs nsfs", "- nsfs other", 1),
		"device": strings.Replace(line, "0:4", "8:4", 1), "target": strings.Replace(line, "/pin", "/a/../pin", 1),
		"escape": strings.Replace(line, "mnt:[", "mnt:\\q[", 1), "duplicate": line + line,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseHostMountInventory([]byte(bad)); err == nil {
				t.Fatal("malformed nsfs root accepted")
			}
		})
	}
}

// TestIOMountInventoryDeletedDNS permits only the exact original DNS bind row
// while preserving kernel bytes; ordinary final inventories remain unchanged.
func TestIOMountInventoryDeletedDNS(t *testing.T) {
	raw, err := os.ReadFile("testdata/io-mountinfo-r3/failure-init-mountinfo.raw")
	if err != nil {
		t.Fatal(err)
	}
	dns := RootfsViewObjectIdentity{MountID: 329, DeviceMajor: 253, DeviceMinor: 32, Inode: 38, Mode: 0o100600, FilesystemMagic: 0xef53}
	rows, err := ParseIOMountInventory(raw, dns)
	if err != nil || len(rows) != 6 {
		t.Fatal(len(rows), err)
	}
	found := false
	for _, row := range rows {
		if row.Mount.Target == "/etc/resolv.conf" {
			found = true
			if !strings.HasSuffix(row.Mount.Root, ".mydocker-resolv.conf.mount-source//deleted") {
				t.Fatal(row)
			}
		}
	}
	if !found {
		t.Fatal("DNS omitted")
	}
	if _, err := ParseMountInventory(raw); err == nil {
		t.Fatal("generic final parser weakened")
	}
	text := string(raw)
	for name, bad := range map[string]string{
		"wrong mount": strings.Replace(text, "329 328", "999 328", 1), "wrong device": strings.Replace(text, "329 328 253:32", "329 328 253:33", 1),
		"wrong filesystem": strings.Replace(text, "- ext4 /dev/vdc rw,dax=never", "- xfs /dev/vdc rw,dax=never", 1),
		"wrong target":     strings.Replace(text, " /etc/resolv.conf ", " /etc/other ", 1), "wrong leaf": strings.Replace(text, ".mydocker-resolv.conf.mount-source", "unrelated", 1),
		"traversal": strings.Replace(text, "/r/owners/", "/r/../owners/", 1), "repeated slash": strings.Replace(text, "/r/owners/", "/r//owners/", 1),
		"extra suffix": strings.Replace(text, "//deleted", "//deleted/extra", 1), "wrong marker": strings.Replace(text, "//deleted", "//removed", 1),
		"duplicate target": text + "999 328 0:55 / /etc/resolv.conf ro - tmpfs tmpfs ro\n",
		"nsfs final":       text + "777 328 0:4 mnt:[4026532353] /pin rw - nsfs nsfs rw\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseIOMountInventory([]byte(bad), dns); err == nil {
				t.Fatal("unbound deleted root accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*RootfsViewObjectIdentity){"missing": func(d *RootfsViewObjectIdentity) { *d = RootfsViewObjectIdentity{} }, "not regular": func(d *RootfsViewObjectIdentity) { d.Mode = 0o40700 }, "foreign uid": func(d *RootfsViewObjectIdentity) { d.UID = 1 }, "foreign fs": func(d *RootfsViewObjectIdentity) { d.FilesystemMagic = 0x1021994 }} {
		t.Run(name, func(t *testing.T) {
			changed := dns
			mutate(&changed)
			if _, err := ParseIOMountInventory(raw, changed); err == nil {
				t.Fatal("missing original target accepted")
			}
		})
	}
}

// TestExecutorDevptsWithOriginalDNS replays the R3 native resolver and device
// rows. External PID1's scoped observer must recognize only its authenticated
// resolver, preserve the device topology, and keep other final-view roots strict.
func TestExecutorDevptsWithOriginalDNS(t *testing.T) {
	raw, err := os.ReadFile("testdata/io-mountinfo-r3/failure-init-mountinfo.raw")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	if err != nil {
		t.Fatal(err)
	}
	dev := RootfsViewObjectIdentity{MountID: 140, DeviceMinor: 49}
	pts := RootfsViewObjectIdentity{MountID: 141, DeviceMinor: 50}
	dns := RootfsViewObjectIdentity{MountID: 329, DeviceMajor: 253, DeviceMinor: 32, Inode: 38, Mode: 0o100600, FilesystemMagic: 0xef53}
	rule, err := managedDNSRoot(dns)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inspectPrivateDevptsMounts(raw, dev, pts, plan); err == nil {
		t.Fatal("generic observation accepted an unbound deleted root")
	}
	text := string(raw)
	for _, payload := range []string{text, strings.Replace(text, "ro,nosuid,nodev,noexec,relatime", "ro,nosuid,nodev,noexec,noatime", 1)} {
		mount, err := inspectPrivateDevptsInventory([]byte(payload), dev, pts, plan, rule)
		if err != nil || mount.MountID != pts.MountID || mount.ParentMountID != dev.MountID || mount.Target != "/dev/pts" {
			t.Fatal(mount, err)
		}
	}
	for name, bad := range map[string]string{
		"different mount":         strings.Replace(text, "329 328", "999 328", 1),
		"different device":        strings.Replace(text, "329 328 253:32", "329 328 253:33", 1),
		"different leaf":          strings.Replace(text, ".mydocker-resolv.conf.mount-source", "renamed", 1),
		"different target":        strings.Replace(text, " /etc/resolv.conf ", " /etc/other ", 1),
		"linked source":           strings.Replace(text, "//deleted", "", 1),
		"lost restriction":        strings.Replace(text, "ro,nosuid,nodev,noexec", "ro,nosuid,nodev", 1),
		"conflicting options":     strings.Replace(text, "ro,nosuid,nodev,noexec", "rw,ro,nosuid,nodev,noexec", 1),
		"shared resolver":         strings.Replace(text, "noexec,relatime - ext4", "noexec,relatime shared:1 - ext4", 1),
		"second resolver":         text + "999 328 0:55 / /etc/resolv.conf ro - tmpfs tmpfs ro\n",
		"extra device":            text + "999 140 0:55 / /dev/extra ro - tmpfs tmpfs ro\n",
		"foreign namespace label": text + "999 328 0:4 mnt:[4026532353] /pin rw - nsfs nsfs rw\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := inspectPrivateDevptsInventory([]byte(bad), dev, pts, plan, rule); err == nil {
				t.Fatal("changed inventory accepted")
			}
		})
	}
	malformed := strings.Replace(text, "//deleted", "//"+strings.Repeat("z", 250)+"/end", 1)
	_, err = inspectPrivateDevptsInventory([]byte(malformed), dev, pts, plan, rule)
	if err == nil || !strings.Contains(err.Error(), `ID "329" root`) || !strings.Contains(err.Error(), `target "/etc/resolv.conf"`) || strings.Contains(err.Error(), "/end") {
		t.Fatalf("missing or unbounded private diagnostic: %v", err)
	}
}
