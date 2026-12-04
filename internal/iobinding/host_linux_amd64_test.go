//go:build linux && amd64

package iobinding

import (
	"os"
	"strings"
	"testing"

	"mydocker/internal/cgroupv2"
)

// TestDiskPartitionResolutionRequiresWholeDisk exercises sysfs semantics with
// no real device access: partitions resolve to their parent, never to a guessed
// major/minor arithmetic offset, and all opened nodes are closed exactly once.
func TestDiskPartitionResolutionRequiresWholeDisk(t *testing.T) {
	for _, kind := range []string{"partition", "whole", "partition_permission", "malformed_partition", "nested_partition", "wrong_source", "bad_diskseq", "identity_error", "close_error"} {
		t.Run(kind, func(t *testing.T) {
			whole := "/sys/devices/pci0000:00/block/nvme0n1"
			path := whole + "/nvme0n1p1"
			device := cgroupv2.IODevice{Major: 259, Minor: 18}
			attributes := map[string]map[string]string{whole: {"dev": "259:12\n", "diskseq": "34\n"}, path: {"dev": "259:18\n", "partition": "1\n"}}
			if kind == "whole" {
				path = whole
				device.Minor = 12
			}
			if kind == "malformed_partition" {
				attributes[path]["partition"] = "01\n"
			}
			if kind == "nested_partition" {
				attributes[whole]["partition"] = "1\n"
			}
			if kind == "wrong_source" {
				attributes[path]["dev"] = "259:19\n"
			}
			if kind == "bad_diskseq" {
				attributes[whole]["diskseq"] = "0\n"
			}
			opened, closed := 0, 0
			open := func(name string) (diskNode, error) {
				values, ok := attributes[name]
				if !ok {
					return diskNode{}, os.ErrNotExist
				}
				opened++
				return diskNode{read: func(key string, _ int64) ([]byte, error) {
					if kind == "partition_permission" && key == "partition" {
						return nil, os.ErrPermission
					}
					v, ok := values[key]
					if !ok {
						return nil, os.ErrNotExist
					}
					return []byte(v), nil
				}, identity: func() (uint64, uint64, error) {
					if kind == "identity_error" {
						return 0, 0, os.ErrPermission
					}
					return 7, 101, nil
				}, close: func() error {
					closed++
					if kind == "close_error" {
						return os.ErrInvalid
					}
					return nil
				}}, nil
			}
			got, err := inspectDiskPath(path, device, open)
			if kind == "partition" || kind == "whole" {
				if err != nil || got.Device != (cgroupv2.IODevice{Major: 259, Minor: 12}) || got.DiskSequence != 34 || got.SysfsPath != whole {
					t.Fatalf("whole disk resolution: %+v %v", got, err)
				}
			} else if err == nil {
				t.Fatalf("unsafe sysfs accepted: %+v", got)
			}
			if opened != closed {
				t.Fatalf("node leak: %d opened/%d closed", opened, closed)
			}
		})
	}
}

// TestDiskResolutionBracketsLinksAndGeneration rejects link replacements,
// same-number reattachments and software stacks without opening device nodes.
func TestDiskResolutionBracketsLinksAndGeneration(t *testing.T) {
	for _, kind := range []string{"stable", "virtual", "changed_link", "changed_sequence", "changed_inode", "read_error"} {
		t.Run(kind, func(t *testing.T) {
			links, reads := 0, 0
			path := "/sys/devices/pci0000:00/block/sda"
			resolve := func(link string) (string, error) {
				if link != "/sys/dev/block/8:1" {
					t.Fatal("unexpected lookup", link)
				}
				links++
				if kind == "virtual" {
					return "/sys/devices/virtual/block/loop0", nil
				}
				if kind == "changed_link" && links == 2 {
					return path + "changed", nil
				}
				return path, nil
			}
			inspect := func(actual string, device cgroupv2.IODevice) (Disk, error) {
				reads++
				if actual != path || device.Minor != 1 {
					t.Fatal("wrong source")
				}
				d := Disk{Device: cgroupv2.IODevice{Major: 8, Minor: 0}, DiskSequence: 3, SysfsDevice: 6, SysfsInode: 50, SysfsPath: path}
				if reads == 2 {
					switch kind {
					case "changed_sequence":
						d.DiskSequence++
					case "changed_inode":
						d.SysfsInode++
					case "read_error":
						return Disk{}, os.ErrPermission
					}
				}
				return d, nil
			}
			_, err := resolveDisk(cgroupv2.IODevice{Major: 8, Minor: 1}, resolve, inspect)
			if kind == "stable" {
				if err != nil || links != 2 || reads != 2 {
					t.Fatalf("stable failed: %v %d %d", err, links, reads)
				}
			} else if err == nil {
				t.Fatal("replacement accepted")
			}
			if kind == "virtual" && reads != 0 {
				t.Fatal("software stack inspected as physical")
			}
		})
	}
}

// TestReadBoundedPreservesCompleteEvidence verifies oversize/symlink refusal
// using ordinary temporary files and validates canonical boot/filesystem UUIDs.
func TestReadBoundedPreservesCompleteEvidence(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/facts"
	if err := os.WriteFile(path, []byte("1234"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readBounded(path, 4); err != nil || string(got) != "1234" {
		t.Fatalf("complete: %q %v", got, err)
	}
	if _, err := readBounded(path, 3); err == nil {
		t.Fatal("oversize accepted")
	}
	if err := os.Symlink(path, dir+"/link"); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(dir+"/link", 4); err == nil {
		t.Fatal("symlink followed")
	}
	for _, value := range []string{"", strings.Repeat("0", 32), strings.Repeat("G", 32), strings.Repeat("A", 32), "12345678123412341234123456789ab"} {
		if canonicalHexUUID(value) {
			t.Fatal("invalid UUID", value)
		}
	}
	if !canonicalUUID("12345678-1234-1234-1234-123456789abc") || canonicalUUID("00000000-0000-0000-0000-000000000000") {
		t.Fatal("canonical UUID boundary")
	}
	if _, err := openSysfsDirectory(dir); err == nil || !strings.Contains(err.Error(), "not sysfs") {
		t.Fatalf("ordinary directory supplied kernel facts: %v", err)
	}
}
