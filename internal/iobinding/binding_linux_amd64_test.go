//go:build linux && amd64

package iobinding

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/storagequota"
)

// bindingFixture supplies real harmless directory descriptors with injected
// ext4/mount/sysfs observations; no privileged host operation is performed.
type bindingFixture struct {
	sources     []Source
	reader      hostReader
	directories map[uint64]storagequota.DirectoryObservation
	disks       map[cgroupv2.IODevice]Disk
	boot        string
	namespace   NamespaceIdentity
	mounts      string
}

// newBindingFixture creates two independent sources on separate injected disks
// and a third partition on the first disk to exercise whole-disk deduplication.
func newBindingFixture(t *testing.T) *bindingFixture {
	t.Helper()
	f := &bindingFixture{directories: map[uint64]storagequota.DirectoryObservation{}, disks: map[cgroupv2.IODevice]Disk{}, boot: "12345678-1234-1234-1234-123456789abc", namespace: NamespaceIdentity{Device: 4, Inode: 42}}
	for i, dev := range []cgroupv2.IODevice{{Major: 8, Minor: 1}, {Major: 8, Minor: 17}, {Major: 8, Minor: 2}} {
		file, err := os.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		var stat unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
			t.Fatal(err)
		}
		f.sources = append(f.sources, Source{ID: fmt.Sprintf("source-%d", i), File: file})
		f.directories[stat.Ino] = storagequota.DirectoryObservation{FilesystemUUID: fmt.Sprintf("%032x", i+1), Inode: stat.Ino, Generation: uint32(i), Device: unix.Mkdev(dev.Major, dev.Minor), MountID: uint64(20 + i), UID: 0, GID: 0, Mode: unix.S_IFDIR | 0700}
		whole := cgroupv2.IODevice{Major: 8, Minor: 0}
		seq := uint64(3)
		node := "sda"
		if i == 1 {
			whole.Minor = 16
			seq = 4
			node = "sdb"
		}
		f.disks[dev] = Disk{Device: whole, DiskSequence: seq, SysfsDevice: 5, SysfsInode: seq + 100, SysfsPath: "/sys/devices/pci0000:00/block/" + node}
		f.mounts += fmt.Sprintf("%d 1 %s / /managed-%d rw - ext4 /dev/test%d rw,dax=never\n", 20+i, dev.String(), i, i)
	}
	f.reader = hostReader{
		epoch:     func() (string, NamespaceIdentity, error) { return f.boot, f.namespace, nil },
		mountinfo: func() ([]byte, error) { return []byte(f.mounts), nil },
		directory: func(file *os.File) (storagequota.DirectoryObservation, uint64, error) {
			var stat unix.Stat_t
			if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
				return storagequota.DirectoryObservation{}, 0, err
			}
			d, ok := f.directories[stat.Ino]
			if !ok {
				return d, 0, errors.New("unknown duplicate")
			}
			return d, d.MountID + 1<<32, nil
		},
		disk: func(device cgroupv2.IODevice) (Disk, error) {
			d, ok := f.disks[device]
			if !ok {
				return d, errors.New("unknown device")
			}
			return d, nil
		},
	}
	return f
}

// validTestLimits applies a finite read-byte bound and explicit unlimited values
// on the remaining axes, matching the cgroup controller's complete-row contract.
func validTestLimits() cgroupv2.IOLimits {
	return cgroupv2.IOLimits{ReadBytesPerSecond: cgroupv2.ScalarLimit{Value: 4096}, WriteBytesPerSecond: cgroupv2.ScalarLimit{Unlimited: true}, ReadIOPS: cgroupv2.ScalarLimit{Unlimited: true}, WriteIOPS: cgroupv2.ScalarLimit{Unlimited: true}}
}

// TestCaptureRetainsOriginalsAndMapsAllDisks proves the observer survives caller
// Close, deduplicates partitions, copies inventories and owns only duplicate FDs.
func TestCaptureRetainsOriginalsAndMapsAllDisks(t *testing.T) {
	f := newBindingFixture(t)
	lease, err := capture(context.Background(), []Source{f.sources[2], f.sources[1], f.sources[0]}, f.reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Close() })
	if err := f.sources[0].File.Close(); err != nil {
		t.Fatal(err)
	}
	got := lease.Inventory()
	got.Sources[0].Disk.DiskSequence++
	rows, err := lease.Plan(context.Background(), validTestLimits())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Device != (cgroupv2.IODevice{Major: 8, Minor: 0}) || rows[1].Device.Minor != 16 {
		t.Fatalf("whole disk inventory: %+v", rows)
	}
	if lease.Inventory().Sources[0].Disk.DiskSequence == got.Sources[0].Disk.DiskSequence {
		t.Fatal("inventory aliased")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if err := lease.Verify(context.Background()); err == nil {
		t.Fatal("closed lease verified")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(f.sources[1].File.Fd()), &stat); err != nil {
		t.Fatal("caller descriptor closed:", err)
	}
}

// TestCaptureRejectsChangedCompleteInventory injects changes precisely between
// full rounds, including unrelated later sources, without timing-dependent races.
func TestCaptureRejectsChangedCompleteInventory(t *testing.T) {
	for _, kind := range []string{"boot", "namespace", "mount", "inode-generation", "uuid", "diskseq", "sysfs-inode", "missing-source", "reader-error", "context"} {
		t.Run(kind, func(t *testing.T) {
			f := newBindingFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			original := f.reader.mountinfo
			calls := 0
			f.reader.mountinfo = func() ([]byte, error) {
				calls++
				if calls == 2 {
					switch kind {
					case "boot":
						f.boot = "22345678-1234-1234-1234-123456789abc"
					case "namespace":
						f.namespace.Inode++
					case "mount":
						f.mounts = strings.Replace(f.mounts, "/managed-2 rw", "/managed-2 ro", 1)
					case "inode-generation", "uuid":
						for key, d := range f.directories {
							if d.MountID == 22 {
								if kind == "uuid" {
									d.FilesystemUUID = strings.Repeat("f", 32)
								} else {
									d.Generation++
								}
								f.directories[key] = d
							}
						}
					case "diskseq", "sysfs-inode":
						key := cgroupv2.IODevice{Major: 8, Minor: 17}
						d := f.disks[key]
						if kind == "diskseq" {
							d.DiskSequence++
						} else {
							d.SysfsInode++
						}
						f.disks[key] = d
					case "missing-source":
						f.mounts = strings.Join(strings.Split(f.mounts, "\n")[:2], "\n") + "\n"
					case "reader-error":
						return nil, errors.New("injected read failure")
					case "context":
						cancel()
					}
				}
				return original()
			}
			lease, err := capture(ctx, f.sources, f.reader)
			if err == nil {
				lease.Close()
				t.Fatal("drifting full inventory accepted")
			}
			for _, source := range f.sources {
				var s unix.Stat_t
				if err := unix.Fstat(int(source.File.Fd()), &s); err != nil {
					t.Fatal("failure closed caller descriptor")
				}
			}
		})
	}
}

// TestVerifyRejectsReusedDeviceAndMount checks unchanged major/minor does not
// hide changed disk generation, filesystem generation or unique mount identity.
func TestVerifyRejectsReusedDeviceAndMount(t *testing.T) {
	for _, kind := range []string{"diskseq", "mount", "generation", "unique", "virtual", "disagreement"} {
		t.Run(kind, func(t *testing.T) {
			f := newBindingFixture(t)
			lease, err := capture(context.Background(), f.sources, f.reader)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			switch kind {
			case "diskseq", "virtual", "disagreement":
				key := cgroupv2.IODevice{Major: 8, Minor: 1}
				d := f.disks[key]
				if kind == "virtual" {
					d.SysfsPath = "/sys/devices/virtual/block/dm-0"
				} else {
					d.DiskSequence++
				}
				f.disks[key] = d
			case "mount":
				f.mounts = strings.Replace(f.mounts, " rw -", " ro -", 1)
			case "generation":
				for key, d := range f.directories {
					d.Generation++
					f.directories[key] = d
					break
				}
			case "unique":
				original := lease.reader.directory
				lease.reader.directory = func(file *os.File) (storagequota.DirectoryObservation, uint64, error) {
					d, u, e := original(file)
					return d, u + 1, e
				}
			}
			if _, err := lease.Plan(context.Background(), validTestLimits()); err == nil {
				t.Fatal("changed identity yielded plan")
			}
		})
	}
}

// TestCaptureValidationBeforeObservation verifies malformed source keys, nil or
// closed descriptors and invalid policy never acquire apparent binding authority.
func TestCaptureValidationBeforeObservation(t *testing.T) {
	f := newBindingFixture(t)
	for _, sources := range [][]Source{nil, {{ID: "../root", File: f.sources[0].File}}, {{ID: "nil"}}, {f.sources[0], f.sources[0]}} {
		if lease, err := capture(context.Background(), sources, f.reader); err == nil {
			lease.Close()
			t.Fatal("invalid source accepted")
		}
	}
	lease, err := capture(context.Background(), f.sources, f.reader)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if _, err := lease.Plan(context.Background(), cgroupv2.IOLimits{}); err == nil {
		t.Fatal("invalid zero policy accepted")
	}
	if err := lease.Verify(nil); err == nil {
		t.Fatal("nil context accepted")
	}
	if err := f.sources[0].File.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := capture(context.Background(), f.sources, f.reader); err == nil {
		other.Close()
		t.Fatal("closed original accepted")
	}
}

// TestLeaseCloseSerializesObservers exercises concurrent read/close without
// reusing a stale descriptor; either pre-close success or explicit closed is valid.
func TestLeaseCloseSerializesObservers(t *testing.T) {
	f := newBindingFixture(t)
	lease, err := capture(context.Background(), f.sources, f.reader)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for i := 0; i < 12; i++ {
		group.Add(1)
		go func() { defer group.Done(); _ = lease.Verify(context.Background()); _ = lease.Inventory() }()
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	group.Wait()
	if err := lease.Verify(context.Background()); err == nil {
		t.Fatal("closed observer became live")
	}
}

// TestMountInventoryRejectsAmbiguity verifies complete mountinfo validation,
// including duplicate unrelated IDs and missing final newline evidence.
func TestMountInventoryRejectsAmbiguity(t *testing.T) {
	valid := "20 1 8:1 / /data rw - ext4 /dev/sda1 rw\n"
	if got, err := parseMounts([]byte(valid)); err != nil || len(got) != 1 {
		t.Fatalf("valid inventory: %v %v", got, err)
	}
	for _, raw := range []string{"", strings.TrimSuffix(valid, "\n"), valid + valid, strings.Replace(valid, "20 ", "020 ", 1), strings.Replace(valid, "8:1", "4096:0", 1), strings.Replace(valid, " - ", " - - ", 1), strings.Replace(valid, "/data", "\x00", 1), strings.Replace(valid, "20 1", "20  1", 1)} {
		if _, err := parseMounts([]byte(raw)); err == nil {
			t.Fatalf("ambiguous mountinfo accepted: %q", raw)
		}
	}
}
