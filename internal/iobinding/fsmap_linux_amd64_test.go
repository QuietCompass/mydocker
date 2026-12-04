//go:build linux && amd64

package iobinding

import (
	"context"
	"math"
	"os"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestFSMapABIAndDeviceEncoding checks the Linux UAPI sizes/offsets and the full
// supported minor encoding, including the kernel comparator's unsafe half.
func TestFSMapABIAndDeviceEncoding(t *testing.T) {
	var request fsmapQuery
	if unsafe.Sizeof(fsmapRecord{}) != 64 || unsafe.Offsetof(request.Keys) != 64 || unsafe.Offsetof(request.Records) != 192 || unsafe.Sizeof(request) != 256 || (fsIOCGetFSMap>>16)&0x3fff != 192 {
		t.Fatal("FS_IOC_GETFSMAP ABI changed")
	}
	for _, item := range []struct{ major, minor uint32 }{{8, 1}, {259, 18}, {4095, 524287}} {
		device := unix.Mkdev(item.major, item.minor)
		got, err := fsmapDevice(device)
		if err != nil || uint64(got) != device {
			t.Fatalf("lost Linux dev_t: %d:%d -> %x %v", item.major, item.minor, got, err)
		}
	}
	for _, device := range []uint64{0, unix.Mkdev(0, 1), unix.Mkdev(4096, 1), unix.Mkdev(8, 1048576), unix.Mkdev(259, 524288), math.MaxUint64} {
		calls := 0
		err := probeExt4SingleDevice(device, func(*fsmapQuery) error { calls++; return nil })
		if err == nil || calls != 0 {
			t.Fatalf("unsupported device reached ioctl: %x %d %v", device, calls, err)
		}
	}
}

// TestFSMapRejectsExternalJournalAndIncompleteReplies models earlier/later
// journal devices and corrupted/unsupported ioctl evidence. No block device is
// opened and an extent count is never compared across changing filesystem state.
func TestFSMapRejectsExternalJournalAndIncompleteReplies(t *testing.T) {
	for _, fault := range []string{"none", "earlier_journal", "later_journal", "empty", "zero_length", "overflow", "offset", "record_reserved", "record_flags", "iflags", "oflags", "count", "entries", "reserved", "keys", "first_error", "tail_error", "tail_residue", "tail_header"} {
		t.Run(fault, func(t *testing.T) {
			device := unix.Mkdev(8, 17)
			encoded, _ := fsmapDevice(device)
			calls := 0
			err := probeExt4SingleDevice(device, func(request *fsmapQuery) error {
				calls++
				if request.Count != 1 || request.Entries != 0 || request.InputFlags != 0 || request.OutputFlags != 0 || request.Reserved != ([6]uint64{}) || request.Keys[1].Device != math.MaxUint32 || request.Keys[1].Reserved != ([3]uint64{}) {
					t.Fatal("query is unbounded or contains invalid reserved fields")
				}
				if calls == 2 {
					if request.Keys[0] != (fsmapRecord{Device: encoded, Physical: math.MaxUint64}) {
						t.Fatal("tail query could rescan data or omit higher devices")
					}
					request.OutputFlags = 1
					switch fault {
					case "later_journal":
						request.Entries = 1
						request.Records[0] = fsmapRecord{Device: encoded + 1, Length: 8192}
					case "tail_error":
						return unix.EIO
					case "tail_residue":
						request.Records[0].Device = encoded
					case "tail_header":
						request.Count++
					}
					return nil
				}
				if request.Keys[0] != (fsmapRecord{}) {
					t.Fatal("first query omitted earlier devices")
				}
				request.OutputFlags, request.Entries = 1, 1
				request.Records[0] = fsmapRecord{Device: encoded, Length: 4096, Flags: 0x10}
				switch fault {
				case "earlier_journal":
					request.Records[0].Device--
				case "empty":
					request.Entries = 0
				case "zero_length":
					request.Records[0].Length = 0
				case "overflow":
					request.Records[0].Physical = math.MaxUint64
				case "offset":
					request.Records[0].Offset = 1
				case "record_reserved":
					request.Records[0].Reserved[0] = 1
				case "record_flags":
					request.Records[0].Flags = 1 << 31
				case "iflags":
					request.InputFlags = 1
				case "oflags":
					request.OutputFlags = 0
				case "count":
					request.Count = 0
				case "entries":
					request.Entries = 2
				case "reserved":
					request.Reserved[5] = 1
				case "keys":
					request.Keys[1].Device--
				case "first_error":
					return unix.ENOTTY
				}
				return nil
			})
			if fault == "none" {
				if err != nil || calls != 2 {
					t.Fatalf("single device rejected: %d %v", calls, err)
				}
			} else if err == nil {
				t.Fatal("incomplete device inventory accepted")
			}
			if calls > 2 {
				t.Fatal("query bound exceeded")
			}
		})
	}
}

// TestFSMapHighMinorComparatorCannotHideJournal retains the independent peer's
// exact counterexample: Linux 6.8 orders high data before a lower journal while
// its query filters compare unsigned. Such data IDs must fail before querying.
func TestFSMapHighMinorComparatorCannotHideJournal(t *testing.T) {
	data := uint32(unix.Mkdev(259, 524288))
	journal := uint32(unix.Mkdev(8, 1))
	if data <= journal || int32(data-journal) >= 0 {
		t.Fatal("counterexample no longer models ext4's subtracting comparator")
	}
	err := probeExt4SingleDevice(unix.Mkdev(259, 524288), func(request *fsmapQuery) error {
		t.Error("unsafe data encoding reached misleading kernel observations")
		request.OutputFlags = 1
		if request.Keys[0].Device == 0 {
			request.Entries = 1
			request.Records[0] = fsmapRecord{Device: data, Length: 4096}
		}
		return nil
	})
	if err == nil {
		t.Fatal("external journal omitted by comparator overflow")
	}
}

// TestBindingRequiresFilesystemWideDAXNever rejects default/inode/always policy,
// aliases and duplicates before resolving a disk. A normal directory's flags
// cannot establish that all current and future files bypass DAX.
func TestBindingRequiresFilesystemWideDAXNever(t *testing.T) {
	for _, options := range []string{"rw", "rw,dax", "rw,dax=inode", "rw,dax=always", "rw,dax=never,dax=never", "rw,dax=never,dax=always", "rw,dax=invalid", "rw,dax=never"} {
		t.Run(options, func(t *testing.T) {
			f := newBindingFixture(t)
			f.mounts = strings.ReplaceAll(f.mounts, "rw,dax=never", options)
			lease, err := capture(context.Background(), f.sources, f.reader)
			if options == "rw,dax=never" {
				if err != nil {
					t.Fatal(err)
				}
				if err := lease.Close(); err != nil {
					t.Fatal(err)
				}
			} else if err == nil || lease != nil {
				t.Fatal("DAX bypass admitted")
			}
		})
	}
}

// TestFilesystemProbeRefusesClosedDescriptor proves the borrowed-FD wrapper
// does not reopen a pathname or fall back to guessed single-device evidence.
func TestFilesystemProbeRefusesClosedDescriptor(t *testing.T) {
	file, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := verifyExt4SingleDevice(file, unix.Mkdev(8, 1)); err == nil {
		t.Fatalf("closed original was not rejected: %v", err)
	}
}
