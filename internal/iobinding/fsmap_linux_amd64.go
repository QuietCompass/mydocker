//go:build linux && amd64

package iobinding

import (
	"errors"
	"fmt"
	"math"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fsmapRecord and fsmapQuery mirror Linux's fixed-width FS_IOC_GETFSMAP ABI.
// Reserved fields must remain zero even in the high search key.
type fsmapRecord struct {
	Device   uint32
	Flags    uint32
	Physical uint64
	Owner    uint64
	Offset   uint64
	Length   uint64
	Reserved [3]uint64
}

type fsmapQuery struct {
	InputFlags  uint32
	OutputFlags uint32
	Count       uint32
	Entries     uint32
	Reserved    [6]uint64
	Keys        [2]fsmapRecord
	Records     [1]fsmapRecord
}

const fsIOCGetFSMap = 0xc0c0583b // _IOWR('X', 59, struct fsmap_head), 192-byte head.

// verifyExt4SingleDevice borrows the exact original directory, checks its live
// filesystem/device, and rejects external journals without opening a block node.
// Unsupported ioctls and uncertain replies are errors, never single-disk proof.
func verifyExt4SingleDevice(file *os.File, device uint64) error {
	connection, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var inner error
	err = connection.Control(func(fd uintptr) {
		var stat unix.Stat_t
		var fs unix.Statfs_t
		if inner = unix.Fstat(int(fd), &stat); inner != nil {
			return
		}
		if inner = unix.Fstatfs(int(fd), &fs); inner != nil {
			return
		}
		if uint64(stat.Dev) != device || stat.Mode&unix.S_IFMT != unix.S_IFDIR || fs.Type != unix.EXT4_SUPER_MAGIC || fs.Bsize < 1024 || fs.Bsize > 65536 || fs.Bsize&(fs.Bsize-1) != 0 {
			inner = errors.New("I/O filesystem probe lost original ext4 directory")
			return
		}
		inner = probeExt4SingleDevice(device, func(query *fsmapQuery) error {
			result, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, fsIOCGetFSMap, uintptr(unsafe.Pointer(query)))
			if errno != 0 {
				return fmt.Errorf("I/O filesystem device inventory: %w", errno)
			}
			if result != 0 {
				return errors.New("I/O filesystem inventory returned unexpected ioctl result")
			}
			return nil
		})
	})
	return errors.Join(err, inner)
}

// fsmapDevice encodes Linux's 12:20 device identity and confines it to the lower
// signed half. Linux 6.8's ext4 handler comparator subtracts u32 values into int;
// a high data-device encoding could otherwise hide a lower external journal.
func fsmapDevice(device uint64) (uint32, error) {
	major, minor := unix.Major(device), unix.Minor(device)
	if major == 0 || major > 4095 || minor > 1048575 || unix.Mkdev(major, minor) != device {
		return 0, errors.New("I/O filesystem device exceeds supported Linux encoding")
	}
	encoded := (minor & 0xff) | (major << 8) | ((minor &^ 0xff) << 12)
	if encoded > math.MaxInt32 {
		return 0, errors.New("I/O filesystem device exceeds safe ext4 query ordering")
	}
	return encoded, nil
}

// probeExt4SingleDevice bounds returned evidence to two one-record queries,
// not changing extent counts. The first rejects any earlier journal; the second
// starts at the largest byte offset on the data device and rejects any later
// record, including a remaining data extent or an external journal. This does
// not bound kernel work to enumerate filesystem metadata for either query.
// The caller rechecks UUID/inode/mount identity around this read-only operation.
func probeExt4SingleDevice(device uint64, query func(*fsmapQuery) error) error {
	encoded, err := fsmapDevice(device)
	if err != nil || query == nil {
		return errors.Join(err, errors.New("I/O filesystem probe requires supported device and reader"))
	}
	high := fsmapRecord{Device: math.MaxUint32, Physical: math.MaxUint64, Owner: math.MaxUint64, Offset: math.MaxUint64, Length: math.MaxUint64}
	for stage := 0; stage < 2; stage++ {
		request := fsmapQuery{Count: 1, Keys: [2]fsmapRecord{{}, high}}
		if stage == 1 {
			request.Keys[0] = fsmapRecord{Device: encoded, Physical: math.MaxUint64}
		}
		original := request
		if err := query(&request); err != nil {
			return err
		}
		if request.InputFlags != 0 || request.OutputFlags != 1 || request.Count != 1 || request.Entries > 1 || request.Reserved != original.Reserved || request.Keys != original.Keys {
			return errors.New("I/O filesystem inventory returned malformed header")
		}
		if stage == 1 {
			if request.Entries != 0 || request.Records != original.Records {
				return errors.New("I/O filesystem has an external journal or uncertain device inventory")
			}
			continue
		}
		record := request.Records[0]
		if request.Entries != 1 || record.Device != encoded || record.Length == 0 || record.Physical > math.MaxUint64-record.Length || record.Offset != 0 || record.Reserved != ([3]uint64{}) || record.Flags&^uint32(0x30) != 0 {
			return errors.New("I/O filesystem first extent does not prove the original data device")
		}
	}
	return nil
}
