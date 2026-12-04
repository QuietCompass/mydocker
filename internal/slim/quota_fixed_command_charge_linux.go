//go:build mydocker_rootful && linux && amd64

package slim

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"mydocker/internal/storagequota"
	"os"
	"runtime"
	"unsafe"
)

// quotaFixedCharge retains the actual original project GET record while the
// fixed file exists. It is correctness evidence, not release or performance data.
type quotaFixedCharge struct {
	Reservation storagequota.Reservation `json:"reservation"`
	Root        quotaPinIdentity         `json:"root"`
	Raw         [72]byte                 `json:"raw"`
	Bytes       uint64                   `json:"charged_bytes"`
	Inodes      uint64                   `json:"charged_inodes"`
}

// decodeQuotaFixedCharge requires unchanged hard limits, no soft/grace policy,
// the complete kernel ABI and nonzero bytes/inodes after C's fsync and Close.
func decodeQuotaFixedCharge(reservation storagequota.Reservation, identity quotaPinIdentity, raw [72]byte) (quotaFixedCharge, error) {
	if reservation.Validate() != nil || identity.Device != reservation.Epoch.Device || identity.Inode != reservation.Root.Inode || identity.MountID != reservation.Epoch.MountID || identity.UniqueMountID != reservation.Epoch.UniqueMountID || identity.Magic != unix.EXT4_SUPER_MAGIC || identity.Mode&unix.S_IFMT != unix.S_IFDIR {
		return quotaFixedCharge{}, errors.New("fixed charge original filesystem differs")
	}
	var values [8]uint64
	for i := range values {
		values[i] = binary.LittleEndian.Uint64(raw[i*8 : i*8+8])
	}
	if binary.LittleEndian.Uint32(raw[64:68]) != 63 || binary.LittleEndian.Uint32(raw[68:72]) != 0 || values[0] != uint64(reservation.Intent.Policy.AllocatedBytes/storagequota.QuotaBlockBytes) || values[3] != uint64(reservation.Intent.Policy.Inodes) || values[1] != 0 || values[4] != 0 || values[6] != 0 || values[7] != 0 || values[2] < 4096 || values[5] == 0 {
		return quotaFixedCharge{}, errors.New("fixed C lacks original quota limits and actual charge")
	}
	return quotaFixedCharge{reservation, identity, raw, values[2], values[5]}, nil
}

// observeQuotaFixedCharge uses the original Manager before and after a fresh
// descriptor to its exact original filesystem. Every temporary Close precedes
// publication; GET is run only in the explicitly enabled disposable VM.
func observeQuotaFixedCharge(ctx context.Context, manager *storagequota.Manager, reservation storagequota.Reservation) (out quotaFixedCharge, resultErr error) {
	original, err := manager.ObserveOriginal(ctx)
	if err != nil || !original.Matches(reservation) {
		return out, errors.Join(errors.New("fixed quota manager original changed"), err)
	}
	file, err := os.OpenFile(quotaFixedNativeDataRoot, os.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return out, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			out = quotaFixedCharge{}
		}
	}()
	before, err := readQuotaPinIdentity(file)
	if err != nil {
		return out, err
	}
	if before.Device != reservation.Epoch.Device || before.Inode != reservation.Root.Inode || before.MountID != reservation.Epoch.MountID || before.UniqueMountID != reservation.Epoch.UniqueMountID {
		return out, errors.New("fixed quota filesystem descriptor differs")
	}
	if err := unix.Syncfs(int(file.Fd())); err != nil {
		return out, err
	}
	var raw [72]byte
	value, _, errno := unix.Syscall6(unix.SYS_QUOTACTL_FD, file.Fd(), 0x80000702, uintptr(reservation.ProjectID), uintptr(unsafe.Pointer(&raw[0])), 0, 0)
	runtime.KeepAlive(file)
	if errno != 0 || value != 0 {
		return out, fmt.Errorf("fixed original quota GET returned %d/%v", value, errno)
	}
	after, err := readQuotaPinIdentity(file)
	if err != nil || after != before {
		return out, errors.Join(errors.New("fixed quota root changed across GET"), err)
	}
	last, err := manager.ObserveOriginal(ctx)
	if err != nil || last != original {
		return out, errors.Join(errors.New("fixed quota manager changed after GET"), err)
	}
	return decodeQuotaFixedCharge(reservation, before, raw)
}
