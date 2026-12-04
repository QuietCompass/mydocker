//go:build mydocker_rootful && linux && amd64

package slim

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"mydocker/internal/storagequota"
	"strings"
	"testing"
)

// TestQuotaFixedChargeRequiresOriginalLimits exercises only byte decoding and
// rejects foreign filesystems, incomplete ABI and zero or altered quota charges.
func TestQuotaFixedChargeRequiresOriginalLimits(t *testing.T) {
	f := newQuotaPinFixture(t)
	reservation := storagequota.Reservation{SchemaVersion: 3, Intent: f.intent.Quota, ProjectID: 8192, Config: storagequota.ManagerConfig{ManagerID: strings.Repeat("ab", 32), FirstProjectID: 8192, LastProjectID: 8207}, Root: storagequota.FilesystemRootIdentity{FilesystemUUID: strings.Repeat("ab", 16), Inode: 2}}
	reservation.Epoch.BootID = f.intent.Init.BootID
	reservation.Epoch.Device = 77
	reservation.Epoch.MountID = 5
	reservation.Epoch.UniqueMountID = 500
	for _, fault := range []string{"success", "device", "mount", "unique", "inode", "fs", "mask", "padding", "limit", "soft", "bytes-zero", "inodes-zero", "timer"} {
		t.Run(fault, func(t *testing.T) {
			id := quotaPinIdentity{Device: 77, Inode: 2, MountID: 5, UniqueMountID: 500, Mode: unix.S_IFDIR | 0700, Magic: unix.EXT4_SUPER_MAGIC}
			var raw [72]byte
			binary.LittleEndian.PutUint64(raw[:8], uint64(reservation.Intent.Policy.AllocatedBytes/storagequota.QuotaBlockBytes))
			binary.LittleEndian.PutUint64(raw[24:32], uint64(reservation.Intent.Policy.Inodes))
			binary.LittleEndian.PutUint64(raw[16:24], 4096)
			binary.LittleEndian.PutUint64(raw[40:48], 1)
			binary.LittleEndian.PutUint32(raw[64:68], 63)
			switch fault {
			case "device":
				id.Device++
			case "mount":
				id.MountID++
			case "unique":
				id.UniqueMountID++
			case "inode":
				id.Inode++
			case "fs":
				id.Magic = unix.TMPFS_MAGIC
			case "mask":
				raw[64] = 7
			case "padding":
				raw[68] = 1
			case "limit":
				raw[0]++
			case "soft":
				raw[8] = 1
			case "bytes-zero":
				binary.LittleEndian.PutUint64(raw[16:24], 0)
			case "inodes-zero":
				binary.LittleEndian.PutUint64(raw[40:48], 0)
			case "timer":
				raw[48] = 1
			}
			got, err := decodeQuotaFixedCharge(reservation, id, raw)
			if fault == "success" {
				if err != nil || got.Bytes != 4096 || got.Inodes != 1 {
					t.Fatal(got, err)
				}
			} else if err == nil || got != (quotaFixedCharge{}) {
				t.Fatal("foreign or uncharged original passed")
			}
		})
	}
}
