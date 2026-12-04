//go:build linux && amd64

package storagequota

import (
	"context"
	"encoding/binary"
	"fmt"
	"testing"
)

// TestQuotaInputBoundaryRejectsUnselectedMutations independently exercises the
// raw boundary so a future internal caller cannot send usage/grace/global writes.
func TestQuotaInputBoundaryRejectsUnselectedMutations(t *testing.T) {
	valid := make([]byte, 72)
	binary.LittleEndian.PutUint64(valid[:8], 16384)
	binary.LittleEndian.PutUint64(valid[24:32], 128)
	binary.LittleEndian.PutUint32(valid[64:68], 5)
	for _, offset := range []int{8, 16, 32, 40, 48, 56, 65, 68, 71} {
		t.Run(fmt.Sprintf("field-%d", offset), func(t *testing.T) {
			fake, _ := newFakeQuotaKernel(t)
			payload := append([]byte(nil), valid...)
			payload[offset] = 1
			if err := fake.abi().callQuota(fake.fd, 0x80000802, fake.id, payload); err == nil || len(fake.events) != 0 {
				t.Fatalf("unsafe field reached syscall: %v %v", err, fake.events)
			}
		})
	}
	for _, mask := range []uint32{0, 1, 4, 7, 15, 16, 32, 63, 0xffffffff} {
		t.Run(fmt.Sprintf("mask-%d", mask), func(t *testing.T) {
			fake, _ := newFakeQuotaKernel(t)
			payload := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint32(payload[64:68], mask)
			if err := fake.abi().callQuota(fake.fd, 0x80000802, fake.id, payload); err == nil || len(fake.events) != 0 {
				t.Fatalf("unsafe mask reached syscall: %v", err)
			}
		})
	}
	for _, pair := range [][2]uint64{{0, 128}, {16384, 0}, {16383, 128}, {1073741825, 128}, {16384, 127}, {16384, 1048577}, {^uint64(0), 128}, {16384, ^uint64(0)}} {
		t.Run(fmt.Sprintf("limits-%d-%d", pair[0], pair[1]), func(t *testing.T) {
			fake, _ := newFakeQuotaKernel(t)
			payload := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint64(payload[:8], pair[0])
			binary.LittleEndian.PutUint64(payload[24:32], pair[1])
			if err := fake.abi().callQuota(fake.fd, 0x80000802, fake.id, payload); err == nil || len(fake.events) != 0 {
				t.Fatalf("unsafe limits reached syscall: %v", err)
			}
		})
	}
	for _, command := range []uint32{0, 0x80000202, 0x80000302, 0x80000602, 0x80000800, 0x80000801, 0x00580402, 0x800008, 0xffffffff} {
		fake, _ := newFakeQuotaKernel(t)
		if err := fake.abi().callQuota(fake.fd, command, fake.id, append([]byte(nil), valid...)); err == nil || len(fake.events) != 0 {
			t.Fatalf("unreviewed command %x reached syscall", command)
		}
	}
	for _, size := range []int{0, 68, 71, 73, 160} {
		fake, _ := newFakeQuotaKernel(t)
		payload := make([]byte, size)
		copy(payload, valid)
		if err := fake.abi().callQuota(fake.fd, 0x80000802, fake.id, payload); err == nil || len(fake.events) != 0 {
			t.Fatalf("buffer size %d reached syscall", size)
		}
	}
	for _, id := range []uint32{0, 0xffffffff} {
		fake, _ := newFakeQuotaKernel(t)
		if err := fake.abi().callQuota(fake.fd, 0x80000802, id, append([]byte(nil), valid...)); err == nil || len(fake.events) != 0 {
			t.Fatalf("reserved ID %x reached syscall", id)
		}
	}
	for _, command := range []uint32{0x80000102, 0x80000402, 0x80000502, 0x00580802, 0x80000702} {
		fake, _ := newFakeQuotaKernel(t)
		if err := fake.abi().callQuota(fake.fd, command, fake.id, append([]byte(nil), valid...)); err == nil || len(fake.events) != 0 {
			t.Fatalf("bad read/global-sync shape reached syscall %x", command)
		}
	}
}

// TestProjectInputBoundaryRejectsResetAndAliases prevents the private adapter
// itself from clearing inheritance, assigning zero, or sending a generic ioctl.
func TestProjectInputBoundaryRejectsResetAndAliases(t *testing.T) {
	valid := make([]byte, 28)
	binary.LittleEndian.PutUint32(valid[:4], 0x2e0)
	binary.LittleEndian.PutUint32(valid[12:16], 0x80000007)
	for _, offset := range []int{4, 8, 16, 20, 27} {
		fake, _ := newFakeQuotaKernel(t)
		payload := append([]byte(nil), valid...)
		payload[offset] = 1
		if err := fake.abi().callProject(fake.fd, 0x401c5820, payload); err == nil || len(fake.events) != 0 {
			t.Fatalf("unsafe attribute byte %d reached ioctl", offset)
		}
	}
	for _, id := range []uint32{0, 0xffffffff} {
		fake, _ := newFakeQuotaKernel(t)
		payload := append([]byte(nil), valid...)
		binary.LittleEndian.PutUint32(payload[12:16], id)
		if err := fake.abi().callProject(fake.fd, 0x401c5820, payload); err == nil || len(fake.events) != 0 {
			t.Fatalf("reset/unmapped ID %x reached ioctl", id)
		}
	}
	for _, flags := range []uint32{0xe0, 0x208, 0x210, 0x8200, 0x100200, 0x80000200} {
		fake, _ := newFakeQuotaKernel(t)
		payload := append([]byte(nil), valid...)
		binary.LittleEndian.PutUint32(payload[:4], flags)
		if err := fake.abi().callProject(fake.fd, 0x401c5820, payload); err == nil || len(fake.events) != 0 {
			t.Fatalf("unsafe flags %x reached ioctl", flags)
		}
	}
	for _, command := range []uint32{0x40086602, 0x40046602, 0x801c581f, 0x40185820, 0xffffffff} {
		fake, _ := newFakeQuotaKernel(t)
		if err := fake.abi().callProject(fake.fd, command, append([]byte(nil), valid...)); err == nil || len(fake.events) != 0 {
			t.Fatalf("unreviewed ioctl %x reached kernel", command)
		}
	}
}

// TestReleaseRefusesForeignAndLiveCharges distinguishes zero usage from absence
// of paths and refuses changed policy, stale soft timers or post-clear drift.
func TestReleaseRefusesForeignAndLiveCharges(t *testing.T) {
	policy := mustPolicy(t, WorkspaceData, Limits{AllocatedBytes: 16777216, Inodes: 128})
	for _, offset := range []int{0, 8, 16, 24, 32, 40, 48, 56, 64} {
		t.Run(fmt.Sprintf("field-%d", offset), func(t *testing.T) {
			fake, file := newFakeQuotaKernel(t)
			binary.LittleEndian.PutUint64(fake.record[:8], 16384)
			binary.LittleEndian.PutUint64(fake.record[24:32], 128)
			fake.record[offset]++
			if err := fake.abi().clearLimits(context.Background(), file, fake.id, policy); err == nil || len(fake.inputs) != 0 {
				t.Fatalf("foreign/live record cleared: %v", err)
			}
		})
	}
	for _, drift := range []string{"usage", "hard", "enforcement", "inode"} {
		t.Run("post-clear-"+drift, func(t *testing.T) {
			fake, file := newFakeQuotaKernel(t)
			binary.LittleEndian.PutUint64(fake.record[:8], 16384)
			binary.LittleEndian.PutUint64(fake.record[24:32], 128)
			fake.before = func(name string) {
				if name != "syncfs" || len(fake.inputs) == 0 {
					return
				}
				switch drift {
				case "usage":
					fake.record[16] = 1
				case "hard":
					fake.record[0] = 1
				case "enforcement":
					fake.state[2] = 0x10
				case "inode":
					fake.state[56]++
				}
			}
			if err := fake.abi().clearLimits(context.Background(), file, fake.id, policy); err == nil {
				t.Fatal("post-clear drift accepted")
			}
			if len(fake.inputs) != 1 {
				t.Fatal("release retried/reset uncertain state")
			}
		})
	}
}
