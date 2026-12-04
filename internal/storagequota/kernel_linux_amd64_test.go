//go:build linux && amd64

package storagequota

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeQuotaKernel models the Linux UAPI with literal numeric layouts independent
// of production constants. All quota/ioctl/fsync/syncfs effects are injected.
type fakeQuotaKernel struct {
	t                 *testing.T
	fd                int
	id                uint32
	format            [4]byte
	info              [24]byte
	state             [160]byte
	record            [72]byte
	attrs             [28]byte
	events            []string
	inputs            [][]byte
	failAt, nonzeroAt int
	before            func(string)
}

// newFakeQuotaKernel uses a harmless readonly temporary directory descriptor;
// its fake project ID has a high bit, detecting accidental signed-ID conversion.
func newFakeQuotaKernel(t *testing.T) (*fakeQuotaKernel, *os.File) {
	t.Helper()
	file, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Errorf("close borrowed directory: %v", err)
		}
	})
	fake := &fakeQuotaKernel{t: t, fd: int(file.Fd()), id: 0x80000007}
	binary.LittleEndian.PutUint32(fake.format[:], 4)
	binary.LittleEndian.PutUint64(fake.info[:8], 604800)
	binary.LittleEndian.PutUint64(fake.info[8:16], 604800)
	binary.LittleEndian.PutUint32(fake.info[16:20], 0x10000)
	binary.LittleEndian.PutUint32(fake.info[20:24], 7)
	fake.state[0] = 1
	binary.LittleEndian.PutUint16(fake.state[2:4], 0x30)
	binary.LittleEndian.PutUint64(fake.state[56:64], 12)
	binary.LittleEndian.PutUint32(fake.state[80:84], 604800)
	binary.LittleEndian.PutUint32(fake.state[84:88], 604800)
	binary.LittleEndian.PutUint32(fake.record[64:68], 63)
	binary.LittleEndian.PutUint32(fake.attrs[:4], 0xe0)
	return fake, file
}

// step checks the held FD and records each effect before deterministic injected
// failures; caller hooks may simulate kernel state drifting after a write.
func (fake *fakeQuotaKernel) step(fd int, name string) (uintptr, error) {
	fake.t.Helper()
	if fd != fake.fd {
		fake.t.Fatalf("descriptor escaped: got %d want %d", fd, fake.fd)
	}
	fake.events = append(fake.events, name)
	if fake.before != nil {
		fake.before(name)
	}
	if len(fake.events) == fake.failAt {
		return 0, unix.EIO
	}
	if len(fake.events) == fake.nonzeroAt {
		return 1, nil
	}
	return 0, nil
}

// abi supplies only fake operations and validates exact request bytes at the
// independent syscall boundary; no real quota management is used by tests.
func (fake *fakeQuotaKernel) abi() quotaABI {
	return quotaABI{quota: fake.quotaCall, ioctl: fake.ioctlCall,
		fsync:  func(fd int) error { _, err := fake.step(fd, "fsync"); return err },
		syncfs: func(fd int) error { _, err := fake.step(fd, "syncfs"); return err }}
}

// quotaCall models GETQUOTA's full record and SETQUOTA's limits-only selection;
// attempted usage/time writes are rejected even if implementation constants drift.
func (fake *fakeQuotaKernel) quotaCall(fd int, cmd, id uint32, payload []byte) (uintptr, error) {
	fake.t.Helper()
	name := fmt.Sprintf("quota:%08x", cmd)
	result, err := fake.step(fd, name)
	if err != nil || result != 0 {
		return result, err
	}
	if cmd == 0x80000702 || cmd == 0x80000802 {
		if id != fake.id {
			fake.t.Fatalf("project ID %x differs", id)
		}
	} else if id != 0 {
		fake.t.Fatalf("non-project command received ID %x", id)
	}
	switch cmd {
	case 0x80000402:
		if len(payload) != 4 || !bytes.Equal(payload, make([]byte, 4)) {
			fake.t.Fatal("GETFMT input")
		}
		copy(payload, fake.format[:])
	case 0x80000502:
		if len(payload) != 24 || !bytes.Equal(payload, make([]byte, 24)) {
			fake.t.Fatal("GETINFO input")
		}
		copy(payload, fake.info[:])
	case 0x00580802:
		expected := make([]byte, 160)
		expected[0] = 1
		if !bytes.Equal(payload, expected) {
			fake.t.Fatal("QSTATV input")
		}
		copy(payload, fake.state[:])
	case 0x80000702:
		if len(payload) != 72 || !bytes.Equal(payload, make([]byte, 72)) {
			fake.t.Fatal("GETQUOTA input")
		}
		copy(payload, fake.record[:])
	case 0x80000802:
		if len(payload) != 72 {
			fake.t.Fatal("SETQUOTA size")
		}
		expected := make([]byte, 72)
		copy(expected[:8], payload[:8])
		copy(expected[24:32], payload[24:32])
		expected[64] = 5
		if !bytes.Equal(payload, expected) {
			fake.t.Fatalf("SETQUOTA touched usage/time/soft/padding: %x", payload)
		}
		fake.inputs = append(fake.inputs, append([]byte(nil), payload...))
		copy(fake.record[:8], payload[:8])
		copy(fake.record[24:32], payload[24:32])
	case 0x80000102:
		if payload != nil {
			fake.t.Fatal("Q_SYNC must use NULL payload on explicit FD")
		}
	default:
		fake.t.Fatalf("unexpected quota command %x", cmd)
	}
	return 0, nil
}

// ioctlCall models the native 28-byte project attribute ABI, preserving flags;
// no unknown command or altered extent hint can silently enter the fixture.
func (fake *fakeQuotaKernel) ioctlCall(fd int, cmd uint32, payload []byte) (uintptr, error) {
	fake.t.Helper()
	result, err := fake.step(fd, fmt.Sprintf("ioctl:%08x", cmd))
	if err != nil || result != 0 {
		return result, err
	}
	if len(payload) != 28 {
		fake.t.Fatal("project attributes size")
	}
	switch cmd {
	case 0x801c581f:
		if !bytes.Equal(payload, make([]byte, 28)) {
			fake.t.Fatal("GETXATTR not zero initialized")
		}
		copy(payload, fake.attrs[:])
	case 0x401c5820:
		expected := make([]byte, 28)
		binary.LittleEndian.PutUint32(expected[:4], 0x2e0)
		binary.LittleEndian.PutUint32(expected[12:16], fake.id)
		if !bytes.Equal(payload, expected) {
			fake.t.Fatalf("SETXATTR altered flags/layout: %x", payload)
		}
		fake.inputs = append(fake.inputs, append([]byte(nil), payload...))
		copy(fake.attrs[:], payload)
	default:
		fake.t.Fatalf("unexpected ioctl %x", cmd)
	}
	return 0, nil
}

// TestQuotaPrepareReplayAndRelease checks enforced readback, exact limits-only
// encoding, nonzero-use replay, zero-use cleanup and no repeated SET on replay.
func TestQuotaPrepareReplayAndRelease(t *testing.T) {
	fake, file := newFakeQuotaKernel(t)
	policy := mustPolicy(t, AttemptUpperWork, Limits{AllocatedBytes: 16777216, Inodes: 128})
	got, err := fake.abi().prepareLimits(context.Background(), file, fake.id, policy)
	if err != nil || got.BlockHard != 16384 || got.InodeHard != 128 {
		t.Fatalf("prepare: %+v %v", got, err)
	}
	want := []string{"quota:80000402", "quota:80000502", "quota:00580802", "quota:80000702", "quota:80000802", "quota:80000102", "syncfs", "quota:80000702", "quota:80000402", "quota:80000502", "quota:00580802"}
	if !reflect.DeepEqual(fake.events, want) {
		t.Fatalf("wrong effect ordering %v", fake.events)
	}
	if len(fake.inputs) != 1 || binary.LittleEndian.Uint64(fake.inputs[0][:8]) != 16384 || binary.LittleEndian.Uint64(fake.inputs[0][24:32]) != 128 {
		t.Fatalf("wrong bytes/inode units %x", fake.inputs)
	}
	binary.LittleEndian.PutUint64(fake.record[16:24], 65536)
	binary.LittleEndian.PutUint64(fake.record[40:48], 17)
	fake.events = nil
	got, err = fake.abi().prepareLimits(context.Background(), file, fake.id, policy)
	if err != nil || got.CurrentBytes != 65536 || got.CurrentInodes != 17 || len(fake.inputs) != 1 {
		t.Fatalf("replay reset usage or rewrote limits: %+v %v", got, err)
	}
	if err := fake.abi().clearLimits(context.Background(), file, fake.id, policy); err == nil {
		t.Fatal("open-unlinked/remaining usage allowed quota release")
	}
	if len(fake.inputs) != 1 {
		t.Fatal("failed release changed limits")
	}
	clear(fake.record[16:24])
	clear(fake.record[40:48])
	if err := fake.abi().clearLimits(context.Background(), file, fake.id, policy); err != nil {
		t.Fatal(err)
	}
	if len(fake.inputs) != 2 || binary.LittleEndian.Uint64(fake.inputs[1][:8]) != 0 || binary.LittleEndian.Uint64(fake.inputs[1][24:32]) != 0 {
		t.Fatal("release did not clear exactly both hard limits")
	}
	if err := fake.abi().clearLimits(context.Background(), file, fake.id, policy); err != nil || len(fake.inputs) != 2 {
		t.Fatalf("release replay rewrote quota: %v", err)
	}
	if _, err := file.Stat(); err != nil {
		t.Fatal("helper closed borrowed descriptor", err)
	}
}

// TestQuotaEveryEffectFailure checks every prepare/release and directory-label
// effect, including post-write failures, returns no successful evidence.
func TestQuotaEveryEffectFailure(t *testing.T) {
	for _, name := range []string{"prepare", "release", "label"} {
		fake, file := newFakeQuotaKernel(t)
		policy := mustPolicy(t, WorkspaceData, Limits{AllocatedBytes: 16777216, Inodes: 128})
		if name == "release" {
			binary.LittleEndian.PutUint64(fake.record[:8], 16384)
			binary.LittleEndian.PutUint64(fake.record[24:32], 128)
		}
		if err := invokeFakeOperation(fake, file, name, policy); err != nil {
			t.Fatal(err)
		}
		count := len(fake.events)
		for index := 1; index <= count; index++ {
			t.Run(fmt.Sprintf("%s/fault-%d", name, index), func(t *testing.T) {
				broken, borrowed := newFakeQuotaKernel(t)
				broken.failAt = index
				if name == "release" {
					binary.LittleEndian.PutUint64(broken.record[:8], 16384)
					binary.LittleEndian.PutUint64(broken.record[24:32], 128)
				}
				if err := invokeFakeOperation(broken, borrowed, name, policy); !errors.Is(err, unix.EIO) {
					t.Fatalf("effect %d returned %v", index, err)
				}
				if len(broken.events) != index {
					t.Fatalf("continued after failure: %v", broken.events)
				}
			})
		}
	}
}

// invokeFakeOperation checks zero-valued result evidence on errors without
// deriving a success claim from the fake's possibly partially changed state.
func invokeFakeOperation(fake *fakeQuotaKernel, file *os.File, name string, policy Policy) error {
	fake.t.Helper()
	switch name {
	case "prepare":
		got, err := fake.abi().prepareLimits(context.Background(), file, fake.id, policy)
		if err != nil && got != (quotaRecord{}) {
			fake.t.Fatal("failed prepare published evidence")
		}
		return err
	case "release":
		return fake.abi().clearLimits(context.Background(), file, fake.id, policy)
	case "label":
		got, err := fake.abi().labelDirectory(context.Background(), file, fake.id, projectAttributes{Flags: 0xe0})
		if err != nil && got != (projectAttributes{}) {
			fake.t.Fatal("failed label published evidence")
		}
		return err
	default:
		fake.t.Fatalf("unknown operation %s", name)
		return nil
	}
}

// TestQuotaInvalidKernelReadback prevents accounting-only, external quota files,
// malformed native layouts, foreign limits and absent readback from being adopted.
func TestQuotaInvalidKernelReadback(t *testing.T) {
	cases := map[string]func(*fakeQuotaKernel){
		"format":              func(f *fakeQuotaKernel) { f.format[0] = 2 },
		"external":            func(f *fakeQuotaKernel) { clear(f.info[16:20]) },
		"info-valid":          func(f *fakeQuotaKernel) { f.info[20] = 6 },
		"info-unknown":        func(f *fakeQuotaKernel) { f.info[16] = 1 },
		"accounting-only":     func(f *fakeQuotaKernel) { f.state[2] = 0x10 },
		"enforcement-only":    func(f *fakeQuotaKernel) { f.state[2] = 0x20 },
		"wrong-version":       func(f *fakeQuotaKernel) { f.state[0] = 2 },
		"unknown-state":       func(f *fakeQuotaKernel) { f.state[3] = 0x80 },
		"missing-quota-inode": func(f *fakeQuotaKernel) { clear(f.state[56:64]) },
		"grace-disagreement":  func(f *fakeQuotaKernel) { f.state[80]++ },
		"negative-grace":      func(f *fakeQuotaKernel) { f.state[83] = 0x80 },
		"incomplete-record":   func(f *fakeQuotaKernel) { f.record[64] = 5 },
		"unknown-record":      func(f *fakeQuotaKernel) { f.record[65] = 1 },
		"record-padding":      func(f *fakeQuotaKernel) { f.record[68] = 1 },
		"foreign-hard":        func(f *fakeQuotaKernel) { f.record[0] = 1 },
		"foreign-soft":        func(f *fakeQuotaKernel) { f.record[8] = 1 },
		"foreign-usage":       func(f *fakeQuotaKernel) { f.record[16] = 1 },
		"foreign-inodes":      func(f *fakeQuotaKernel) { f.record[40] = 1 },
		"foreign-timer":       func(f *fakeQuotaKernel) { f.record[48] = 1 },
	}
	for _, offset := range []int{1, 28, 52, 76, 98, 100, 104, 159} {
		offset := offset
		cases[fmt.Sprintf("state-padding-%d", offset)] = func(f *fakeQuotaKernel) { f.state[offset] = 1 }
	}
	for _, offset := range []int{88, 92, 94, 96} {
		offset := offset
		cases[fmt.Sprintf("ext4-unsupported-state-%d", offset)] = func(f *fakeQuotaKernel) { f.state[offset] = 1 }
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fake, file := newFakeQuotaKernel(t)
			mutate(fake)
			if _, err := fake.abi().prepareLimits(context.Background(), file, fake.id, mustPolicy(t, WorkspaceData, Limits{AllocatedBytes: 16777216, Inodes: 128})); err == nil {
				t.Fatal("bad readback accepted")
			}
			if len(fake.inputs) != 0 {
				t.Fatal("bad precondition caused mutation")
			}
		})
	}
}

// TestQuotaPostWriteDriftPreservesFailure exercises mismatched limits, missing
// enforcement and changed quota inode after SET; an error must retain real effects.
func TestQuotaPostWriteDriftPreservesFailure(t *testing.T) {
	for _, kind := range []string{"limit", "enforcement", "inode", "record-valid", "partial-set-error"} {
		t.Run(kind, func(t *testing.T) {
			fake, file := newFakeQuotaKernel(t)
			fake.before = func(name string) {
				if kind == "partial-set-error" && name == "quota:80000802" {
					binary.LittleEndian.PutUint64(fake.record[:8], 16384)
					fake.failAt = len(fake.events)
					return
				}
				if name != "syncfs" {
					return
				}
				switch kind {
				case "limit":
					fake.record[0]++
				case "enforcement":
					fake.state[2] = 0x10
				case "inode":
					fake.state[56]++
				case "record-valid":
					fake.record[64] = 5
				}
			}
			got, err := fake.abi().prepareLimits(context.Background(), file, fake.id, mustPolicy(t, WorkspaceData, Limits{AllocatedBytes: 16777216, Inodes: 128}))
			if err == nil || got != (quotaRecord{}) {
				t.Fatalf("post-write drift accepted: %+v %v", got, err)
			}
			if binary.LittleEndian.Uint64(fake.record[:8]) == 0 {
				t.Fatal("failure incorrectly erased partial kernel effect")
			}
		})
	}
}

// TestProjectLabelReplayAndPartialFailure preserves ordinary flags, compares
// journal attributes, rejects foreign IDs and never repairs partial SETFLAGS.
func TestProjectLabelReplayAndPartialFailure(t *testing.T) {
	fake, file := newFakeQuotaKernel(t)
	got, err := fake.abi().labelDirectory(context.Background(), file, fake.id, projectAttributes{Flags: 0xe0})
	if err != nil || got != (projectAttributes{Flags: 0x2e0, ProjectID: fake.id}) {
		t.Fatalf("label: %+v %v", got, err)
	}
	if !reflect.DeepEqual(fake.events, []string{"ioctl:801c581f", "ioctl:401c5820", "fsync", "ioctl:801c581f"}) {
		t.Fatalf("label order: %v", fake.events)
	}
	got, err = fake.abi().labelDirectory(context.Background(), file, fake.id, projectAttributes{Flags: 0xe0})
	if err != nil || len(fake.inputs) != 1 {
		t.Fatalf("label replay rewrote attributes: %v", err)
	}
	for _, kind := range []string{"foreign-id", "missing-flag", "immutable", "append", "dax", "extent", "nextents", "cowextent", "padding", "partial-set-error", "wrong-readback"} {
		t.Run(kind, func(t *testing.T) {
			broken, borrowed := newFakeQuotaKernel(t)
			switch kind {
			case "foreign-id":
				binary.LittleEndian.PutUint32(broken.attrs[12:16], 99)
			case "missing-flag":
				broken.attrs[0] = 0x60
			case "immutable":
				broken.attrs[0] |= 8
			case "append":
				broken.attrs[0] |= 16
			case "dax":
				broken.attrs[1] = 0x80
			case "extent":
				broken.attrs[4] = 1
			case "nextents":
				broken.attrs[8] = 1
			case "cowextent":
				broken.attrs[16] = 1
			case "padding":
				broken.attrs[20] = 1
			case "partial-set-error":
				broken.before = func(name string) {
					if name == "ioctl:401c5820" {
						broken.attrs[1] |= 2
						broken.failAt = len(broken.events)
					}
				}
			case "wrong-readback":
				broken.before = func(name string) {
					if name == "fsync" {
						broken.attrs[12]++
					}
				}
			}
			got, err := broken.abi().labelDirectory(context.Background(), borrowed, broken.id, projectAttributes{Flags: 0xe0})
			if err == nil || got != (projectAttributes{}) {
				t.Fatalf("invalid attributes accepted %+v %v", got, err)
			}
			if kind == "partial-set-error" && broken.attrs[1]&2 == 0 {
				t.Fatal("partial flags mutation was hidden/reset")
			}
		})
	}
}

// TestQuotaDescriptorAndResultErrors keeps closed/cancelled/nil descriptors
// outside the syscall boundary and rejects nonzero kernel return values.
func TestQuotaDescriptorAndResultErrors(t *testing.T) {
	policy := mustPolicy(t, WorkspaceData, Limits{AllocatedBytes: 16777216, Inodes: 128})
	for _, kind := range []string{"nil-file", "closed-file", "nil-context", "cancelled", "zero-id", "sentinel-id", "missing-syncfs"} {
		t.Run(kind, func(t *testing.T) {
			fake, file := newFakeQuotaKernel(t)
			ctx := context.Background()
			id := fake.id
			abi := fake.abi()
			switch kind {
			case "nil-file":
				file = nil
			case "closed-file":
				closed, err := os.Open(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				if err := closed.Close(); err != nil {
					t.Fatal(err)
				}
				file = closed
			case "nil-context":
				ctx = nil
			case "cancelled":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			case "zero-id":
				id = 0
			case "sentinel-id":
				id = 0xffffffff
			case "missing-syncfs":
				abi.syncfs = nil
			}
			got, err := abi.prepareLimits(ctx, file, id, policy)
			if err == nil || got != (quotaRecord{}) || len(fake.events) != 0 {
				t.Fatalf("bad input reached kernel: %+v %v %v", got, err, fake.events)
			}
		})
	}
	for index := 1; index <= 11; index++ {
		if index == 7 {
			continue
		}
		t.Run(fmt.Sprintf("nonzero-%d", index), func(t *testing.T) {
			fake, file := newFakeQuotaKernel(t)
			fake.nonzeroAt = index
			if _, err := fake.abi().prepareLimits(context.Background(), file, fake.id, policy); err == nil {
				t.Fatal("nonzero syscall result accepted")
			}
		})
	}
}
