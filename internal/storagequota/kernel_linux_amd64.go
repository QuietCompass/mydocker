//go:build linux && amd64

package storagequota

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// These are Linux v6.8 native amd64 UAPI values, not Go struct layouts.
// quota.h uses QCMD(command, PRJQUOTA); dqblk_xfs.h's Q_XGETQSTATV is
// implemented by the generic quota dispatcher, including ext4.
const (
	quotaSync        uint32 = 0x80000102
	quotaGetFormat   uint32 = 0x80000402
	quotaGetInfo     uint32 = 0x80000502
	quotaGetRecord   uint32 = 0x80000702
	quotaSetRecord   uint32 = 0x80000802
	quotaGetStateV1  uint32 = 0x00580802
	quotaFormatV1    uint32 = 4
	quotaInfoAll     uint32 = 7
	quotaSystemFile  uint32 = 1 << 16
	quotaRecordAll   uint32 = 63
	quotaLimitsOnly  uint32 = 5
	quotaProjectBoth uint16 = 0x30
	quotaKnownFlags  uint16 = 0x3f
	quotaRecordSize         = 72
	quotaInfoSize           = 24
	quotaStateSize          = 160
	getProjectAttrs  uint32 = 0x801c581f
	setProjectAttrs  uint32 = 0x401c5820
	projectAttrSize         = 28
	projectInherit   uint32 = 0x200
	// ext4 exposes these ordinary mutable flags via fileattr_fill_flags.
	// Immutable/append and DAX are intentionally unsupported for fresh quota trees.
	projectPreservedFlags uint32 = 0x20 | 0x40 | 0x80 // SYNC, NOATIME, NODUMP
)

// quotaABI is a private syscall boundary, not a provider or ownership API.
// Its callers must hold the manager's durable allocation, verified filesystem/
// directory identity and exclusivity, and quiescence before clearing limits.
// The helpers below preserve a borrowed descriptor across each entire operation;
// they neither open paths nor publish allocation/source/readiness authority.
type quotaABI struct {
	quota  func(int, uint32, uint32, []byte) (uintptr, error)
	ioctl  func(int, uint32, []byte) (uintptr, error)
	fsync  func(int) error
	syncfs func(int) error
}

// nativeQuotaABI supplies the fixed kernel adapter; ordinary tests replace all
// four effects and must never call these operations on a development host.
func nativeQuotaABI() quotaABI {
	return quotaABI{quota: nativeQuotactlFD, ioctl: nativeProjectIoctl, fsync: unix.Fsync, syncfs: unix.Syncfs}
}

// nativeQuotactlFD targets only the supplied held descriptor's filesystem; no
// block-device path, global NULL-device sync or quota enable/disable is exposed.
func nativeQuotactlFD(fd int, command uint32, id uint32, payload []byte) (uintptr, error) {
	if err := validateQuotaCall(command, id, payload); err != nil {
		return 0, err
	}
	var pointer unsafe.Pointer
	if len(payload) != 0 {
		pointer = unsafe.Pointer(&payload[0])
	}
	result, _, errno := unix.Syscall6(unix.SYS_QUOTACTL_FD, uintptr(fd), uintptr(command), uintptr(id), uintptr(pointer), 0, 0)
	runtime.KeepAlive(payload)
	if errno != 0 {
		return result, errno
	}
	return result, nil
}

// nativeProjectIoctl admits only exact native attribute get/set requests and
// 28-byte buffers; the package never provides a generic ioctl passthrough.
func nativeProjectIoctl(fd int, command uint32, payload []byte) (uintptr, error) {
	if err := validateProjectCall(command, payload); err != nil {
		return 0, err
	}
	result, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(command), uintptr(unsafe.Pointer(&payload[0])))
	runtime.KeepAlive(payload)
	if errno != 0 {
		return result, errno
	}
	return result, nil
}

// validProjectID reserves project zero and the unmapped uint32 sentinel; large
// positive IDs keep their unsigned bits when passed to quotactl_fd's qid_t.
func validProjectID(id uint32) bool { return id != 0 && id != ^uint32(0) }

// validateQuotaCall rejects all commands, ID forms and input masks outside this
// adapter's fixed ABI, including attempts to set usage, grace or soft limits.
func validateQuotaCall(command, id uint32, payload []byte) error {
	switch command {
	case quotaSync:
		if id == 0 && len(payload) == 0 {
			return nil
		}
	case quotaGetFormat:
		if id == 0 && len(payload) == 4 && zeroBytes(payload) {
			return nil
		}
	case quotaGetInfo:
		if id == 0 && len(payload) == quotaInfoSize && zeroBytes(payload) {
			return nil
		}
	case quotaGetStateV1:
		if id == 0 && len(payload) == quotaStateSize && payload[0] == 1 && zeroBytes(payload[1:]) {
			return nil
		}
	case quotaGetRecord:
		if validProjectID(id) && len(payload) == quotaRecordSize && zeroBytes(payload) {
			return nil
		}
	case quotaSetRecord:
		if validProjectID(id) && len(payload) == quotaRecordSize && binary.LittleEndian.Uint32(payload[64:68]) == quotaLimitsOnly &&
			zeroBytes(payload[8:24]) && zeroBytes(payload[32:64]) && zeroBytes(payload[68:]) {
			blocks, inodes := binary.LittleEndian.Uint64(payload[:8]), binary.LittleEndian.Uint64(payload[24:32])
			if blocks == 0 && inodes == 0 {
				return nil
			}
			if blocks >= uint64(MinAllocatedBytes/QuotaBlockBytes) && blocks <= uint64(MaxAllocatedBytes/QuotaBlockBytes) && inodes >= uint64(MinInodes) && inodes <= uint64(MaxInodes) {
				return nil
			}
		}
	}
	return errors.New("project quotactl command, ID, payload or field mask differs from fixed ABI")
}

// validateProjectCall rejects unreviewed attribute flags, extent hints, padding,
// project-zero resets and attempts to clear inheritance through the set path.
func validateProjectCall(command uint32, payload []byte) error {
	if len(payload) != projectAttrSize {
		return errors.New("project ioctl buffer must contain exactly 28 bytes")
	}
	if command == getProjectAttrs && zeroBytes(payload) {
		return nil
	}
	if command == setProjectAttrs {
		attributes, err := decodeProjectAttributes(payload)
		if err == nil && validProjectID(attributes.ProjectID) && attributes.Flags&projectInherit != 0 {
			return nil
		}
	}
	return errors.New("project ioctl command or attribute mutation is unsupported")
}

// zeroBytes checks reserved/unused ABI bytes without treating them as authority.
func zeroBytes(payload []byte) bool {
	for _, value := range payload {
		if value != 0 {
			return false
		}
	}
	return true
}

// withQuotaFD holds os.File's descriptor reference for an entire operation and
// propagates callback/control/cancellation errors without closing a borrowed FD.
// The caller remains responsible for same-inode/path authority and Close errors.
func withQuotaFD(ctx context.Context, file *os.File, operation func(int) error) error {
	if ctx == nil || file == nil || operation == nil {
		return errors.New("quota context, descriptor and operation are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	connection, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var operationErr error
	controlErr := connection.Control(func(fd uintptr) { operationErr = operation(int(fd)) })
	return errors.Join(operationErr, controlErr, ctx.Err())
}

// callQuota validates requests even when injecting kernel faults; nonzero raw
// syscall returns are errors rather than successful readback or mutation.
func (abi quotaABI) callQuota(fd int, command, id uint32, payload []byte) error {
	if err := validateQuotaCall(command, id, payload); err != nil {
		return err
	}
	if abi.quota == nil {
		return errors.New("quota syscall adapter is missing")
	}
	result, err := abi.quota(fd, command, id, payload)
	if err != nil {
		return fmt.Errorf("quotactl_fd command %#x: %w", command, err)
	}
	if result != 0 {
		return errors.New("quotactl_fd returned a nonzero result")
	}
	return nil
}

// callProject confines even injected operations to the fixed attribute ABI.
func (abi quotaABI) callProject(fd int, command uint32, payload []byte) error {
	if err := validateProjectCall(command, payload); err != nil {
		return err
	}
	if abi.ioctl == nil {
		return errors.New("project ioctl adapter is missing")
	}
	result, err := abi.ioctl(fd, command, payload)
	if err != nil {
		return fmt.Errorf("project ioctl %#x: %w", command, err)
	}
	if result != 0 {
		return errors.New("project ioctl returned a nonzero result")
	}
	return nil
}

// filesystemQuota contains configuration readback, not filesystem identity.
// Mutable quota-file size and in-core counts are excluded from equality checks.
type filesystemQuota struct {
	Format                 uint32
	Flags                  uint16
	BlockGrace, InodeGrace uint64
	ProjectQuotaInode      uint64
}

// readFilesystem requires the internal v1 quota format and both project
// accounting and enforcement; a mount option or GETINFO alone is insufficient.
func (abi quotaABI) readFilesystem(fd int) (filesystemQuota, error) {
	var format [4]byte
	var info [quotaInfoSize]byte
	var state [quotaStateSize]byte
	state[0] = 1
	for _, call := range []struct {
		command uint32
		payload []byte
	}{{quotaGetFormat, format[:]}, {quotaGetInfo, info[:]}, {quotaGetStateV1, state[:]}} {
		if err := abi.callQuota(fd, call.command, 0, call.payload); err != nil {
			return filesystemQuota{}, err
		}
	}
	flags := binary.LittleEndian.Uint16(state[2:4])
	if binary.LittleEndian.Uint32(format[:]) != quotaFormatV1 || binary.LittleEndian.Uint32(info[20:24]) != quotaInfoAll || binary.LittleEndian.Uint32(info[16:20]) != quotaSystemFile {
		return filesystemQuota{}, errors.New("project quota requires complete internal VFS v1 format/info")
	}
	if state[0] != 1 || flags&quotaProjectBoth != quotaProjectBoth || flags&^quotaKnownFlags != 0 || binary.LittleEndian.Uint64(state[56:64]) == 0 {
		return filesystemQuota{}, errors.New("project quota accounting, enforcement or internal inode readback is missing")
	}
	for _, reserved := range [][]byte{state[1:2], state[28:32], state[52:56], state[76:80], state[98:160]} {
		if !zeroBytes(reserved) {
			return filesystemQuota{}, errors.New("quota state contains unsupported reserved fields")
		}
	}
	// ext4's dquot_get_state has no realtime quota or warning counters. These
	// are real fields, not padding; nonzero values indicate a different backend.
	if !zeroBytes(state[88:98]) {
		return filesystemQuota{}, errors.New("ext4 project quota returned unsupported realtime or warning state")
	}
	blockGrace, inodeGrace := binary.LittleEndian.Uint64(info[:8]), binary.LittleEndian.Uint64(info[8:16])
	if blockGrace > 0x7fffffff || inodeGrace > 0x7fffffff || uint64(binary.LittleEndian.Uint32(state[80:84])) != blockGrace || uint64(binary.LittleEndian.Uint32(state[84:88])) != inodeGrace {
		return filesystemQuota{}, errors.New("quota info/state grace readbacks differ or exceed fixed signed ABI")
	}
	return filesystemQuota{Format: quotaFormatV1, Flags: flags, BlockGrace: blockGrace, InodeGrace: inodeGrace, ProjectQuotaInode: binary.LittleEndian.Uint64(state[56:64])}, nil
}

// quotaRecord retains native block-limit units separately from byte usage;
// EDQUOT is not inferred from usage, soft timers, exit codes or log contents.
type quotaRecord struct {
	BlockHard, BlockSoft, CurrentBytes  uint64
	InodeHard, InodeSoft, CurrentInodes uint64
	BlockTime, InodeTime                uint64
}

// readRecord accepts only a complete native if_dqblk, retaining unknown/foreign
// limits for explicit caller comparison rather than adopting or resetting them.
// Linux may allocate a quota record on GETQUOTA; use only after durable ID
// reservation, never during a side-effect-free host preflight or ID ownership test.
func (abi quotaABI) readRecord(fd int, id uint32) (quotaRecord, error) {
	var payload [quotaRecordSize]byte
	if err := abi.callQuota(fd, quotaGetRecord, id, payload[:]); err != nil {
		return quotaRecord{}, err
	}
	if binary.LittleEndian.Uint32(payload[64:68]) != quotaRecordAll || !zeroBytes(payload[68:]) {
		return quotaRecord{}, errors.New("quota record is incomplete or has unsupported reserved fields")
	}
	var values [8]uint64
	for index := range values {
		values[index] = binary.LittleEndian.Uint64(payload[index*8 : index*8+8])
	}
	return quotaRecord{values[0], values[1], values[2], values[3], values[4], values[5], values[6], values[7]}, nil
}

// matchesLimits compares enforced hard limits and absence of soft/grace state;
// current usage may change while a workload runs and is deliberately excluded.
func (record quotaRecord) matchesLimits(limits Limits) bool {
	return record.BlockHard == uint64(limits.AllocatedBytes/QuotaBlockBytes) && record.InodeHard == uint64(limits.Inodes) && record.BlockSoft == 0 && record.InodeSoft == 0 && record.BlockTime == 0 && record.InodeTime == 0
}

// empty requires no hard/soft limits, timers or charged inodes/bytes; this does
// not itself establish that a project ID belongs to this manager or is reusable.
func (record quotaRecord) empty() bool { return record == (quotaRecord{}) }

// writeLimits encodes only QIF_LIMITS in 1024-byte units. Usage, times, padding
// and soft limits stay zero in the input and are never selected for mutation.
func (abi quotaABI) writeLimits(fd int, id uint32, limits Limits) error {
	if limits != (Limits{}) {
		if err := limits.Validate(); err != nil {
			return err
		}
	}
	var payload [quotaRecordSize]byte
	binary.LittleEndian.PutUint64(payload[:8], uint64(limits.AllocatedBytes/QuotaBlockBytes))
	binary.LittleEndian.PutUint64(payload[24:32], uint64(limits.Inodes))
	binary.LittleEndian.PutUint32(payload[64:68], quotaLimitsOnly)
	return abi.callQuota(fd, quotaSetRecord, id, payload[:])
}

// syncQuota follows Q_SYNC with syncfs on the same held filesystem descriptor.
// Internal ext4 quota Q_SYNC can return without sync_fs/journal commit, so Q_SYNC
// alone (or fsync of an unrelated control directory) is not durability evidence.
func (abi quotaABI) syncQuota(fd int) error {
	if abi.syncfs == nil {
		return errors.New("quota syncfs adapter is missing")
	}
	if err := abi.callQuota(fd, quotaSync, 0, nil); err != nil {
		return err
	}
	return abi.syncfs(fd)
}

// prepareLimits is a manager-internal step after durable exclusive reservation.
// It permits exact replay, refuses foreign state and never resets current usage.
// Any post-write failure leaves recovery to the original journal and project ID.
func (abi quotaABI) prepareLimits(ctx context.Context, file *os.File, id uint32, policy Policy) (quotaRecord, error) {
	if err := policy.Validate(); err != nil {
		return quotaRecord{}, err
	}
	if !validProjectID(id) {
		return quotaRecord{}, errors.New("project quota ID is reserved or unmapped")
	}
	if abi.quota == nil || abi.syncfs == nil {
		return quotaRecord{}, errors.New("project quota adapter is incomplete")
	}
	limits := Limits{AllocatedBytes: policy.AllocatedBytes, Inodes: policy.Inodes}
	var result quotaRecord
	err := withQuotaFD(ctx, file, func(fd int) error {
		before, err := abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		record, err := abi.readRecord(fd, id)
		if err != nil {
			return err
		}
		if !record.matchesLimits(limits) {
			if !record.empty() {
				return errors.New("reserved project has foreign limits, timers or usage")
			}
			if err := abi.writeLimits(fd, id, limits); err != nil {
				return err
			}
		}
		if err := abi.syncQuota(fd); err != nil {
			return err
		}
		record, err = abi.readRecord(fd, id)
		if err != nil {
			return err
		}
		if !record.matchesLimits(limits) {
			return errors.New("project limit readback differs from immutable policy")
		}
		after, err := abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		if before != after {
			return errors.New("project quota configuration changed during preparation")
		}
		result = record
		return nil
	})
	if err != nil {
		return quotaRecord{}, err
	}
	return result, nil
}

// clearLimits runs only after the manager proves quiescence and exact tree
// absence. Open-unlinked charges block release even when all names disappeared.
// Success is kernel readback, not permission to recycle an ID or drop a tombstone.
func (abi quotaABI) clearLimits(ctx context.Context, file *os.File, id uint32, policy Policy) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	if !validProjectID(id) {
		return errors.New("project quota ID is reserved or unmapped")
	}
	if abi.quota == nil || abi.syncfs == nil {
		return errors.New("project quota adapter is incomplete")
	}
	limits := Limits{AllocatedBytes: policy.AllocatedBytes, Inodes: policy.Inodes}
	return withQuotaFD(ctx, file, func(fd int) error {
		before, err := abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		if err := abi.syncQuota(fd); err != nil {
			return err
		}
		record, err := abi.readRecord(fd, id)
		if err != nil {
			return err
		}
		if !record.empty() {
			if !record.matchesLimits(limits) || record.CurrentBytes != 0 || record.CurrentInodes != 0 {
				return errors.New("project release requires original limits and zero charged bytes/inodes")
			}
			if err := abi.writeLimits(fd, id, Limits{}); err != nil {
				return err
			}
		}
		if err := abi.syncQuota(fd); err != nil {
			return err
		}
		record, err = abi.readRecord(fd, id)
		if err != nil {
			return err
		}
		if !record.empty() {
			return errors.New("project limits or usage remain after release")
		}
		after, err := abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		if before != after {
			return errors.New("project quota configuration changed during release")
		}
		return nil
	})
}

// projectAttributes records supported directory flags and project identity.
type projectAttributes struct{ Flags, ProjectID uint32 }

// decodeProjectAttributes rejects extent hints, reserved bytes and unsupported
// flags; it preserves SYNC/NOATIME/NODUMP rather than clearing caller-owned flags.
func decodeProjectAttributes(payload []byte) (projectAttributes, error) {
	if len(payload) != projectAttrSize {
		return projectAttributes{}, errors.New("project attributes have wrong ABI size")
	}
	flags := binary.LittleEndian.Uint32(payload[:4])
	if flags & ^(projectPreservedFlags|projectInherit) != 0 || !zeroBytes(payload[4:12]) || !zeroBytes(payload[16:]) {
		return projectAttributes{}, errors.New("project attributes contain unsupported flags, extents or padding")
	}
	return projectAttributes{Flags: flags, ProjectID: binary.LittleEndian.Uint32(payload[12:16])}, nil
}

// readAttributes reads one held directory without changing flags or project ID.
func (abi quotaABI) readAttributes(fd int) (projectAttributes, error) {
	var payload [projectAttrSize]byte
	if err := abi.callProject(fd, getProjectAttrs, payload[:]); err != nil {
		return projectAttributes{}, err
	}
	return decodeProjectAttributes(payload[:])
}

// labelDirectory consumes an exact pre-label attribute value from the manager's
// fresh-inode journal. Identity, same-filesystem checks and empty-tree ownership
// are manager prerequisites; existing arbitrary trees must never use this step.
// The original FD stays held through set, fsync and exact readback.
func (abi quotaABI) labelDirectory(ctx context.Context, file *os.File, id uint32, expected projectAttributes) (projectAttributes, error) {
	if !validProjectID(id) || expected.ProjectID != 0 || expected.Flags & ^projectPreservedFlags != 0 {
		return projectAttributes{}, errors.New("project label requires fresh default attributes and reserved nonzero ID")
	}
	if abi.fsync == nil || abi.ioctl == nil {
		return projectAttributes{}, errors.New("project ioctl/fsync adapter is missing")
	}
	want := projectAttributes{Flags: expected.Flags | projectInherit, ProjectID: id}
	var result projectAttributes
	err := withQuotaFD(ctx, file, func(fd int) error {
		before, err := abi.readAttributes(fd)
		if err != nil {
			return err
		}
		if before != want {
			if before != expected {
				return errors.New("project directory attributes differ from fresh inode intent")
			}
			var payload [projectAttrSize]byte
			binary.LittleEndian.PutUint32(payload[:4], want.Flags)
			binary.LittleEndian.PutUint32(payload[12:16], want.ProjectID)
			if err := abi.callProject(fd, setProjectAttrs, payload[:]); err != nil {
				return err
			}
		}
		if err := abi.fsync(fd); err != nil {
			return err
		}
		after, err := abi.readAttributes(fd)
		if err != nil {
			return err
		}
		if after != want {
			return errors.New("project directory label readback differs")
		}
		result = after
		return nil
	})
	if err != nil {
		return projectAttributes{}, err
	}
	return result, nil
}
