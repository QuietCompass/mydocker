//go:build linux && amd64

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const execLeafPath = privateRoot + "/bin"
const execLeafBytes = 16 << 20
const execLeafInodes = 16

// execLeafIdentity binds an open directory and the actual filesystem limits.
type execLeafIdentity struct {
	Device        uint64 `json:"device"`
	Inode         uint64 `json:"inode"`
	MountID       uint64 `json:"mount_id"`
	UniqueMountID uint64 `json:"unique_mount_id"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
	Mode          uint32 `json:"mode"`
	Magic         int64  `json:"filesystem_magic"`
	Flags         int64  `json:"filesystem_flags"`
	Bytes         uint64 `json:"filesystem_bytes"`
	Inodes        uint64 `json:"filesystem_inodes"`
}

// execLeafRecord keeps setup and normal removal distinct from process reaping.
type execLeafRecord struct {
	Path              string           `json:"path"`
	BinarySHA256      string           `json:"binary_sha256"`
	Underlying        execLeafIdentity `json:"underlying_directory"`
	Mounted           execLeafIdentity `json:"mounted_directory"`
	MountInfo         string           `json:"mountinfo"`
	BaselineMountInfo string           `json:"baseline_mountinfo"`
	CleanupMountInfo  string           `json:"cleanup_mountinfo"`
	Created           bool             `json:"created"`
	MountedObserved   bool             `json:"mounted_observed"`
	Sealed            bool             `json:"sealed"`
	CleanupAttempted  bool             `json:"cleanup_attempted"`
	Unmounted         bool             `json:"unmounted"`
	DirectoryRemoved  bool             `json:"directory_removed"`
	HandlesClosed     bool             `json:"handles_closed"`
}

// execLeafFile permits ordinary tests to inject descriptor facts without mounts.
type execLeafFile interface {
	Identity() (execLeafIdentity, error)
	WriteBinary([]byte) error
	BinarySHA256() (string, error)
	Close() error
}

// execLeafOps isolates fixture-only mutations; production runtime never imports it.
type execLeafOps struct {
	mkdir     func() error
	remove    func() error
	open      func() (execLeafFile, error)
	mount     func(string, string, string, uintptr, string) error
	unmount   func(string, int) error
	mountinfo func() ([]byte, error)
}

// fixtureExecLeaf owns only the new fixed bin mount and its original directory.
type fixtureExecLeaf struct {
	ops            execLeafOps
	namespace      interface{ Verify() error }
	underlying     execLeafFile
	mounted        execLeafFile
	record         execLeafRecord
	mountCreated   bool
	closeAttempted bool
	closeErr       error
}

// prepareExecLeaf creates the bounded executable mount only in the owned private namespace.
func prepareExecLeaf(binary []byte, expectedSHA string, namespace interface{ Verify() error }) (*fixtureExecLeaf, error) {
	return prepareExecLeafWithOps(binary, expectedSHA, namespace, nativeExecLeafOps())
}

// prepareExecLeafWithOps validates before each mutation and rolls back only known originals.
func prepareExecLeafWithOps(binary []byte, expectedSHA string, namespace interface{ Verify() error }, ops execLeafOps) (leaf *fixtureExecLeaf, err error) {
	if namespace == nil || len(binary) == 0 || len(binary) > execLeafBytes || hashBytes(binary) != expectedSHA {
		return nil, errors.New("invalid executable leaf input")
	}
	if err = namespace.Verify(); err != nil {
		return nil, err
	}
	leaf = &fixtureExecLeaf{ops: ops, namespace: namespace, record: execLeafRecord{Path: execLeafPath, BinarySHA256: expectedSHA}}
	defer func() {
		if err != nil {
			err = errors.Join(err, leaf.Close(true))
		}
	}()
	baseline, err := ops.mountinfo()
	if err != nil {
		return leaf, err
	}
	if err = validateFixtureMountInfo(baseline, true); err != nil {
		return leaf, err
	}
	for _, line := range strings.Split(string(baseline), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 4 && (fields[4] == execLeafPath || strings.HasPrefix(fields[4], execLeafPath+"/")) {
			return leaf, errors.New("executable target already has a mount")
		}
	}
	leaf.record.BaselineMountInfo = string(baseline)
	if err = ops.mkdir(); err != nil {
		return leaf, err
	}
	leaf.record.Created = true
	if leaf.underlying, err = ops.open(); err != nil {
		return leaf, err
	}
	if leaf.record.Underlying, err = leaf.underlying.Identity(); err != nil {
		return leaf, err
	}
	if err = validateExecLeafDirectory(leaf.record.Underlying); err != nil {
		return leaf, err
	}
	if err = namespace.Verify(); err != nil {
		return leaf, err
	}
	beforeMount, err := ops.mountinfo()
	if err != nil || !bytes.Equal(beforeMount, baseline) {
		return leaf, errors.Join(errors.New("private mount baseline changed before executable mount"), err)
	}
	if err = ops.mount("tmpfs", execLeafPath, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOATIME, "size=16777216,nr_inodes=16,mode=0755,uid=0,gid=0,huge=never,noswap"); err != nil {
		return leaf, err
	}
	leaf.mountCreated = true
	if leaf.mounted, err = ops.open(); err != nil {
		return leaf, err
	}
	if leaf.record.Mounted, err = leaf.mounted.Identity(); err != nil {
		return leaf, err
	}
	if leaf.record.Mounted.MountID == leaf.record.Underlying.MountID || leaf.record.Mounted.UniqueMountID == leaf.record.Underlying.UniqueMountID {
		return leaf, errors.New("exec leaf did not create a distinct mount")
	}
	if err = leaf.verifyMounted(false, false); err != nil {
		return leaf, err
	}
	leaf.record.MountedObserved = true
	if err = leaf.mounted.WriteBinary(binary); err != nil {
		return leaf, err
	}
	if err = namespace.Verify(); err != nil {
		return leaf, err
	}
	if err = ops.mount("", execLeafPath, "", unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOATIME, ""); err != nil {
		return leaf, err
	}
	sealedIdentity, err := leaf.mounted.Identity()
	if err != nil {
		return leaf, err
	}
	if !sameExecLeafObject(sealedIdentity, leaf.record.Mounted) || sealedIdentity.Bytes != leaf.record.Mounted.Bytes || sealedIdentity.Inodes != leaf.record.Mounted.Inodes {
		return leaf, errors.New("original executable mount changed across readonly remount")
	}
	leaf.record.Mounted = sealedIdentity
	if err = leaf.verifyMounted(true, true); err != nil {
		return leaf, err
	}
	leaf.record.Sealed = true
	return leaf, nil
}

// validateExecLeafDirectory requires a root-owned non-writable directory original.
func validateExecLeafDirectory(identity execLeafIdentity) error {
	if identity.Device == 0 || identity.Inode == 0 || identity.MountID == 0 || identity.UniqueMountID == 0 || identity.UID != 0 || identity.GID != 0 || identity.Mode != unix.S_IFDIR|0755 {
		return errors.New("exec leaf directory ownership/type differs")
	}
	return nil
}

// sameExecLeafObject compares authority fields independently of mutable mount flags.
func sameExecLeafObject(a, b execLeafIdentity) bool {
	return a.Device == b.Device && a.Inode == b.Inode && a.MountID == b.MountID && a.UniqueMountID == b.UniqueMountID && a.UID == b.UID && a.GID == b.GID && a.Mode == b.Mode && a.Magic == b.Magic
}

// verifyMounted brackets actual path readback with the retained directory identity.
func (leaf *fixtureExecLeaf) verifyMounted(sealed, checkBinary bool) (err error) {
	if err = leaf.namespace.Verify(); err != nil {
		return err
	}
	if leaf.mounted == nil {
		return errors.New("original executable mount descriptor unavailable")
	}
	actual, err := leaf.mounted.Identity()
	if err != nil {
		return err
	}
	if !sameExecLeafObject(actual, leaf.record.Mounted) {
		return errors.New("original executable mount identity changed")
	}
	if err = validateExecLeafDirectory(actual); err != nil {
		return err
	}
	wantFlags := int64(unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOATIME)
	if sealed {
		wantFlags |= unix.ST_RDONLY
	}
	if actual.Magic != unix.TMPFS_MAGIC || actual.Bytes != execLeafBytes || actual.Inodes != execLeafInodes || actual.Flags&int64(unix.ST_NOSUID|unix.ST_NODEV|unix.ST_NOEXEC|unix.ST_NOATIME|unix.ST_RDONLY) != wantFlags {
		return errors.New("executable leaf actual filesystem limits/flags differ")
	}
	path, err := leaf.ops.open()
	if err != nil {
		return err
	}
	pathIdentity, identityErr := path.Identity()
	closeErr := path.Close()
	if identityErr != nil || closeErr != nil || !reflect.DeepEqual(pathIdentity, actual) {
		return errors.Join(errors.New("executable leaf path no longer matches retained descriptor"), identityErr, closeErr)
	}
	raw, err := leaf.ops.mountinfo()
	if err != nil {
		return err
	}
	row, err := validateExecLeafMountInfo(raw, actual, sealed)
	if err != nil {
		return err
	}
	leaf.record.MountInfo = row
	if strings.Replace(string(raw), row+"\n", "", 1) != leaf.record.BaselineMountInfo {
		return errors.New("executable mount changed an original private mountinfo row")
	}
	if checkBinary {
		digest, readErr := leaf.mounted.BinarySHA256()
		if readErr != nil || digest != leaf.record.BinarySHA256 {
			return errors.Join(errors.New("executable leaf binary changed"), readErr)
		}
	}
	after, err := leaf.mounted.Identity()
	if err != nil || !reflect.DeepEqual(after, actual) {
		return errors.Join(errors.New("executable leaf readback drift"), err)
	}
	return leaf.namespace.Verify()
}

// validateExecLeafMountInfo rejects propagation, extra submounts and changed per-mount flags.
func validateExecLeafMountInfo(raw []byte, identity execLeafIdentity, sealed bool) (string, error) {
	if len(raw) == 0 || len(raw) > 8<<20 || raw[len(raw)-1] != '\n' {
		return "", errors.New("incomplete executable mountinfo")
	}
	matched := ""
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return "", errors.New("malformed executable mountinfo")
		}
		if strings.HasPrefix(fields[4], execLeafPath+"/") {
			return "", errors.New("unexpected executable submount")
		}
		if fields[4] != execLeafPath {
			continue
		}
		if matched != "" || len(fields) != 10 || fields[6] != "-" || fields[0] != strconv.FormatUint(identity.MountID, 10) || fields[2] != fmt.Sprintf("%d:%d", unix.Major(identity.Device), unix.Minor(identity.Device)) || fields[3] != "/" || fields[7] != "tmpfs" || fields[8] != "tmpfs" {
			return "", errors.New("executable mount identity or propagation differs")
		}
		want := map[string]bool{"nosuid": true, "nodev": true, "noatime": true}
		if sealed {
			want["ro"] = true
		} else {
			want["rw"] = true
		}
		for _, option := range strings.Split(fields[5], ",") {
			if !want[option] {
				return "", errors.New("unexpected executable mount option")
			}
			delete(want, option)
		}
		if len(want) != 0 {
			return "", errors.New("missing executable mount option")
		}
		matched = line
	}
	if matched == "" {
		return "", errors.New("executable mount absent")
	}
	return matched, nil
}

// Verify requires the published read-only original before any native child starts.
func (leaf *fixtureExecLeaf) Verify() error {
	if leaf == nil || !leaf.record.Sealed || leaf.closeAttempted {
		return errors.New("executable leaf not available")
	}
	return leaf.verifyMounted(true, true)
}

// Facts returns a value copy of setup/removal evidence without claiming process cleanup.
func (leaf *fixtureExecLeaf) Facts() execLeafRecord {
	if leaf == nil {
		return execLeafRecord{}
	}
	return leaf.record
}

// Close performs one ordinary unmount only after the caller proves no owned child remains.
// Failure is cached; no retry, lazy detach, force or guessed path removal is permitted.
func (leaf *fixtureExecLeaf) Close(reaped bool) (err error) {
	if leaf == nil {
		return nil
	}
	if !reaped {
		return errors.New("executable leaf cleanup requires original child reaping")
	}
	if leaf.closeAttempted {
		return leaf.closeErr
	}
	leaf.closeAttempted = true
	leaf.record.CleanupAttempted = true
	var handleErr error
	defer func() {
		for _, handle := range []*execLeafFile{&leaf.mounted, &leaf.underlying} {
			if *handle != nil {
				owned := *handle
				*handle = nil
				handleErr = errors.Join(handleErr, owned.Close())
			}
		}
		err = errors.Join(err, handleErr)
		leaf.record.HandlesClosed = handleErr == nil
		leaf.closeErr = err
	}()
	if err = leaf.namespace.Verify(); err != nil {
		return err
	}
	if leaf.mountCreated {
		if !leaf.record.MountedObserved {
			return errors.New("executable mount ownership was not established; retain it")
		}
		if err = leaf.verifyMounted(leaf.record.Sealed, leaf.record.Sealed); err != nil {
			return err
		}
		owned := leaf.mounted
		leaf.mounted = nil
		handleErr = owned.Close()
		if handleErr != nil {
			return handleErr
		}
		if err = leaf.ops.unmount(execLeafPath, 0); err != nil {
			return err
		}
		leaf.record.Unmounted = true
		raw, readErr := leaf.ops.mountinfo()
		if readErr != nil {
			return readErr
		}
		leaf.record.CleanupMountInfo = string(raw)
		if string(raw) != leaf.record.BaselineMountInfo {
			return errors.New("private mountinfo did not return to original baseline after unmount")
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 4 && (fields[0] == strconv.FormatUint(leaf.record.Mounted.MountID, 10) || fields[4] == execLeafPath || strings.HasPrefix(fields[4], execLeafPath+"/")) {
				return errors.New("original executable mount remains after unmount")
			}
		}
	}
	if leaf.record.Created {
		if leaf.underlying == nil {
			return errors.New("underlying executable directory identity unavailable")
		}
		original, readErr := leaf.underlying.Identity()
		if readErr != nil || !reflect.DeepEqual(original, leaf.record.Underlying) {
			return errors.Join(errors.New("underlying executable directory changed"), readErr)
		}
		current, openErr := leaf.ops.open()
		if openErr != nil {
			return openErr
		}
		actual, readErr := current.Identity()
		closeErr := current.Close()
		if readErr != nil || closeErr != nil || !reflect.DeepEqual(actual, original) {
			return errors.Join(errors.New("underlying executable path changed"), readErr, closeErr)
		}
		if err = leaf.ops.remove(); err != nil {
			return err
		}
		leaf.record.DirectoryRemoved = true
	}
	return nil
}

// nativeExecLeafOps binds mutations to the fixed fixture path after namespace ownership.
func nativeExecLeafOps() execLeafOps {
	return execLeafOps{
		mkdir:  func() error { return os.Mkdir(execLeafPath, 0755) },
		remove: func() error { return os.Remove(execLeafPath) },
		open:   openExecLeafDirectory, mount: unix.Mount, unmount: unix.Unmount,
		mountinfo: func() ([]byte, error) { return kernelFile("/proc/thread-self/mountinfo", unix.PROC_SUPER_MAGIC, 8<<20) },
	}
}

// nativeExecLeafFile retains an actual original directory FD, never a recovered number.
type nativeExecLeafFile struct{ file *os.File }

// openExecLeafDirectory refuses symlink substitution at the fixed owned leaf.
func openExecLeafDirectory() (execLeafFile, error) {
	fd, err := unix.Open(execLeafPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return &nativeExecLeafFile{file: os.NewFile(uintptr(fd), execLeafPath)}, nil
}

// Identity combines fstat/statx/fstatfs from the same retained original descriptor.
func (file *nativeExecLeafFile) Identity() (execLeafIdentity, error) {
	var st unix.Stat_t
	var sx, sxu unix.Statx_t
	var fs unix.Statfs_t
	fd := int(file.file.Fd())
	if err := unix.Fstat(fd, &st); err != nil {
		return execLeafIdentity{}, err
	}
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &sx); err != nil {
		return execLeafIdentity{}, err
	}
	if sx.Mask&unix.STATX_MNT_ID == 0 {
		return execLeafIdentity{}, errors.New("executable mount ID unavailable")
	}
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID_UNIQUE, &sxu); err != nil {
		return execLeafIdentity{}, err
	}
	if sxu.Mask&unix.STATX_MNT_ID_UNIQUE == 0 || sxu.Mnt_id == 0 {
		return execLeafIdentity{}, errors.New("executable unique mount ID unavailable")
	}
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return execLeafIdentity{}, err
	}
	return execLeafIdentity{Device: uint64(st.Dev), Inode: st.Ino, MountID: sx.Mnt_id, UniqueMountID: sxu.Mnt_id, UID: st.Uid, GID: st.Gid, Mode: st.Mode, Magic: fs.Type, Flags: fs.Flags, Bytes: fs.Blocks * uint64(fs.Bsize), Inodes: fs.Files}, nil
}

// WriteBinary creates exactly one hash-bound executable relative to the mounted FD.
func (file *nativeExecLeafFile) WriteBinary(raw []byte) (err error) {
	fd, err := unix.Openat(int(file.file.Fd()), "executor", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0700)
	if err != nil {
		return err
	}
	output := os.NewFile(uintptr(fd), "fixture-executor")
	defer func() { err = errors.Join(err, output.Close()) }()
	if _, err = output.Write(raw); err != nil {
		return err
	}
	if err = output.Chmod(0755); err != nil {
		return err
	}
	return output.Sync()
}

// BinarySHA256 validates the only executable's root ownership and complete bytes.
func (file *nativeExecLeafFile) BinarySHA256() (digest string, err error) {
	fd, err := unix.Openat(int(file.file.Fd()), "executor", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	input := os.NewFile(uintptr(fd), "fixture-executor")
	defer func() { err = errors.Join(err, input.Close()) }()
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return "", err
	}
	if st.Mode != unix.S_IFREG|0755 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > execLeafBytes {
		return "", errors.New("invalid executable leaf binary ownership/type/size")
	}
	raw, err := boundedRead(input, execLeafBytes)
	if err != nil {
		return "", err
	}
	return hashBytes(raw), nil
}

// Close consumes the owned descriptor once and exposes the actual close error.
func (file *nativeExecLeafFile) Close() error { return file.file.Close() }
