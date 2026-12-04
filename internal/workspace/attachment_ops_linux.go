//go:build linux

package workspace

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
)

// attachmentIdentity retains stable filesystem identity separately from both boot-local mount identifiers.
type attachmentIdentity struct {
	UUID          string `json:"uuid"`
	Inode         uint64 `json:"inode"`
	Generation    uint32 `json:"generation"`
	Device        uint64 `json:"device"`
	MountID       uint64 `json:"mount_id"`
	UniqueMountID uint64 `json:"unique_mount_id"`
	Mode          uint32 `json:"mode"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
	Magic         int64  `json:"magic"`
}

// pathIdentity projects only the existing state vocabulary; the private journal separately retains the non-reused identifier.
func (i attachmentIdentity) pathIdentity() ownership.WorkspacePathIdentity {
	return ownership.WorkspacePathIdentity{Device: i.Device, Inode: i.Inode, MountID: i.MountID}
}

// attachmentHost is a same-thread observation of the daemon namespace and complete mount inventory.
type attachmentHost struct {
	Boot      string
	Namespace ownership.WorkspaceNamespaceIdentity
	Mounts    []attachmentMount
}

// attachmentMount is a strict mountinfo record, including propagation and source-root facts that may not be discarded.
type attachmentMount struct {
	ID, Parent, Device               uint64
	Root, Target, Filesystem, Source string
	Options, Super, Optional         []string
}

// attachmentOps makes every privileged operation replaceable in ordinary tests; production defaults issue actual descriptor-based Linux syscalls.
type attachmentOps struct {
	namespace  func(int) (ownership.WorkspaceNamespaceIdentity, error)
	identity   func(*os.File) (attachmentIdentity, error)
	host       func() (attachmentHost, error)
	clone      func(*os.File) (*os.File, error)
	attributes func(*os.File, bool, bool) error
	move       func(*os.File, *os.File) error
	unmount    func(string) error
	temporary  func(*os.File) (*os.File, error)
	link       func(*os.File, *os.File, string) error
	sync       func(*os.File) error
	close      func(*os.File) error
	session    func(context.Context, *os.File, ownership.WorkspaceNamespaceIdentity, ownership.WorkspacePathIdentity, func(int, func() ([]attachmentMount, error)) error) error
}

// systemAttachmentOps installs Linux primitives without executing any privileged operation during package initialization.
func systemAttachmentOps() attachmentOps {
	return attachmentOps{
		identity: readAttachmentIdentity, namespace: readAttachmentNamespaceFD, host: readAttachmentHost, clone: cloneAttachmentTree, attributes: setAttachmentAttributes, move: moveAttachmentTree,
		unmount: func(path string) error { return unix.Unmount(path, unix.UMOUNT_NOFOLLOW) }, temporary: temporaryAttachmentFile, link: linkAttachmentFile,
		sync: func(f *os.File) error { return f.Sync() }, close: func(f *os.File) error { return f.Close() }, session: runAttachmentSession,
	}
}

// readAttachmentIdentity cross-checks stat APIs twice on one retained FD and reads ext4 generation only on readable ext4 handles.
func readAttachmentIdentity(file *os.File) (attachmentIdentity, error) {
	if file == nil || runtime.GOARCH != "amd64" {
		return attachmentIdentity{}, errors.New("workspace attachment requires Linux amd64 descriptor")
	}
	return readAttachmentIdentityWithKernel(file, directoryIdentityKernel{fstat: unix.Fstat, statx: unix.Statx, fstatfs: unix.Fstatfs, flags: directoryDescriptorFlags, ioctl: directoryIdentityIoctl})
}

// readAttachmentIdentityWithKernel injects every raw readback syscall while retaining the real os.File lifetime contract.
func readAttachmentIdentityWithKernel(file *os.File, kernel directoryIdentityKernel) (attachmentIdentity, error) {
	if file == nil || kernel.fstat == nil || kernel.statx == nil || kernel.fstatfs == nil || kernel.flags == nil || kernel.ioctl == nil {
		return attachmentIdentity{}, ErrUnknown
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return attachmentIdentity{}, err
	}
	var out attachmentIdentity
	var actionErr error
	err = conn.Control(func(fd uintptr) {
		a, e := attachmentIdentityOnce(int(fd), kernel)
		if e != nil {
			actionErr = e
			return
		}
		b, e := attachmentIdentityOnce(int(fd), kernel)
		if e != nil {
			actionErr = e
			return
		}
		if a != b {
			actionErr = ErrUnknown
			return
		}
		out = a
	})
	if err = errors.Join(err, actionErr); err != nil {
		return attachmentIdentity{}, err
	}
	return out, nil
}

// attachmentIdentityOnce requires both legacy and Linux 6.8 unique mount identifiers without interpreting an O_PATH handle as ioctl-capable.
func attachmentIdentityOnce(fd int, kernel directoryIdentityKernel) (attachmentIdentity, error) {
	var s unix.Stat_t
	var x, u unix.Statx_t
	var fs unix.Statfs_t
	if err := kernel.fstat(fd, &s); err != nil {
		return attachmentIdentity{}, err
	}
	mask := unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_INO | unix.STATX_MNT_ID
	if err := kernel.statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, mask, &x); err != nil {
		return attachmentIdentity{}, err
	}
	if err := kernel.statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID_UNIQUE, &u); err != nil {
		return attachmentIdentity{}, err
	}
	if err := kernel.fstatfs(fd, &fs); err != nil {
		return attachmentIdentity{}, err
	}
	if x.Mask&uint32(mask) != uint32(mask) || u.Mask&unix.STATX_MNT_ID_UNIQUE == 0 || x.Mnt_id == 0 || u.Mnt_id == 0 || s.Ino == 0 || s.Dev == 0 || x.Ino != s.Ino || x.Mode != uint16(s.Mode) || x.Uid != s.Uid || x.Gid != s.Gid || unix.Mkdev(x.Dev_major, x.Dev_minor) != uint64(s.Dev) {
		return attachmentIdentity{}, ErrUnknown
	}
	result := attachmentIdentity{Inode: s.Ino, Device: uint64(s.Dev), MountID: x.Mnt_id, UniqueMountID: u.Mnt_id, Mode: s.Mode, UID: s.Uid, GID: s.Gid, Magic: fs.Type}
	flags, err := kernel.flags(fd)
	if err != nil {
		return attachmentIdentity{}, err
	}
	if fs.Type == unix.EXT4_SUPER_MAGIC && flags&unix.O_PATH == 0 {
		uuid, err := readExt4DirectoryUUID(fd, kernel.ioctl)
		if err != nil {
			return attachmentIdentity{}, err
		}
		var g [4]byte
		if err = kernel.ioctl(fd, ext4GetInodeGeneration, g[:]); err != nil {
			return attachmentIdentity{}, err
		}
		result.UUID = hex.EncodeToString(uuid[:])
		result.Generation = binary.LittleEndian.Uint32(g[:])
	}
	return result, nil
}

// attachmentReadBounded reads fixed trusted kernel files completely and preserves Close failures.
func attachmentReadBounded(path string, limit int64) (data []byte, resultErr error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, f.Close())
		if resultErr != nil {
			data = nil
		}
	}()
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrUnknown
	}
	return data, nil
}

// readAttachmentHost obtains actual boot and same-thread namespace facts; callers hold an OS-thread lock for the whole host operation.
func readAttachmentHost() (attachmentHost, error) {
	boot, err := attachmentReadBounded("/proc/sys/kernel/random/boot_id", 128)
	if err != nil {
		return attachmentHost{}, err
	}
	f, err := os.Open("/proc/thread-self/ns/mnt")
	if err != nil {
		return attachmentHost{}, err
	}
	ns, err := readAttachmentNamespace(f)
	err = errors.Join(err, f.Close())
	if err != nil {
		return attachmentHost{}, err
	}
	raw, err := attachmentReadBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		return attachmentHost{}, err
	}
	mounts, err := parseAttachmentMounts(raw)
	if err != nil {
		return attachmentHost{}, err
	}
	b := strings.TrimSuffix(string(boot), "\n")
	if len(b) != 36 || b[8] != '-' || b[13] != '-' || b[18] != '-' || b[23] != '-' {
		return attachmentHost{}, ErrUnknown
	}
	return attachmentHost{Boot: b, Namespace: ns, Mounts: mounts}, nil
}

// readAttachmentNamespace verifies an actual readable nsfs mount-namespace descriptor rather than a regular file with a matching inode.
func readAttachmentNamespace(f *os.File) (ownership.WorkspaceNamespaceIdentity, error) {
	return readAttachmentNamespaceFD(int(f.Fd()))
}

// readAttachmentNamespaceFD borrows a raw descriptor without installing an os.File finalizer that could close its caller's FD.
func readAttachmentNamespaceFD(fd int) (ownership.WorkspaceNamespaceIdentity, error) {
	var s unix.Stat_t
	var fs unix.Statfs_t
	if err := unix.Fstat(fd, &s); err != nil {
		return ownership.WorkspaceNamespaceIdentity{}, err
	}
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return ownership.WorkspaceNamespaceIdentity{}, err
	}
	kind, err := unix.IoctlRetInt(fd, unix.NS_GET_NSTYPE)
	if err != nil {
		return ownership.WorkspaceNamespaceIdentity{}, err
	}
	if fs.Type != unix.NSFS_MAGIC || kind != unix.CLONE_NEWNS || s.Mode&unix.S_IFMT != unix.S_IFREG || s.Ino == 0 || s.Dev == 0 {
		return ownership.WorkspaceNamespaceIdentity{}, ErrUnknown
	}
	return ownership.WorkspaceNamespaceIdentity{Device: uint64(s.Dev), Inode: s.Ino}, nil
}

// cloneAttachmentTree creates a nonrecursive detached mount before namespace entry; nsfs is the kernel's explicit source-namespace exception.
func cloneAttachmentTree(source *os.File) (*os.File, error) {
	fd, err := unix.OpenTree(int(source.Fd()), "", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_EMPTY_PATH)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "workspace-detached"), nil
}

// setAttachmentAttributes restricts the detached mount before visibility and never alters a shared host source mount.
func setAttachmentAttributes(tree *os.File, readOnly, pin bool) error {
	set := uint64(unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV)
	clear := uint64(0)
	if readOnly {
		set |= unix.MOUNT_ATTR_RDONLY
	} else {
		clear |= unix.MOUNT_ATTR_RDONLY
	}
	if pin {
		set |= unix.MOUNT_ATTR_NOEXEC
	}
	return unix.MountSetattr(int(tree.Fd()), "", unix.AT_EMPTY_PATH, &unix.MountAttr{Attr_set: set, Attr_clr: clear, Propagation: unix.MS_PRIVATE})
}

// moveAttachmentTree attaches only two held descriptors and never resolves a caller-supplied path.
func moveAttachmentTree(tree, target *os.File) error {
	return unix.MoveMount(int(tree.Fd()), "", int(target.Fd()), "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH)
}

// temporaryAttachmentFile obtains an unnamed inode whose identity can be journaled before it acquires a pathname.
func temporaryAttachmentFile(root *os.File) (*os.File, error) {
	fd, err := unix.Openat(int(root.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "workspace-unpublished")
	if err = f.Chmod(0o600); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// linkAttachmentFile publishes a fully initialized anonymous inode without replacing an existing name.
func linkAttachmentFile(file, root *os.File, name string) error {
	return unix.Linkat(int(file.Fd()), "", int(root.Fd()), name, unix.AT_EMPTY_PATH)
}

// runAttachmentSession borrows the pinned namespace on a disposable thread and checks an independently supplied root before acting.
func runAttachmentSession(ctx context.Context, ns *os.File, id ownership.WorkspaceNamespaceIdentity, root ownership.WorkspacePathIdentity, action func(int, func() ([]attachmentMount, error)) error) error {
	return isolation.RunBorrowedMountNamespaceSession(ctx, isolation.NewSystemOps(), int(ns.Fd()), isolation.MountNamespaceIdentity{Device: id.Device, Inode: id.Inode}, func(ctx context.Context, s *isolation.BorrowedMountSession) error {
		use := func(fd int) error {
			return action(fd, func() ([]attachmentMount, error) {
				raw, err := s.ReadMountInfo(ctx)
				if err != nil {
					return nil, err
				}
				return parseAttachmentMounts(raw)
			})
		}
		if view, ok := ctx.Value(retiredExecutorViewKey{}).(retiredExecutorView); ok {
			return withReapedOverlay(ctx, s, view, root, use)
		}
		return s.WithRoot(ctx, isolation.MountRootIdentity{Device: root.Device, Inode: root.Inode, MountID: root.MountID}, use)
	})
}

// parseAttachmentMounts rejects partial inventories, duplicate IDs and ambiguous fields while retaining all propagation tags.
func parseAttachmentMounts(raw []byte) ([]attachmentMount, error) {
	if len(raw) == 0 || len(raw) > 8<<20 || raw[len(raw)-1] != '\n' || strings.ContainsRune(string(raw), 0) {
		return nil, ErrUnknown
	}
	seen := map[uint64]bool{}
	out := []attachmentMount{}
	hasRoot := false
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if len(line) > 1<<20 {
			return nil, ErrUnknown
		}
		f := strings.Split(line, " ")
		sep := -1
		for i, v := range f {
			if v == "" {
				return nil, ErrUnknown
			}
			if v == "-" {
				if sep >= 0 {
					return nil, ErrUnknown
				}
				sep = i
			}
		}
		if sep < 6 || len(f) != sep+4 {
			return nil, ErrUnknown
		}
		id, e := strconv.ParseUint(f[0], 10, 64)
		parent, pe := strconv.ParseUint(f[1], 10, 64)
		dev := strings.Split(f[2], ":")
		if e != nil || pe != nil || id == 0 || parent == 0 || seen[id] || len(dev) != 2 {
			return nil, ErrUnknown
		}
		seen[id] = true
		major, e := strconv.ParseUint(dev[0], 10, 32)
		minor, me := strconv.ParseUint(dev[1], 10, 32)
		if e != nil || me != nil {
			return nil, ErrUnknown
		}
		root, e := decodeAttachmentMountField(f[3])
		if e != nil {
			return nil, e
		}
		target, e := decodeAttachmentMountField(f[4])
		if e != nil {
			return nil, e
		}
		source, e := decodeAttachmentMountField(f[sep+2])
		if e != nil {
			return nil, e
		}
		if !strings.HasPrefix(target, "/") {
			return nil, ErrUnknown
		}
		options, e := attachmentOptions(f[5])
		if e != nil {
			return nil, e
		}
		super, e := attachmentOptions(f[sep+3])
		if e != nil {
			return nil, e
		}
		if target == "/" {
			hasRoot = true
		}
		out = append(out, attachmentMount{ID: id, Parent: parent, Device: unix.Mkdev(uint32(major), uint32(minor)), Root: root, Target: target, Filesystem: f[sep+1], Source: source, Options: options, Super: super, Optional: append([]string(nil), f[6:sep]...)})
	}
	if !hasRoot {
		return nil, ErrUnknown
	}
	return out, nil
}

// decodeAttachmentMountField decodes only documented octal escaping without accepting NUL or malformed sequences.
func decodeAttachmentMountField(value string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' {
			b.WriteByte(value[i])
			continue
		}
		if i+3 >= len(value) {
			return "", ErrUnknown
		}
		v, e := strconv.ParseUint(value[i+1:i+4], 8, 8)
		if e != nil || v == 0 {
			return "", ErrUnknown
		}
		b.WriteByte(byte(v))
		i += 3
	}
	return b.String(), nil
}

// attachmentOptions preserves exact tokens and rejects duplicate keys rather than normalizing foreign flags away.
func attachmentOptions(value string) ([]string, error) {
	out := strings.Split(value, ",")
	seen := map[string]bool{}
	for _, v := range out {
		k, _, _ := strings.Cut(v, "=")
		if k == "" || seen[k] {
			return nil, ErrUnknown
		}
		seen[k] = true
	}
	return out, nil
}

// attachmentHas compares complete option tokens without substring authority.
func attachmentHas(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

// attachmentPrivate rejects every optional propagation tag; this first backend intentionally accepts only a private, non-idmapped fixed policy.
func attachmentPrivate(m attachmentMount) bool { return len(m.Optional) == 0 }

// attachmentUnder compares decoded mount paths on component boundaries.
func attachmentUnder(path, root string) bool {
	return path == root || strings.HasPrefix(path, strings.TrimSuffix(root, "/")+"/")
}

// attachmentMountAt requires a unique exact target, rejecting stacked mounts instead of choosing the top record.
func attachmentMountAt(mounts []attachmentMount, target string) (attachmentMount, bool, error) {
	var result attachmentMount
	found := false
	for _, m := range mounts {
		if m.Target == target {
			if found {
				return attachmentMount{}, false, fmt.Errorf("%w: stacked target", ErrUnknown)
			}
			found = true
			result = m
		}
	}
	return result, found, nil
}
