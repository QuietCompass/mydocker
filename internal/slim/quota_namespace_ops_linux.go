//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// quotaPinIdentity binds one same-boot original inode to both mount identifiers.
// Ext4 generation prevents same-inode replacement; reboot/rebind is unsupported.
type quotaPinIdentity struct {
	Device        uint64 `json:"device"`
	Inode         uint64 `json:"inode"`
	Generation    uint32 `json:"generation"`
	MountID       uint64 `json:"mount_id"`
	UniqueMountID uint64 `json:"unique_mount_id"`
	Mode          uint32 `json:"mode"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
	Magic         int64  `json:"magic"`
}

// quotaPinHost is the complete same-thread host observation used around effects.
type quotaPinHost struct {
	Boot      string
	Namespace isolation.MountNamespaceIdentity
	Mounts    []quotaPinMount
}

// quotaPinMount preserves the propagation and identity fields needed for pins.
type quotaPinMount struct {
	ID, Parent               uint64
	Device                   uint64
	Root, Target, Filesystem string
	Options, Optional        []string
}

// quotaPinOps separates real native effects from ordinary syscall-injection tests.
type quotaPinOps struct {
	openRoot   func(string) (*os.File, error)
	identity   func(*os.File) (quotaPinIdentity, error)
	namespace  func(*os.File) (isolation.MountNamespaceIdentity, error)
	host       func() (quotaPinHost, error)
	source     func(context.Context, quotaNamespaceIntent, func(*os.File) error) error
	clone      func(*os.File) (*os.File, error)
	attributes func(*os.File) error
	move       func(*os.File, *os.File) error
	temporary  func(*os.File) (*os.File, error)
	link       func(*os.File, *os.File, string) error
	close      func(*os.File) error
	sync       func(*os.File) error
	session    func(context.Context, *os.File, quotaNamespaceIntent, bool, func(context.Context, *isolation.BorrowedMountSession) error) error
}

// systemQuotaPinOps returns real descriptor-based operations without running them.
func systemQuotaPinOps() quotaPinOps {
	return quotaPinOps{openRoot: openQuotaPinRoot, identity: readQuotaPinIdentity, namespace: readQuotaPinNamespace,
		host: readQuotaPinHost, source: withQuotaPinSource, clone: cloneQuotaPin, attributes: restrictQuotaPin,
		move: moveQuotaPin, temporary: temporaryQuotaPinFile, link: linkQuotaPinFile,
		close: func(f *os.File) error { return f.Close() }, sync: func(f *os.File) error { return f.Sync() }, session: runQuotaPinSession}
}

// openQuotaPinRoot walks root-owned non-writable ancestors without following links.
func openQuotaPinRoot(path string) (_ *os.File, resultErr error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("invalid quota pin root")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	current := os.NewFile(uintptr(fd), "quota-pin-root-walk")
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		var st unix.Stat_t
		if err = unix.Fstat(int(current.Fd()), &st); err != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			return nil, errors.Join(errors.New("unsafe quota pin ancestor"), err, current.Close())
		}
		next, openErr := unix.Openat(int(current.Fd()), part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		closeErr := current.Close()
		if openErr != nil || closeErr != nil {
			if next >= 0 {
				closeErr = errors.Join(closeErr, unix.Close(next))
			}
			return nil, errors.Join(openErr, closeErr)
		}
		current = os.NewFile(uintptr(next), "quota-pin-root")
	}
	return current, nil
}

// quotaPinIdentityKernel makes every identity syscall independently injectable.
type quotaPinIdentityKernel struct {
	fstat      func(int, *unix.Stat_t) error
	statx      func(int, string, int, int, *unix.Statx_t) error
	fstatfs    func(int, *unix.Statfs_t) error
	generation func(int) (int, error)
}

// readQuotaPinIdentity performs two complete reads to reject identity drift.
func readQuotaPinIdentity(file *os.File) (quotaPinIdentity, error) {
	return readQuotaPinIdentityWith(file, quotaPinIdentityKernel{unix.Fstat, unix.Statx, unix.Fstatfs,
		func(fd int) (int, error) { return unix.IoctlGetInt(fd, 0x80086603) }})
}

// readQuotaPinIdentityWith retains the Go file while reading original kernel facts.
func readQuotaPinIdentityWith(file *os.File, kernel quotaPinIdentityKernel) (out quotaPinIdentity, resultErr error) {
	if file == nil || kernel.fstat == nil || kernel.statx == nil || kernel.fstatfs == nil || kernel.generation == nil {
		return out, errors.New("missing quota pin identity operations")
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return out, err
	}
	var readErr error
	err = conn.Control(func(fd uintptr) {
		a, e := quotaPinIdentityOnce(int(fd), kernel)
		if e != nil {
			readErr = e
			return
		}
		b, e := quotaPinIdentityOnce(int(fd), kernel)
		if e != nil || a != b {
			readErr = errors.Join(errors.New("quota pin identity changed"), e)
			return
		}
		out = a
	})
	if err = errors.Join(err, readErr); err != nil {
		return quotaPinIdentity{}, err
	}
	return out, nil
}

// quotaPinIdentityOnce requires actual Linux 6.8 unique mount IDs, never fallback.
func quotaPinIdentityOnce(fd int, kernel quotaPinIdentityKernel) (quotaPinIdentity, error) {
	var st unix.Stat_t
	var x, unique unix.Statx_t
	var fs unix.Statfs_t
	if err := kernel.fstat(fd, &st); err != nil {
		return quotaPinIdentity{}, err
	}
	mask := unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_INO | unix.STATX_MNT_ID
	if err := kernel.statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, mask, &x); err != nil {
		return quotaPinIdentity{}, err
	}
	if err := kernel.statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID_UNIQUE, &unique); err != nil {
		return quotaPinIdentity{}, err
	}
	if err := kernel.fstatfs(fd, &fs); err != nil {
		return quotaPinIdentity{}, err
	}
	if x.Mask&uint32(mask) != uint32(mask) || unique.Mask&unix.STATX_MNT_ID_UNIQUE == 0 || st.Dev == 0 || st.Ino == 0 || x.Ino != st.Ino || x.Mode != uint16(st.Mode) || x.Uid != st.Uid || x.Gid != st.Gid || unix.Mkdev(x.Dev_major, x.Dev_minor) != uint64(st.Dev) || x.Mnt_id == 0 || unique.Mnt_id == 0 {
		return quotaPinIdentity{}, errors.New("incomplete quota pin identity")
	}
	result := quotaPinIdentity{Device: uint64(st.Dev), Inode: st.Ino, MountID: x.Mnt_id, UniqueMountID: unique.Mnt_id, Mode: st.Mode, UID: st.Uid, GID: st.Gid, Magic: fs.Type}
	if fs.Type == unix.EXT4_SUPER_MAGIC {
		generation, err := kernel.generation(fd)
		if err != nil {
			return quotaPinIdentity{}, err
		}
		result.Generation = uint32(generation)
	}
	return result, nil
}

// readQuotaPinNamespace requires an actual nsfs mount namespace, not a matching inode.
func readQuotaPinNamespace(file *os.File) (isolation.MountNamespaceIdentity, error) {
	var st unix.Stat_t
	var fs unix.Statfs_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		return isolation.MountNamespaceIdentity{}, err
	}
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil {
		return isolation.MountNamespaceIdentity{}, err
	}
	kind, err := unix.IoctlRetInt(int(file.Fd()), unix.NS_GET_NSTYPE)
	if err != nil || kind != unix.CLONE_NEWNS || fs.Type != unix.NSFS_MAGIC || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Ino == 0 || st.Dev == 0 {
		return isolation.MountNamespaceIdentity{}, errors.Join(errors.New("not an original mount namespace"), err)
	}
	return isolation.MountNamespaceIdentity{Device: uint64(st.Dev), Inode: st.Ino}, nil
}

// readQuotaPinBounded preserves read/close errors and caps trusted kernel payloads.
func readQuotaPinBounded(path string, maximum int64) (raw []byte, resultErr error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, f.Close())
		if resultErr != nil {
			raw = nil
		}
	}()
	raw, err = io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		return nil, errors.Join(errors.New("quota pin kernel read failed or oversized"), err)
	}
	return raw, nil
}

// readQuotaPinHost observes the calling locked thread instead of the process leader.
func readQuotaPinHost() (quotaPinHost, error) {
	boot, err := readQuotaPinBounded("/proc/sys/kernel/random/boot_id", 128)
	if err != nil {
		return quotaPinHost{}, err
	}
	f, err := os.Open("/proc/thread-self/ns/mnt")
	if err != nil {
		return quotaPinHost{}, err
	}
	ns, err := readQuotaPinNamespace(f)
	if err = errors.Join(err, f.Close()); err != nil {
		return quotaPinHost{}, err
	}
	raw, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		return quotaPinHost{}, err
	}
	mounts, err := parseQuotaPinMounts(raw)
	if err != nil {
		return quotaPinHost{}, err
	}
	return quotaPinHost{Boot: strings.TrimSpace(string(boot)), Namespace: ns, Mounts: mounts}, nil
}

// parseQuotaPinMounts rejects incomplete/ambiguous inventory before checking privacy.
func parseQuotaPinMounts(raw []byte) ([]quotaPinMount, error) {
	if len(raw) == 0 || len(raw) > 8<<20 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("incomplete quota pin mount inventory")
	}
	var result []quotaPinMount
	seen := map[uint64]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		fields := strings.Fields(line)
		sep := -1
		for i, v := range fields {
			if v == "-" {
				if sep != -1 {
					return nil, errors.New("ambiguous mount separator")
				}
				sep = i
			}
		}
		if sep < 6 || len(fields) != sep+4 {
			return nil, errors.New("invalid mount row")
		}
		id, e := strconv.ParseUint(fields[0], 10, 64)
		if e != nil || id == 0 || seen[id] {
			return nil, errors.New("invalid duplicate mount ID")
		}
		seen[id] = true
		parent, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || parent == 0 {
			return nil, errors.New("invalid mount parent ID")
		}
		dev := strings.Split(fields[2], ":")
		if len(dev) != 2 {
			return nil, errors.New("invalid mount device")
		}
		major, e1 := strconv.ParseUint(dev[0], 10, 32)
		minor, e2 := strconv.ParseUint(dev[1], 10, 32)
		if e1 != nil || e2 != nil {
			return nil, errors.New("invalid mount device numbers")
		}
		decode := func(v string) (string, error) {
			for _, pair := range [][2]string{{"\\040", " "}, {"\\011", "\t"}, {"\\012", "\n"}, {"\\134", "\\"}} {
				v = strings.ReplaceAll(v, pair[0], pair[1])
			}
			if strings.ContainsAny(v, "\x00\n\t") {
				return "", errors.New("unsafe mount field")
			}
			return v, nil
		}
		root, er := decode(fields[3])
		target, et := decode(fields[4])
		if er != nil || et != nil || !filepath.IsAbs(target) || filepath.Clean(target) != target {
			return nil, errors.New("invalid mount path")
		}
		result = append(result, quotaPinMount{ID: id, Parent: parent, Device: unix.Mkdev(uint32(major), uint32(minor)), Root: root, Target: target, Filesystem: fields[sep+1], Options: strings.Split(fields[5], ","), Optional: append([]string(nil), fields[6:sep]...)})
	}
	return result, nil
}

// verifyQuotaPinPrivate requires a complete inventory with no propagation edge;
// this does not prove that no quota overlay was inherited before pin birth.
func verifyQuotaPinPrivate(raw []byte) error {
	rows, err := parseQuotaPinMounts(raw)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if len(row.Optional) != 0 {
			return errors.New("quota target still has mount propagation")
		}
	}
	return nil
}

// cloneQuotaPin creates an invisible detached nsfs mount whose ID can be journaled.
func cloneQuotaPin(source *os.File) (*os.File, error) {
	fd, e := unix.OpenTree(int(source.Fd()), "", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_EMPTY_PATH)
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), "quota-detached-pin"), nil
}

// restrictQuotaPin applies fixed safe flags before the detached pin is published.
func restrictQuotaPin(tree *os.File) error {
	return unix.MountSetattr(int(tree.Fd()), "", unix.AT_EMPTY_PATH, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC, Attr_clr: unix.MOUNT_ATTR_RDONLY, Propagation: unix.MS_PRIVATE})
}

// moveQuotaPin attaches only the exact journaled tree and published leaf descriptors.
func moveQuotaPin(tree, target *os.File) error {
	return unix.MoveMount(int(tree.Fd()), "", int(target.Fd()), "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH)
}

// temporaryQuotaPinFile obtains an unnamed original inode before durable birth.
func temporaryQuotaPinFile(root *os.File) (*os.File, error) {
	fd, e := unix.Openat(int(root.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "quota-pin-unpublished")
	if e = f.Chmod(0600); e != nil {
		return nil, errors.Join(e, f.Close())
	}
	return f, nil
}

// linkQuotaPinFile publishes without replacing a foreign or existing name.
func linkQuotaPinFile(file, root *os.File, name string) error {
	return unix.Linkat(int(file.Fd()), "", int(root.Fd()), name, unix.AT_EMPTY_PATH)
}

// runQuotaPinSession never requires a live init after pin birth. Native preparation
// changes only the target tree to recursive private, then checks every mount row.
func runQuotaPinSession(ctx context.Context, ns *os.File, intent quotaNamespaceIntent, prepare bool, action func(context.Context, *isolation.BorrowedMountSession) error) error {
	return isolation.RunBorrowedMountNamespaceSession(ctx, isolation.NewSystemOps(), int(ns.Fd()), intent.Namespace, func(ctx context.Context, s *isolation.BorrowedMountSession) error {
		if err := s.WithRoot(ctx, intent.Root, func(int) error {
			if prepare {
				return unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
			}
			return nil
		}); err != nil {
			return err
		}
		private := func() error {
			raw, err := s.ReadMountInfo(ctx)
			if err != nil {
				return err
			}
			return verifyQuotaPinPrivate(raw)
		}
		if err := private(); err != nil {
			return err
		}
		var actionErr error
		if action != nil {
			actionErr = action(ctx, s)
		}
		return errors.Join(actionErr, private(), ctx.Err())
	})
}

// withQuotaPinSource borrows a real pidfd-verified original init namespace and
// rechecks its exact cgroup/root and process identity after the complete action.
func withQuotaPinSource(ctx context.Context, intent quotaNamespaceIntent, action func(*os.File) error) (resultErr error) {
	process, err := isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), intent.Init)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, process.Close()) }()
	pid, err := process.VerifiedPID(ctx)
	if err != nil {
		return err
	}
	group, err := openQuotaPinRoot(filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(intent.Init.CgroupPath, "/")))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, group.Close()) }()
	check := func() error {
		id, e := readQuotaPinIdentity(group)
		if e != nil || id != intent.Cgroup || id.Magic != unix.CGROUP2_SUPER_MAGIC {
			return errors.Join(errors.New("quota init cgroup identity differs"), e)
		}
		named, e := openQuotaPinRoot(filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(intent.Init.CgroupPath, "/")))
		if e != nil {
			return e
		}
		namedID, e := readQuotaPinIdentity(named)
		e = errors.Join(e, named.Close())
		if e != nil || namedID != intent.Cgroup {
			return errors.Join(errors.New("quota init cgroup named original differs"), e)
		}
		fd, e := unix.Openat(int(group.Fd()), "cgroup.procs", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), "quota-init-membership")
		raw, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		e = errors.Join(e, f.Close())
		if e != nil {
			return e
		}
		if e = verifyQuotaPinMembership(raw, pid); e != nil {
			return e
		}
		root, e := os.Open(fmt.Sprintf("/proc/%d/root", pid))
		if e != nil {
			return e
		}
		id, e = readQuotaPinIdentity(root)
		e = errors.Join(e, root.Close())
		if e != nil || intent.Root != (isolation.MountRootIdentity{Device: id.Device, Inode: id.Inode, MountID: id.MountID}) {
			return errors.Join(errors.New("quota init root differs"), e)
		}
		return process.Verify(ctx)
	}
	if err = check(); err != nil {
		return err
	}
	handle, err := isolation.OpenNamespaceHandle(ctx, process, isolation.NamespaceMount)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, handle.Close()) }()
	fd, evidence, err := handle.Duplicate(ctx)
	if err != nil {
		return err
	}
	ns := os.NewFile(uintptr(fd), "quota-original-init-ns")
	defer func() { resultErr = errors.Join(resultErr, ns.Close()) }()
	actual, err := readQuotaPinNamespace(ns)
	if err != nil || actual != intent.Namespace || evidence.Owner != intent.Init {
		return errors.Join(errors.New("quota init namespace differs"), err)
	}
	actionErr := action(ns)
	after, nsErr := readQuotaPinNamespace(ns)
	if nsErr == nil && after != actual {
		nsErr = errors.New("quota namespace descriptor changed")
	}
	return errors.Join(actionErr, nsErr, check(), ctx.Err())
}

// verifyQuotaPinMembership rejects truncation, malformed or duplicate process
// entries before accepting the original live init's membership.
func verifyQuotaPinMembership(raw []byte, pid int) error {
	if pid <= 0 || len(raw) == 0 || len(raw) > 1<<20 || raw[len(raw)-1] != '\n' {
		return errors.New("quota cgroup process inventory incomplete or oversized")
	}
	seen := map[int]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		value, err := strconv.Atoi(line)
		if err != nil || value <= 0 || strconv.Itoa(value) != line || seen[value] {
			return errors.New("quota cgroup process inventory malformed")
		}
		seen[value] = true
	}
	if !seen[pid] {
		return errors.New("quota init not in original cgroup")
	}
	return nil
}
