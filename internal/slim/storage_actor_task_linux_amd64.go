//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// storageActorTaskOwner preserves the original PID1 thread proc directory
// across root switches. It never mounts an ancestor proc view into the image.
// Its fresh mountinfo reads are diagnostic observations, not reopening rights.
type storageActorTaskOwner struct {
	file      *os.File
	original  quotaPinIdentity
	proc      quotaPinIdentity
	tid       int
	start     uint64
	namespace uint64
	ops       storageActorTaskOps
	uncertain error
}

// storageActorTaskOps isolates read-only proc and Close boundaries for ordinary
// fault tests. Only the PID1 role constructs the production implementation.
type storageActorTaskOps struct {
	tid           func() int
	child         func(*os.File, string, int) (*os.File, error)
	identity      func(*os.File) (quotaPinIdentity, error)
	read          func(*os.File, int) ([]byte, error)
	namespaceType func(*os.File) (int, error)
	close         func(*os.File) error
}

// systemStorageActorTask follows only the fixed kernel root/ns magic links;
// every ordinary directory and scalar leaf is opened with NOFOLLOW.
func systemStorageActorTask() storageActorTaskOps {
	return storageActorTaskOps{
		tid: unix.Gettid,
		child: func(parent *os.File, name string, flags int) (*os.File, error) {
			fd, err := unix.Openat(int(parent.Fd()), name, flags|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(fd), "actor-original-task-leaf"), nil
		},
		identity: readQuotaPinIdentity,
		read: func(file *os.File, limit int) ([]byte, error) {
			raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
			if len(raw) > limit {
				return nil, errors.New("actor task scalar exceeds bound")
			}
			return raw, err
		},
		namespaceType: func(file *os.File) (int, error) { return unix.IoctlRetInt(int(file.Fd()), unix.NS_GET_NSTYPE) },
		close:         func(file *os.File) error { return file.Close() },
	}
}

// retainStorageActorTask safely walks the actual fresh proc owner to this
// locked PID1 thread. Returned partial ownership must be consumed exactly once;
// no failed observation can be retried as a new source of cleanup authority.
func retainStorageActorTask(ctx context.Context, proc *storageActorProcOwner, ops storageActorTaskOps) (owner *storageActorTaskOwner, resultErr error) {
	owner = &storageActorTaskOwner{ops: ops}
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	if ctx == nil || ctx.Err() != nil || proc == nil || proc.mounted == nil || proc.uncertain != nil || proc.removalAttempted || ops.tid == nil || ops.child == nil || ops.identity == nil || ops.read == nil || ops.namespaceType == nil || ops.close == nil {
		return owner, errors.New("actor original task unavailable")
	}
	owner.tid = ops.tid()
	owner.namespace = proc.evidence.Namespace
	owner.proc = proc.evidence.Mounted
	if owner.tid <= 0 || owner.namespace == 0 || !validStorageActorProcIdentity(owner.proc) {
		return owner, errors.New("actor original task binding incomplete")
	}
	actual, err := ops.identity(proc.mounted)
	if err != nil || actual != owner.proc {
		return owner, errors.Join(errors.New("actor task proc original changed"), err)
	}
	parent := proc.mounted
	var temporary []*os.File
	defer func() {
		for i := len(temporary) - 1; i >= 0; i-- {
			resultErr = errors.Join(resultErr, ops.close(temporary[i]))
		}
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	for _, name := range []string{"1", "task", strconv.Itoa(owner.tid)} {
		next, err := ops.child(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW)
		if err != nil {
			return owner, err
		}
		temporary = append(temporary, next)
		id, err := ops.identity(next)
		if err != nil || !storageActorTaskDirectory(id, owner.proc) {
			return owner, errors.Join(errors.New("actor task directory is not the original proc object"), err)
		}
		parent = next
	}
	owner.file = parent
	temporary = temporary[:len(temporary)-1]
	owner.original, err = ops.identity(owner.file)
	if err != nil {
		return owner, err
	}
	raw, err := owner.scalar("stat", 8192)
	if err != nil {
		return owner, err
	}
	tid, start, err := parseStorageActorTaskStat(raw)
	if err != nil || tid != owner.tid {
		return owner, errors.Join(errors.New("actor proc task identity differs"), err)
	}
	owner.start = start
	if err := owner.verify(ctx); err != nil {
		return owner, err
	}
	return owner, nil
}

// storageActorTaskDirectory requires the same original proc mount, root owner
// and an unwritable directory; records cannot authorize another mount or type.
func storageActorTaskDirectory(id, proc quotaPinIdentity) bool {
	return id.Device == proc.Device && id.MountID == proc.MountID && id.UniqueMountID == proc.UniqueMountID && id.Magic == unix.PROC_SUPER_MAGIC && id.Inode != 0 && id.Mode&unix.S_IFMT == unix.S_IFDIR && id.Mode&0022 == 0 && id.UID == 0 && id.GID == 0
}

// scalar opens a new fixed proc leaf so every read starts at offset zero. Both
// pre/post identities and the one consuming Close must succeed.
func (owner *storageActorTaskOwner) scalar(name string, limit int) (raw []byte, resultErr error) {
	if owner == nil || owner.file == nil || owner.uncertain != nil || (name != "stat" && name != "mountinfo") {
		return nil, errors.New("actor task scalar unavailable")
	}
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
			raw = nil
		}
	}()
	file, err := owner.ops.child(owner.file, name, unix.O_RDONLY|unix.O_NOFOLLOW)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, owner.ops.close(file)) }()
	before, err := owner.ops.identity(file)
	if err != nil {
		return nil, err
	}
	if before.Device != owner.proc.Device || before.MountID != owner.proc.MountID || before.UniqueMountID != owner.proc.UniqueMountID || before.Magic != unix.PROC_SUPER_MAGIC || before.Mode != unix.S_IFREG|0444 || before.UID != 0 || before.GID != 0 || before.Inode == 0 {
		return nil, errors.New("actor task scalar type or original differs")
	}
	raw, err = owner.ops.read(file, limit)
	if err != nil {
		return nil, err
	}
	after, err := owner.ops.identity(file)
	if err != nil || after != before {
		return nil, errors.Join(errors.New("actor task scalar changed during read"), err)
	}
	return raw, nil
}

// parseStorageActorTaskStat binds the kernel task ID and start ticks, rejecting
// zombies and malformed stat records without trusting comm's parentheses.
func parseStorageActorTaskStat(raw []byte) (int, uint64, error) {
	line := strings.TrimSpace(string(raw))
	open := strings.IndexByte(line, '(')
	close := strings.LastIndexByte(line, ')')
	if open <= 0 || close <= open {
		return 0, 0, errors.New("actor task stat is incomplete")
	}
	tid, err := strconv.Atoi(strings.TrimSpace(line[:open]))
	fields := strings.Fields(line[close+1:])
	if err != nil || tid <= 0 || len(fields) < 20 || len(fields[0]) != 1 || strings.ContainsAny(fields[0], "ZXx") {
		return 0, 0, errors.New("actor task stat is not live")
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 {
		return 0, 0, errors.New("actor task start time invalid")
	}
	return tid, start, nil
}

// verify binds the retained directory, current locked thread and original
// mount namespace. Any temporary Close uncertainty permanently taints it.
func (owner *storageActorTaskOwner) verify(ctx context.Context) (resultErr error) {
	if owner == nil {
		return errors.New("missing actor task owner")
	}
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	if ctx == nil || ctx.Err() != nil || owner.uncertain != nil || owner.file == nil || owner.start == 0 || owner.ops.tid() != owner.tid {
		return errors.New("actor task owner unavailable or wrong thread")
	}
	actual, err := owner.ops.identity(owner.file)
	if err != nil || actual != owner.original {
		return errors.Join(errors.New("actor original task directory changed"), err)
	}
	raw, err := owner.scalar("stat", 8192)
	if err != nil {
		return err
	}
	tid, start, err := parseStorageActorTaskStat(raw)
	if err != nil || tid != owner.tid || start != owner.start {
		return errors.Join(errors.New("actor original task changed"), err)
	}
	file, err := owner.ops.child(owner.file, "ns/mnt", unix.O_RDONLY)
	if err != nil {
		return err
	}
	id, readErr := owner.ops.identity(file)
	kind, kindErr := owner.ops.namespaceType(file)
	closeErr := owner.ops.close(file)
	if readErr != nil || kindErr != nil || closeErr != nil || id.Inode != owner.namespace || id.Magic != unix.NSFS_MAGIC || kind != unix.CLONE_NEWNS {
		return errors.Join(errors.New("actor original task namespace changed"), readErr, kindErr, closeErr)
	}
	return ctx.Err()
}

// mounts reads through the original task even while the image has no /proc.
// It verifies the task on both sides and accepts only complete private rows.
func (owner *storageActorTaskOwner) mounts(ctx context.Context) (raw []byte, resultErr error) {
	if err := owner.verify(ctx); err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
			raw = nil
		}
	}()
	raw, err := owner.scalar("mountinfo", 8<<20)
	if err != nil {
		return nil, err
	}
	if err := verifyQuotaPinPrivate(raw); err != nil {
		return nil, err
	}
	if err := owner.verify(ctx); err != nil {
		return nil, err
	}
	return raw, nil
}

// root opens only the fixed kernel task-root magic link and checks the actual
// root inode; the caller owns the returned descriptor even on later errors.
func (owner *storageActorTaskOwner) root(ctx context.Context) (file *os.File, resultErr error) {
	if err := owner.verify(ctx); err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	file, err := owner.ops.child(owner.file, "root", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	if err := owner.verify(ctx); err != nil {
		return file, err
	}
	return file, nil
}

// close consumes the original task FD once; successful Close after a previous
// uncertainty does not erase that uncertainty or prove proc can be unmounted.
func (owner *storageActorTaskOwner) close() (resultErr error) {
	if owner == nil {
		return nil
	}
	file := owner.file
	owner.file = nil
	if file != nil {
		resultErr = owner.ops.close(file)
		owner.uncertain = errors.Join(owner.uncertain, resultErr)
	}
	return errors.Join(owner.uncertain, resultErr)
}
