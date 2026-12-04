//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"io"
	"os"
	"sort"
	"strconv"

	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
	"mydocker/internal/ownership"
	"mydocker/internal/storagequota"
)

const ioRuntimeFDLimit = 1024

// ioRuntimeOps isolates only read/close operations for ordinary fault tests;
// production never obtains a directory identity from a path string alone.
type ioRuntimeOps struct {
	identity  func(*os.File) (iobinding.ObjectIdentity, error)
	directory func(*os.File) (storagequota.DirectoryObservation, error)
	close     func(*os.File) error
}

// actualIORuntimeOps binds every identity to descriptor-based kernel reads.
func actualIORuntimeOps() ioRuntimeOps {
	return ioRuntimeOps{identity: iobinding.ReadObjectIdentity, directory: storagequota.ObserveDirectory, close: func(f *os.File) error { return f.Close() }}
}

// ioRuntimeLease holds the init's real original, its proc FD table, and a
// borrowed host alias until the final gate. Closed/error state is sticky.
type ioRuntimeLease struct {
	original, alias, table *os.File
	proc                   []*os.File
	procIdentity           []iobinding.ObjectIdentity
	name                   string
	expected               ownership.IOObjectIdentity
	join                   ownership.IORuntimeJoin
	openOriginal           func(string) (*os.File, error)
	guard                  func(context.Context) error
	ops                    ioRuntimeOps
	closed                 bool
	closeErr               error
	verifyErr              error
}

// openIORuntimeLease resolves only an authenticated original init's kernel FD
// table. Numeric names select candidates, never authority: a selected directory
// must equal the full ACK object and join the held host alias through actual
// ext4 UUID/generation. All owned descriptors survive until Close.
func openIORuntimeLease(ctx context.Context, process launcherProcessHandle, alias *os.File, expected ownership.IOObjectIdentity, namespaceGuard func(context.Context) error) (lease *ioRuntimeLease, resultErr error) {
	lease = &ioRuntimeLease{alias: alias, expected: expected, ops: actualIORuntimeOps()}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, lease.Close())
			lease = nil
		}
	}()
	lease.guard = func(ctx context.Context) error {
		if err := process.Verify(ctx); err != nil {
			return err
		}
		return namespaceGuard(ctx)
	}
	if err := lease.guard(ctx); err != nil {
		return lease, err
	}
	pid, err := process.VerifiedPID(ctx)
	if err != nil {
		return lease, err
	}
	root, err := unix.Open("/proc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return lease, err
	}
	lease.proc = append(lease.proc, os.NewFile(uintptr(root), "io-original-proc"))
	for _, name := range []string{strconv.Itoa(pid), "fd"} {
		last := lease.proc[len(lease.proc)-1]
		fd, err := unix.Openat2(int(last.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
		if err != nil {
			return lease, err
		}
		lease.proc = append(lease.proc, os.NewFile(uintptr(fd), "io-original-proc-"+name))
	}
	for _, file := range lease.proc {
		var fs unix.Statfs_t
		if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil {
			return lease, err
		}
		if fs.Type != unix.PROC_SUPER_MAGIC {
			return lease, errors.New("I/O original descriptor table is not procfs")
		}
		identity, err := lease.ops.identity(file)
		if err != nil {
			return lease, err
		}
		if identity.Mode&unix.S_IFMT != unix.S_IFDIR {
			return lease, errors.New("I/O original proc identity is not a directory")
		}
		lease.procIdentity = append(lease.procIdentity, identity)
	}
	lease.table = lease.proc[len(lease.proc)-1]
	lease.openOriginal = lease.openProcOriginal
	names, err := lease.table.Readdirnames(ioRuntimeFDLimit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return lease, err
	}
	lease.original, lease.name, err = retainIORuntimeOriginal(names, lease.openOriginal, lease.ops, expected)
	if err != nil {
		return lease, err
	}
	lease.join, err = readIORuntimeJoin(lease.original, alias, expected, lease.ops)
	if err != nil {
		return lease, err
	}
	return lease, lease.Verify(ctx)
}

// openProcOriginal deliberately follows one kernel-generated proc FD magic link
// beneath the already-held original table. O_DIRECTORY|O_NONBLOCK prevents
// opening a stream/device as a useful candidate; no caller path is accepted.
func (lease *ioRuntimeLease) openProcOriginal(name string) (*os.File, error) {
	fd, err := unix.Openat(int(lease.table.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "io-original-init-directory"), nil
}

// retainIORuntimeOriginal bounds and canonicalizes the kernel table inventory,
// admitting duplicate descriptors only when they match the same complete ACK
// object. Extra aliases are closed; missing, foreign, or read errors fail closed.
func retainIORuntimeOriginal(names []string, open func(string) (*os.File, error), ops ioRuntimeOps, expected ownership.IOObjectIdentity) (original *os.File, name string, resultErr error) {
	defer func() {
		if resultErr != nil && original != nil {
			resultErr = errors.Join(resultErr, ops.close(original))
			original = nil
		}
	}()
	if open == nil || ops.identity == nil || ops.close == nil || len(names) > ioRuntimeFDLimit || expected.Validate() != nil {
		return nil, "", errors.New("I/O original FD inventory exceeds bound or lacks ACK")
	}
	numbers := make([]int, 0, len(names))
	seen := map[int]bool{}
	for _, entry := range names {
		number, err := strconv.Atoi(entry)
		if err != nil || number < 0 || strconv.Itoa(number) != entry || seen[number] {
			return nil, "", errors.New("I/O original FD inventory is ambiguous")
		}
		seen[number] = true
		if number >= 3 {
			numbers = append(numbers, number)
		}
	}
	sort.Ints(numbers)
	for _, number := range numbers {
		candidate, err := open(strconv.Itoa(number))
		if errors.Is(err, unix.ENOTDIR) {
			continue
		}
		if err != nil {
			return original, name, err
		}
		actual, readErr := ops.identity(candidate)
		match := readErr == nil && ioOwnershipObject(actual) == expected
		if match && original == nil {
			original, name = candidate, strconv.Itoa(number)
			continue
		}
		if err := errors.Join(readErr, ops.close(candidate)); err != nil {
			return original, name, err
		}
	}
	if original == nil {
		return nil, "", errors.New("I/O original init has no retained ACK runtime directory")
	}
	return original, name, nil
}

// readIORuntimeDirectory brackets UUID/generation by exact dual-mount statx
// reads and requires both observers to report the same retained directory.
func readIORuntimeDirectory(file *os.File, ops ioRuntimeOps) (iobinding.ObjectIdentity, storagequota.DirectoryObservation, error) {
	if file == nil || file.Fd() == ^uintptr(0) || ops.identity == nil || ops.directory == nil {
		return iobinding.ObjectIdentity{}, storagequota.DirectoryObservation{}, errors.New("I/O runtime observer lacks a retained descriptor")
	}
	before, err := ops.identity(file)
	if err != nil {
		return before, storagequota.DirectoryObservation{}, err
	}
	directory, err := ops.directory(file)
	if err != nil {
		return before, directory, err
	}
	after, err := ops.identity(file)
	if err != nil {
		return before, directory, err
	}
	if before != after || directory.Device != before.Device || directory.Inode != before.Inode || directory.MountID != before.MountID || directory.Mode != before.Mode || directory.UID != before.UID || directory.GID != before.GID {
		return before, directory, errors.New("I/O runtime original changed across ext4 observation")
	}
	return before, directory, nil
}

// readIORuntimeJoin compares separately held originals without equating their
// namespace-local mount IDs. Repeated ext4 observations prevent a stale UUID or
// generation read from being used as a bridge to another filesystem object.
func readIORuntimeJoin(original, alias *os.File, expected ownership.IOObjectIdentity, ops ioRuntimeOps) (ownership.IORuntimeJoin, error) {
	first, firstFS, err := readIORuntimeDirectory(original, ops)
	if err != nil {
		return ownership.IORuntimeJoin{}, err
	}
	host, hostFS, err := readIORuntimeDirectory(alias, ops)
	if err != nil {
		return ownership.IORuntimeJoin{}, err
	}
	last, lastFS, err := readIORuntimeDirectory(original, ops)
	if err != nil {
		return ownership.IORuntimeJoin{}, err
	}
	if first != last || firstFS != lastFS || ioOwnershipObject(first) != expected || firstFS.FilesystemUUID != hostFS.FilesystemUUID || firstFS.Generation != hostFS.Generation {
		return ownership.IORuntimeJoin{}, errors.New("I/O retained runtime originals differ in ACK, UUID or generation")
	}
	join := ownership.IORuntimeJoin{Original: ioOwnershipObject(first), HostAlias: ioOwnershipObject(host), FilesystemUUID: firstFS.FilesystemUUID, Generation: firstFS.Generation}
	return join, join.Validate()
}

// Verify rechecks the same strong process/namespace, actual proc directory
// originals, selected live FD, held duplicate, and unchanged host alias. It
// performs no write, repair, descriptor scan retry, or authority reconstruction.
func (lease *ioRuntimeLease) Verify(ctx context.Context) (resultErr error) {
	if lease == nil {
		return errors.New("I/O runtime original lease is absent")
	}
	if lease.verifyErr != nil {
		return lease.verifyErr
	}
	defer func() {
		if resultErr != nil {
			lease.verifyErr = errors.Join(lease.verifyErr, resultErr)
		}
	}()
	if lease.closed || len(lease.proc) != 3 || len(lease.procIdentity) != 3 || lease.openOriginal == nil || lease.guard == nil {
		return errors.New("I/O runtime original lease is closed or incomplete")
	}
	if err := lease.guard(ctx); err != nil {
		return err
	}
	for index, file := range lease.proc {
		actual, err := lease.ops.identity(file)
		if err != nil {
			return err
		}
		if actual != lease.procIdentity[index] {
			return errors.New("I/O original proc directory identity changed")
		}
	}
	current, err := lease.openOriginal(lease.name)
	if err != nil {
		return err
	}
	defer func() {
		closeErr := lease.ops.close(current)
		lease.closeErr = errors.Join(lease.closeErr, closeErr)
		resultErr = errors.Join(resultErr, closeErr)
	}()
	currentID, err := lease.ops.identity(current)
	if err != nil {
		return err
	}
	if ioOwnershipObject(currentID) != lease.expected {
		return errors.New("I/O init reused the retained runtime descriptor")
	}
	join, err := readIORuntimeJoin(lease.original, lease.alias, lease.expected, lease.ops)
	if err != nil {
		return err
	}
	if join != lease.join {
		return errors.New("I/O runtime original/alias changed during gate")
	}
	return lease.guard(ctx)
}

// Close consumes every owned FD once, retaining the first and any additional
// close errors on every later call. The host alias remains its caller's property.
func (lease *ioRuntimeLease) Close() error {
	if lease == nil {
		return nil
	}
	if lease.closed {
		return lease.closeErr
	}
	lease.closed = true
	if lease.original != nil {
		file := lease.original
		lease.original = nil
		lease.closeErr = errors.Join(lease.closeErr, lease.ops.close(file))
	}
	for index := len(lease.proc) - 1; index >= 0; index-- {
		file := lease.proc[index]
		lease.proc[index] = nil
		lease.closeErr = errors.Join(lease.closeErr, lease.ops.close(file))
	}
	return lease.closeErr
}
