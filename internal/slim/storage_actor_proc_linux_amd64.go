//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// storageActorProc records the fresh PID1 proc mount separately from the
// inherited ancestor proc view. The record is diagnostic; only the live owner
// holding both original FDs may consume the one normal-unmount transition.
type storageActorProc struct {
	Namespace       uint64           `json:"namespace"`
	Before          quotaPinIdentity `json:"before"`
	Mounted         quotaPinIdentity `json:"mounted"`
	BeforeMountInfo string           `json:"mountinfo_before"`
	MountInfo       string           `json:"mountinfo"`
	MountAttempted  bool             `json:"mount_attempted"`
}

// storageActorProcOwner retains the two actual proc roots for one same-process
// lifecycle. An unknown observation or Close consumes future cleanup authority.
type storageActorProcOwner struct {
	evidence                  storageActorProc
	before, mounted           *os.File
	ops                       storageActorProcOps
	removalAttempted, removed bool
	uncertain                 error
}

// storageActorProcOps exposes only the fixed /proc syscall boundaries to pure
// fault tests. Production installs these operations itself, never via an API.
type storageActorProcOps struct {
	namespaces func() (map[string]uint64, error)
	mounts     func() ([]byte, error)
	open       func() (*os.File, error)
	identity   func(*os.File) (quotaPinIdentity, error)
	mount      func() error
	unmount    func() error
	close      func(*os.File) error
}

// systemStorageActorProc creates no host proc bind or shared mount. It is used
// only after the actual child has proved its fresh, recursively private mount
// namespace and all Go threads have joined the inherited Sandbox namespaces.
func systemStorageActorProc() storageActorProcOps {
	return storageActorProcOps{
		namespaces: storageActorNamespaceIDs,
		mounts:     func() ([]byte, error) { return readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20) },
		open: func() (*os.File, error) {
			fd, err := unix.Open("/proc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(fd), "actor-proc-original"), nil
		},
		identity: readQuotaPinIdentity,
		mount: func() error {
			return unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
		},
		unmount: func() error { return unix.Unmount("/proc", 0) },
		close:   func(file *os.File) error { return file.Close() },
	}
}

// prepareStorageActorProc preserves the effect frontier on every failure. The
// caller owns a nonnil partial result and must retain its error; closing its FDs
// cannot transform an uncertain mount into a successful removal.
func prepareStorageActorProc(ctx context.Context, parentNamespace uint64, ops storageActorProcOps) (owner *storageActorProcOwner, resultErr error) {
	owner = &storageActorProcOwner{ops: ops}
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	if ctx == nil || ctx.Err() != nil || parentNamespace == 0 || ops.namespaces == nil || ops.mounts == nil || ops.open == nil || ops.identity == nil || ops.mount == nil || ops.unmount == nil || ops.close == nil {
		return owner, errors.New("actor proc operations unavailable")
	}
	current, err := ops.namespaces()
	if err != nil || current["mnt"] == 0 || current["mnt"] == parentNamespace {
		return owner, errors.Join(errors.New("actor proc requires actual new namespace"), err)
	}
	owner.evidence.Namespace = current["mnt"]
	raw, err := ops.mounts()
	if err != nil {
		return owner, err
	}
	if err := verifyQuotaPinPrivate(raw); err != nil {
		return owner, err
	}
	owner.evidence.BeforeMountInfo = string(raw)
	owner.before, err = ops.open()
	if err != nil {
		return owner, err
	}
	owner.evidence.Before, err = ops.identity(owner.before)
	if err != nil {
		return owner, err
	}
	if !validStorageActorProcIdentity(owner.evidence.Before) {
		return owner, errors.New("actor inherited proc original invalid")
	}
	if err := storageActorProcRow([]byte(owner.evidence.BeforeMountInfo), owner.evidence.Before); err != nil {
		return owner, err
	}
	owner.evidence.MountAttempted = true
	if err := ops.mount(); err != nil {
		return owner, err
	}
	owner.mounted, err = ops.open()
	if err != nil {
		return owner, err
	}
	owner.evidence.Mounted, err = ops.identity(owner.mounted)
	if err != nil {
		return owner, err
	}
	raw, err = ops.mounts()
	if err != nil {
		return owner, err
	}
	owner.evidence.MountInfo = string(raw)
	if err := validateStorageActorProc(owner.evidence); err != nil {
		return owner, err
	}
	if err := owner.verify(ctx); err != nil {
		return owner, err
	}
	return owner, nil
}

// validStorageActorProcIdentity rejects an untyped or writable proc root before
// using it as an original. It does not grant authority to reopen an old record.
func validStorageActorProcIdentity(id quotaPinIdentity) bool {
	return id.Device != 0 && id.Inode != 0 && id.MountID != 0 && id.UniqueMountID != 0 && id.Magic == unix.PROC_SUPER_MAGIC && id.Mode&unix.S_IFMT == unix.S_IFDIR && id.Mode&0022 == 0 && id.UID == 0 && id.GID == 0
}

// storageActorProcRow joins an actual proc FD to its complete private table.
// Covered ancestor proc mounts remain in that table and are not discarded.
func storageActorProcRow(raw []byte, id quotaPinIdentity) error {
	rows, err := parseQuotaPinMounts(raw)
	if err != nil {
		return err
	}
	matches := 0
	for _, row := range rows {
		if len(row.Optional) != 0 {
			return errors.New("actor proc inventory not private")
		}
		if row.ID == id.MountID {
			matches++
			if row.Target != "/proc" || row.Root != "/" || row.Device != id.Device || row.Filesystem != "proc" {
				return errors.New("actor proc original row differs")
			}
			for _, flag := range []string{"rw", "nosuid", "nodev", "noexec"} {
				if !quotaPinOption(row.Options, flag) {
					return errors.New("actor proc mount flag missing")
				}
			}
		}
	}
	if matches != 1 {
		return errors.New("actor proc row absent or duplicated")
	}
	return nil
}

// validateStorageActorProc requires one fresh proc mount and exact preservation
// of every inherited row, including covered descendants of the old /proc.
func validateStorageActorProc(value storageActorProc) error {
	if value.Namespace == 0 || !value.MountAttempted || !validStorageActorProcIdentity(value.Before) || !validStorageActorProcIdentity(value.Mounted) || value.Before.MountID == value.Mounted.MountID || value.Before.UniqueMountID == value.Mounted.UniqueMountID {
		return errors.New("actor proc original identities incomplete")
	}
	if err := storageActorProcRow([]byte(value.BeforeMountInfo), value.Before); err != nil {
		return err
	}
	if err := storageActorProcRow([]byte(value.MountInfo), value.Mounted); err != nil {
		return err
	}
	var retained []string
	removed := 0
	for _, line := range strings.Split(strings.TrimSuffix(value.MountInfo, "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			return errors.New("actor proc mount row incomplete")
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return err
		}
		if id == value.Mounted.MountID {
			removed++
		} else {
			retained = append(retained, line)
		}
	}
	if removed != 1 || strings.Join(retained, "\n") != strings.TrimSuffix(value.BeforeMountInfo, "\n") {
		return errors.New("actor proc changed inherited full inventory")
	}
	return nil
}

// verify checks the same live owner, both original FDs and a fresh named proc
// open. All temporary Close errors taint the owner, even before an effect.
func (owner *storageActorProcOwner) verify(ctx context.Context) (resultErr error) {
	if owner == nil {
		return errors.New("missing actor proc owner")
	}
	return owner.verifyInventory(ctx, owner.evidence.MountInfo)
}

// verifyInventory checks the held and named proc originals in the ordinary
// post-birth table or the same PID1's verified, reversed management table.
func (owner *storageActorProcOwner) verifyInventory(ctx context.Context, expected string) (resultErr error) {
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	if ctx == nil || ctx.Err() != nil || owner.uncertain != nil || owner.removalAttempted || owner.before == nil || owner.mounted == nil {
		return errors.New("actor proc owner unavailable")
	}
	if err := validateStorageActorProc(owner.evidence); err != nil {
		return err
	}
	current, err := owner.ops.namespaces()
	if err != nil || current["mnt"] != owner.evidence.Namespace {
		return errors.Join(errors.New("actor proc actual namespace differs"), err)
	}
	for i, file := range []*os.File{owner.before, owner.mounted} {
		actual, err := owner.ops.identity(file)
		want := []quotaPinIdentity{owner.evidence.Before, owner.evidence.Mounted}[i]
		if err != nil || actual != want {
			return errors.Join(errors.New("actor proc held original changed"), err)
		}
	}
	named, err := owner.ops.open()
	if err != nil {
		return err
	}
	actual, readErr := owner.ops.identity(named)
	closeErr := owner.ops.close(named)
	if readErr != nil || closeErr != nil || actual != owner.evidence.Mounted {
		return errors.Join(errors.New("actor proc named original changed"), readErr, closeErr)
	}
	raw, err := owner.ops.mounts()
	if err != nil || string(raw) != expected {
		return errors.Join(errors.New("actor proc current inventory changed"), err)
	}
	return ctx.Err()
}

// closeOriginals consumes ownership before each Close and never retries a file.
// It is also used on failed bootstrap: closing originals is not unmount proof.
func (owner *storageActorProcOwner) closeOriginals() (resultErr error) {
	if owner == nil {
		return nil
	}
	for _, slot := range []**os.File{&owner.mounted, &owner.before} {
		file := *slot
		*slot = nil
		if file != nil {
			resultErr = errors.Join(resultErr, owner.ops.close(file))
		}
	}
	if resultErr != nil {
		owner.uncertain = errors.Join(owner.uncertain, resultErr)
	}
	return resultErr
}

// remove performs exactly one normal unmount only after scratch, overlays and
// every added view have restored the original post-proc table. It closes the
// mounted root before unmount, validates the held inherited original and table,
// then consumes the last FD. Failure permanently blocks a second attempt.
func (owner *storageActorProcOwner) remove(ctx context.Context) (resultErr error) {
	if owner == nil {
		return errors.New("missing actor proc owner")
	}
	if owner.removed {
		return owner.uncertain
	}
	if owner.uncertain != nil || owner.removalAttempted {
		return errors.New("actor proc cleanup unknown")
	}
	if err := owner.verify(ctx); err != nil {
		return err
	}
	owner.removalAttempted = true
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	mounted := owner.mounted
	owner.mounted = nil
	if err := owner.ops.close(mounted); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := owner.ops.unmount(); err != nil {
		return err
	}
	named, err := owner.ops.open()
	if err != nil {
		return err
	}
	actual, readErr := owner.ops.identity(named)
	closeErr := owner.ops.close(named)
	if readErr != nil || closeErr != nil || actual != owner.evidence.Before {
		return errors.Join(errors.New("actor proc inherited root not restored"), readErr, closeErr)
	}
	original, err := owner.ops.identity(owner.before)
	if err != nil || original != owner.evidence.Before {
		return errors.Join(errors.New("actor proc inherited FD changed"), err)
	}
	raw, err := owner.ops.mounts()
	if err != nil || string(raw) != owner.evidence.BeforeMountInfo {
		return errors.Join(errors.New("actor proc inherited table not restored"), err)
	}
	current, err := owner.ops.namespaces()
	if err != nil || current["mnt"] != owner.evidence.Namespace {
		return errors.Join(errors.New("actor proc cleanup changed namespace"), err)
	}
	if err := owner.closeOriginals(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	owner.removed = true
	return nil
}
