//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// storageActorProjectedProcRows models moving only the newborn's own private
// proc from the attached old root to the empty image mount point. Its inherited
// predecessor and every unrelated row retain their identities and parents.
func storageActorProjectedProcRows(before storageActorPivotRows, overlay quotaPinIdentity, proc storageActorProc) (storageActorPivotRows, error) {
	if !validStorageActorProcIdentity(proc.Before) || !validStorageActorProcIdentity(proc.Mounted) || overlay.Magic != unix.OVERLAYFS_SUPER_MAGIC {
		return nil, errors.New("actor final proc lacks original mount identities")
	}
	old, fresh, root := before[proc.Before.MountID], before[proc.Mounted.MountID], before[overlay.MountID]
	if len(old) < 10 || len(fresh) < 10 || len(root) < 10 || old[4] != storageActorOldRootTarget+"/proc" || fresh[4] != old[4] || fresh[3] != "/" || root[4] != "/" || fresh[1] != old[0] || old[0] == fresh[0] {
		return nil, errors.New("actor final proc is not stacked on its original predecessor")
	}
	projected := make(storageActorPivotRows, len(before))
	for id, row := range before {
		if row[1] == fresh[0] || row[4] == "/proc" || (row[4] == old[4] && id != proc.Before.MountID && id != proc.Mounted.MountID) {
			return nil, errors.New("actor proc relocation has a covered target or descendants")
		}
		projected[id] = row
	}
	row := append([]string(nil), fresh...)
	row[1], row[4] = strconv.FormatUint(overlay.MountID, 10), "/proc"
	projected[proc.Mounted.MountID] = row
	return projected, nil
}

// moveOriginalProc checks both named paths and held originals around a single
// move_mount using only descriptors. Mount inventories are read through the
// original PID1 task FD even when the image's /proc is still a bare directory.
func (owner *storageActorPivotOwner) moveOriginalProc(ctx context.Context, target *os.File, before, after storageActorPivotRows, bare quotaPinIdentity, fromParent *os.File, mounted quotaPinIdentity, toParent *os.File) (string, error) {
	if owner.proc == nil || owner.proc.uncertain != nil || owner.proc.removalAttempted || owner.proc.mounted == nil || target == nil || owner.ops.moveProc == nil {
		return "", errors.New("actor final proc owner unavailable")
	}
	if err := owner.verifyRoot(ctx, owner.evidence.Overlay); err != nil {
		return "", err
	}
	raw, err := owner.task.mounts(ctx)
	if err != nil {
		return "", err
	}
	if err := verifyStorageActorPivotRows(before, raw); err != nil {
		return "", err
	}
	for _, check := range []struct {
		parent, held *os.File
		want         quotaPinIdentity
	}{{fromParent, owner.proc.mounted, mounted}, {toParent, target, bare}} {
		actual, err := owner.ops.identity(check.held)
		if err != nil || actual != check.want {
			return "", errors.Join(errors.New("actor final proc held original changed"), err)
		}
		if err := owner.verifyNamedProc(check.parent, check.want); err != nil {
			return "", err
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := owner.ops.moveProc(owner.proc.mounted, target); err != nil {
		return "", err
	}
	if err := owner.verifyNamedProc(toParent, mounted); err != nil {
		return "", err
	}
	if fromParent == owner.initial {
		err = owner.verifyNamedProc(fromParent, owner.proc.evidence.Before)
	} else {
		err = owner.verifyNamedProc(fromParent, owner.procBareID)
	}
	if err != nil {
		return "", err
	}
	raw, err = owner.task.mounts(ctx)
	if err != nil {
		return "", err
	}
	return string(raw), verifyStorageActorPivotRows(after, raw)
}

// verifyNamedProc reads the fixed child from the retained root and always
// accounts for its temporary descriptor before allowing the next mount effect.
func (owner *storageActorPivotOwner) verifyNamedProc(parent *os.File, want quotaPinIdentity) error {
	file, err := owner.ops.child(parent, "proc")
	if err != nil {
		return err
	}
	actual, err := owner.ops.identity(file)
	closeErr := owner.ops.close(file)
	if err != nil || closeErr != nil || actual != want {
		return errors.Join(errors.New("actor final proc named original changed"), err, closeErr)
	}
	return nil
}
