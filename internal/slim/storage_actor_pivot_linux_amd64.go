//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/rootfsview"
	"mydocker/internal/shim"
	"mydocker/internal/snapshot"
)

// storageActorPivot records two real root moves while keeping the inherited
// root attached. It never claims namespace destruction or final quota release.
type storageActorPivot struct {
	Namespace                                                            uint64 `json:"namespace"`
	Initial, Overlay, Bare, OldRootAnchor                                quotaPinIdentity
	BeforeMountInfo                                                      string `json:"before_mountinfo"`
	PreparedMountInfo                                                    string `json:"prepared_mountinfo"`
	ForwardMountInfo                                                     string `json:"forward_mountinfo"`
	ProcMountInfo                                                        string `json:"projected_proc_mountinfo"`
	RestoredMountInfo                                                    string `json:"restored_mountinfo"`
	ForwardAttempted, ForwardComplete, ReverseAttempted, ReverseComplete bool
	OwnedFDs, ClosedFDs                                                  int
	Closed                                                               bool
}

// storageActorPivotOwner is confined to the actual locked PID1 role. The two
// roots, original bare target and kernel task directory survive root changes;
// serialized observations can never reconstruct this capability after failure.
type storageActorPivotOwner struct {
	workspaceSeal                  *storageActorWorkspaceSeal
	evidence                       storageActorPivot
	initial, overlay, bare, anchor *os.File
	procBare                       *os.File
	proc                           *storageActorProcOwner
	procBareID                     quotaPinIdentity
	applicationLeaf                quotaPinIdentity
	bootstrap                      isolation.PID1Bootstrap
	plan                           rootfsview.Plan
	devices                        *storageActorDevices
	task                           *storageActorTaskOwner
	ops                            storageActorPivotOps
	artifact                       *shim.ExecutorArtifactOwner
	uncertain                      error
	closeAttempted                 bool
}

// storageActorPivotOps keeps only direct descriptor/root syscalls injectable.
// The real role installs this implementation; no public caller supplies effects.
type storageActorPivotOps struct {
	root     func() (*os.File, error)
	child    func(*os.File, string) (*os.File, error)
	identity func(*os.File) (quotaPinIdentity, error)
	close    func(*os.File) error
	chdir    func(*os.File) error
	pivot    func(string, string) error
	moveProc func(*os.File, *os.File) error
	task     func(context.Context, *storageActorProcOwner) (*storageActorTaskOwner, error)
}

// systemStorageActorPivot changes the already shared PID1 fs_struct without
// unsharing a single Go thread. E's later birth thread must see the same root.
func systemStorageActorPivot() storageActorPivotOps {
	return storageActorPivotOps{
		root: func() (*os.File, error) {
			fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(fd), "actor-initial-root"), nil
		},
		child: func(parent *os.File, name string) (*os.File, error) {
			fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(fd), "actor-pivot-original"), nil
		},
		moveProc: func(source, target *os.File) error {
			return unix.MoveMount(int(source.Fd()), "", int(target.Fd()), "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH)
		},
		identity: readQuotaPinIdentity, close: func(file *os.File) error { return file.Close() },
		chdir: func(file *os.File) error { return unix.Fchdir(int(file.Fd())) }, pivot: unix.PivotRoot,
		task: func(ctx context.Context, proc *storageActorProcOwner) (*storageActorTaskOwner, error) {
			return retainStorageActorTask(ctx, proc, systemStorageActorTask())
		},
	}
}

// prepareStorageActorPivot acquires actual roots before artifact projection.
// It consumes the newborn's retained pre-Overlay bare descriptor, so later
// reverse pivot never reopens a path and calls it the old original. Every
// failure returns a partial owner and preserves its actual acquired FDs.
func prepareStorageActorPivot(ctx context.Context, role *storageActorNewbornRuntime, metadata snapshot.QuotaNamespaceActorRootfs, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion, ops storageActorPivotOps) (owner *storageActorPivotOwner, resultErr error) {
	owner = &storageActorPivotOwner{ops: ops}
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	if ctx == nil || ctx.Err() != nil || role == nil || role.bareTarget == nil || role.proc == nil || role.proc.uncertain != nil || role.input.ApplicationSpool == nil || role.input.verifyApplicationSpoolAck(role.observation) != nil || ops.root == nil || ops.child == nil || ops.identity == nil || ops.close == nil || ops.chdir == nil || ops.pivot == nil || ops.moveProc == nil || ops.task == nil {
		return owner, errors.New("actor pivot original role unavailable")
	}
	if err := metadata.ValidateFor(prepared, complete, prepared.Authority.Reservation); err != nil {
		return owner, err
	}
	if complete.Mount.Target != storageActorRootfsTarget || prepared.Owner.Namespace.Inode != role.observation.Namespaces["mnt"] || prepared.Owner.Root != role.observation.Root {
		return owner, errors.New("actor pivot metadata belongs to another original namespace/root")
	}
	owner.evidence.Namespace = role.observation.Namespaces["mnt"]
	owner.proc = role.proc
	owner.applicationLeaf = role.input.ApplicationSpool.Leaf
	if role.input.Request.RootfsView == nil {
		return owner, errors.New("actor pivot lacks original private devpts contract")
	}
	plan, err := rootfsview.Resolve(role.input.Request.RootfsView.Profile)
	if err != nil {
		return owner, err
	}
	owner.plan = plan
	owner.bootstrap = isolation.PID1Bootstrap{SchemaVersion: isolation.PID1BootstrapSchemaVersion, Namespaces: isolation.CreatedNamespaceSet{Inodes: map[isolation.NamespaceType]uint64{
		isolation.NamespacePID: role.observation.Namespaces["pid"], isolation.NamespaceMount: owner.evidence.Namespace,
	}}, Rootfs: isolation.RootfsConfig{AllowedRoot: storageActorViewParent, Rootfs: storageActorRootfsTarget}}
	if err := owner.bootstrap.Validate(); err != nil {
		return owner, err
	}
	owner.bare = role.bareTarget
	role.bareTarget = nil
	owner.evidence.OwnedFDs++
	owner.evidence.Bare, err = ops.identity(owner.bare)
	if err != nil || owner.evidence.Bare != role.observation.Scratch.Target {
		return owner, errors.Join(errors.New("actor pivot lost original pre-Overlay bare target"), err)
	}
	owner.task, err = ops.task(ctx, role.proc)
	if err != nil {
		return owner, err
	}
	owner.evidence.OwnedFDs++
	owner.initial, err = ops.root()
	if err != nil {
		return owner, err
	}
	owner.evidence.OwnedFDs++
	owner.evidence.Initial, err = ops.identity(owner.initial)
	if err != nil {
		return owner, err
	}
	root := role.observation.Root
	if owner.evidence.Initial.Device != root.Device || owner.evidence.Initial.Inode != root.Inode || owner.evidence.Initial.MountID != root.MountID {
		return owner, errors.New("actor pivot initial root changed")
	}
	var temporary []*os.File
	defer func() {
		for i := len(temporary) - 1; i >= 0; i-- {
			resultErr = errors.Join(resultErr, ops.close(temporary[i]))
		}
	}()
	parent := owner.initial
	for index, name := range []string{"tmp", "mydocker-executor", "rootfs"} {
		file, err := ops.child(parent, name)
		if err != nil {
			return owner, err
		}
		if index == 2 {
			owner.overlay = file
			owner.evidence.OwnedFDs++
		} else {
			temporary = append(temporary, file)
		}
		actual, err := ops.identity(file)
		if err != nil {
			return owner, err
		}
		want := []quotaPinIdentity{role.observation.Scratch.Anchor, role.observation.Scratch.Parent, storageActorSnapshotIdentity(metadata.Root)}[index]
		if actual != want {
			return owner, errors.New("actor pivot actual root path replaced")
		}
		parent = file
	}
	owner.evidence.Overlay = storageActorSnapshotIdentity(metadata.Root)
	owner.procBare, err = ops.child(owner.overlay, "proc")
	if err != nil {
		return owner, err
	}
	owner.evidence.OwnedFDs++
	owner.procBareID, err = ops.identity(owner.procBare)
	id := owner.procBareID
	if err != nil || !storageActorSpoolSameFilesystem(id, owner.evidence.Overlay) || id.Inode == 0 || id.Inode == owner.evidence.Overlay.Inode || id.UID != 0 || id.GID != 0 || id.Mode&unix.S_IFMT != unix.S_IFDIR || id.Mode&0022 != 0 {
		return owner, errors.Join(errors.New("actor image proc is not a protected original directory"), err)
	}
	parent = owner.overlay
	for index, name := range []string{"run", "mydocker-executor", "control", "oldroot"} {
		file, err := ops.child(parent, name)
		if err != nil {
			return owner, err
		}
		if index == 3 {
			owner.anchor = file
			owner.evidence.OwnedFDs++
		} else {
			temporary = append(temporary, file)
		}
		actual, err := ops.identity(file)
		if err != nil || actual != storageActorSnapshotIdentity(metadata.Anchors[index]) {
			return owner, errors.Join(errors.New("actor pivot protected oldroot anchor changed"), err)
		}
		parent = file
	}
	owner.evidence.OldRootAnchor = storageActorSnapshotIdentity(metadata.Anchors[3])
	raw, err := owner.task.mounts(ctx)
	if err != nil {
		return owner, err
	}
	owner.evidence.BeforeMountInfo = string(raw)
	expected, err := parseStorageActorPivotRows([]byte(role.observation.Scratch.MountInfo))
	if err != nil {
		return owner, err
	}
	overlayRows, err := parseStorageActorPivotRows([]byte(complete.Mount.MountInfo + "\n"))
	if err != nil {
		return owner, err
	}
	if len(overlayRows) != 1 {
		return owner, errors.New("actor pivot overlay completion row incomplete")
	}
	for id, row := range overlayRows {
		if _, exists := expected[id]; exists {
			return owner, errors.New("actor pivot overlay replaced inherited mount")
		}
		expected[id] = row
	}
	if err := verifyStorageActorPivotRows(expected, raw); err != nil {
		return owner, err
	}
	if _, err := expectedStorageActorPivotRows(raw, owner.evidence.Initial.MountID, owner.evidence.Overlay.MountID); err != nil {
		return owner, err
	}
	if err := owner.verifyRoot(ctx, owner.evidence.Initial); err != nil {
		return owner, err
	}
	return owner, nil
}

// storageActorSnapshotIdentity preserves both original mount IDs while joining
// the namespace creator's full inode observation to PID1's retained FD view.
func storageActorSnapshotIdentity(id snapshot.QuotaNamespaceFileIdentity) quotaPinIdentity {
	return quotaPinIdentity{Device: id.Device, Inode: id.Inode, Generation: id.Generation, MountID: id.MountID, UniqueMountID: id.UniqueMountID, Mode: id.Mode, UID: id.UID, GID: id.GID, Magic: id.Magic}
}

// storageActorArtifactMatchesPin compares the artifact's major/minor split to
// the original dev_t, with both mount IDs and all shared inode metadata. The
// actor verifies ext4 generations separately on the retained original FDs.
func storageActorArtifactMatchesPin(object shim.ExecutorArtifactObject, expected quotaPinIdentity) bool {
	value := object.Object
	return unix.Mkdev(value.DeviceMajor, value.DeviceMinor) == expected.Device &&
		value.Inode == expected.Inode && value.MountID == expected.MountID &&
		object.UniqueMountID == expected.UniqueMountID && value.Mode == expected.Mode &&
		value.UID == expected.UID && value.GID == expected.GID && value.FilesystemMagic == expected.Magic
}

// verifyRoot independently opens the kernel task-root link and consumes that
// temporary FD before accepting the current root; Close loss is sticky.
func (owner *storageActorPivotOwner) verifyRoot(ctx context.Context, want quotaPinIdentity) (resultErr error) {
	if owner == nil || owner.task == nil || owner.uncertain != nil {
		return errors.New("actor pivot root owner unavailable")
	}
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	file, err := owner.task.root(ctx)
	if file != nil {
		defer func() { resultErr = errors.Join(resultErr, owner.ops.close(file)) }()
	}
	if err != nil {
		return err
	}
	actual, err := owner.ops.identity(file)
	if err != nil || actual != want {
		return errors.Join(errors.New("actor pivot current root differs"), err)
	}
	return nil
}

// verifyHeld checks all original roots and the current thread before a move.
// It cannot be used after any observation or Close became uncertain.
func (owner *storageActorPivotOwner) verifyHeld(ctx context.Context) (resultErr error) {
	if owner == nil {
		return errors.New("missing actor pivot owner")
	}
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	if owner.uncertain != nil || owner.closeAttempted || owner.initial == nil || owner.overlay == nil || owner.bare == nil || owner.anchor == nil || owner.task == nil {
		return errors.New("actor pivot originals unavailable")
	}
	for i, file := range []*os.File{owner.initial, owner.overlay, owner.bare, owner.anchor} {
		actual, err := owner.ops.identity(file)
		want := []quotaPinIdentity{owner.evidence.Initial, owner.evidence.Overlay, owner.evidence.Bare, owner.evidence.OldRootAnchor}[i]
		if err != nil || actual != want {
			return errors.Join(errors.New("actor pivot held original changed"), err)
		}
	}
	return owner.task.verify(ctx)
}

// forward moves only after the real artifact owner has prepared its fixed
// projections on this same root. The full actual pre/post inventories are kept;
// a syscall, chdir or observation failure permanently blocks another pivot.
func (owner *storageActorPivotOwner) forward(ctx context.Context, artifact *shim.ExecutorArtifactOwner) (resultErr error) {
	if owner == nil {
		return errors.New("missing actor pivot owner")
	}
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	if owner.evidence.ForwardAttempted || artifact == nil {
		return errors.New("actor forward pivot unavailable")
	}
	if err := owner.verifyHeld(ctx); err != nil {
		return err
	}
	receipt := artifact.Evidence()
	if !receipt.Prepared || receipt.FinalSealed || receipt.BirthBound || receipt.Closed || receipt.Error != "" || receipt.BeforeMountInfo != owner.evidence.BeforeMountInfo || receipt.NamespaceInode != owner.evidence.Namespace || !storageActorArtifactMatchesPin(receipt.Root, owner.evidence.Overlay) || receipt.ApplicationSpool == nil || !receipt.ApplicationSpool.Prepared || !storageActorArtifactMatchesPin(receipt.ApplicationSpool.Source, owner.applicationLeaf) {
		return errors.New("actor pivot lacks exact original artifact preparation")
	}
	raw, err := owner.task.mounts(ctx)
	if err != nil || string(raw) != receipt.PreparedMountInfo {
		return errors.Join(errors.New("actor prepared projection inventory changed"), err)
	}
	want, err := expectedStorageActorPivotRows(raw, owner.evidence.Initial.MountID, owner.evidence.Overlay.MountID)
	if err != nil {
		return err
	}
	if err := owner.verifyRoot(ctx, owner.evidence.Initial); err != nil {
		return err
	}
	owner.artifact = artifact
	owner.evidence.PreparedMountInfo = string(raw)
	owner.evidence.ForwardAttempted = true
	if err := owner.ops.chdir(owner.overlay); err != nil {
		return err
	}
	if err := owner.ops.pivot(".", strings.TrimPrefix(storageActorOldRootTarget, "/")); err != nil {
		return err
	}
	if err := owner.ops.chdir(owner.overlay); err != nil {
		return err
	}
	if err := owner.verifyRoot(ctx, owner.evidence.Overlay); err != nil {
		return err
	}
	raw, err = owner.task.mounts(ctx)
	owner.evidence.ForwardMountInfo = string(raw)
	if err != nil {
		return err
	}
	if err := verifyStorageActorPivotRows(want, raw); err != nil {
		return err
	}
	projected, err := storageActorProjectedProcRows(want, owner.evidence.Overlay, owner.proc.evidence)
	if err != nil {
		return err
	}
	owner.evidence.ProcMountInfo, err = owner.moveOriginalProc(ctx, owner.procBare, want, projected, owner.procBareID, owner.initial, owner.proc.evidence.Mounted, owner.overlay)
	if err != nil {
		return err
	}
	if err := owner.prepareDevices(ctx); err != nil {
		return err
	}
	owner.evidence.ForwardComplete = true
	return nil
}

// reverse requires the same real artifact owner to have closed its projections
// and actual session, then verifies the exact root-only baseline. The oldroot
// mount remains attached; the original scratch bare FD is the sole put_old
// predecessor. This transition does not release the overlay or its quota.
func (owner *storageActorPivotOwner) reverse(ctx context.Context) (resultErr error) {
	if owner == nil {
		return errors.New("missing actor pivot owner")
	}
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	if !owner.evidence.ForwardComplete || owner.evidence.ReverseAttempted || owner.artifact == nil {
		return errors.New("actor reverse pivot unavailable")
	}
	if err := owner.verifyHeld(ctx); err != nil {
		return err
	}
	artifact := owner.artifact.Evidence()
	if !artifact.Closed || !artifact.Unmounted || !artifact.BaselineRestored || artifact.Error != "" || artifact.ClosedFDs != artifact.OwnedFDs {
		return errors.New("actor reverse pivot requires original artifact reference closure")
	}
	want, err := expectedStorageActorPivotRows([]byte(owner.evidence.BeforeMountInfo), owner.evidence.Initial.MountID, owner.evidence.Overlay.MountID)
	if err != nil {
		return err
	}
	if err := addStorageActorWorkspaceRow(want, owner.workspaceSeal, owner.evidence.Overlay.MountID, false); err != nil {
		return err
	}
	projected, err := storageActorProjectedProcRows(want, owner.evidence.Overlay, owner.proc.evidence)
	if err != nil {
		return err
	}
	if err := owner.removeDevices(ctx, projected); err != nil {
		return err
	}
	if _, err := owner.moveOriginalProc(ctx, owner.proc.before, projected, want, owner.proc.evidence.Before, owner.overlay, owner.proc.evidence.Mounted, owner.initial); err != nil {
		return err
	}
	if err := owner.verifyRoot(ctx, owner.evidence.Overlay); err != nil {
		return err
	}
	// Resolve the bare target through the retained old root before changing cwd.
	// A new bind on the pathname cannot stand in for the retained bare mount.
	parent := owner.initial
	var opened []*os.File
	for _, name := range []string{"tmp", "mydocker-executor", "rootfs"} {
		file, err := owner.ops.child(parent, name)
		if err != nil {
			return errors.Join(err, owner.closeTemporary(opened))
		}
		opened = append(opened, file)
		parent = file
	}
	actual, readErr := owner.ops.identity(parent)
	closeErr := owner.closeTemporary(opened)
	if readErr != nil || closeErr != nil || actual != owner.evidence.Bare {
		return errors.Join(errors.New("actor reverse pivot bare original covered or replaced"), readErr, closeErr)
	}
	owner.evidence.ReverseAttempted = true
	if err := owner.ops.chdir(owner.initial); err != nil {
		return err
	}
	if err := owner.ops.pivot(".", strings.TrimPrefix(storageActorRootfsTarget, "/")); err != nil {
		return err
	}
	if err := owner.ops.chdir(owner.initial); err != nil {
		return err
	}
	if err := owner.verifyRoot(ctx, owner.evidence.Initial); err != nil {
		return err
	}
	raw, err := owner.task.mounts(ctx)
	owner.evidence.RestoredMountInfo = string(raw)
	if err != nil {
		return err
	}
	before, err := parseStorageActorPivotRows([]byte(owner.evidence.BeforeMountInfo))
	if err != nil {
		return err
	}
	if err := addStorageActorWorkspaceRow(before, owner.workspaceSeal, owner.evidence.Overlay.MountID, true); err != nil {
		return err
	}
	if err := verifyStorageActorPivotRows(before, raw); err != nil {
		return err
	}
	owner.evidence.ReverseComplete = true
	return nil
}

// closeTemporary consumes private path-verification descriptors in reverse
// acquisition order and reports every late error without retrying a number.
func (owner *storageActorPivotOwner) closeTemporary(files []*os.File) (resultErr error) {
	for i := len(files) - 1; i >= 0; i-- {
		resultErr = errors.Join(resultErr, owner.ops.close(files[i]))
	}
	return resultErr
}

// closeOriginals consumes only this owner's descriptors. Success after reverse
// pivot allows the surrounding original owner to continue normal unmount; an
// unknown move or Close can never be upgraded into a cleanup success.
func (owner *storageActorPivotOwner) closeOriginals() (resultErr error) {
	if owner == nil {
		return nil
	}
	if owner.closeAttempted {
		return owner.uncertain
	}
	owner.closeAttempted = true
	defer func() {
		owner.uncertain = errors.Join(owner.uncertain, resultErr)
		owner.evidence.Closed = owner.uncertain == nil && owner.evidence.ReverseComplete && owner.devices != nil && owner.devices.removed && owner.evidence.OwnedFDs == owner.evidence.ClosedFDs
	}()
	var files []**os.File
	if owner.devices != nil {
		files = append(files, &owner.devices.pts, &owner.devices.dev, &owner.devices.bare)
	}
	files = append(files, &owner.procBare, &owner.anchor, &owner.overlay, &owner.bare, &owner.initial)
	for _, slot := range files {
		file := *slot
		*slot = nil
		if file != nil {
			err := owner.ops.close(file)
			if err == nil {
				owner.evidence.ClosedFDs++
			}
			resultErr = errors.Join(resultErr, err)
		}
	}
	if owner.task != nil {
		task := owner.task
		owner.task = nil
		err := task.close()
		if err == nil {
			owner.evidence.ClosedFDs++
		}
		resultErr = errors.Join(resultErr, err)
	}
	return errors.Join(owner.uncertain, resultErr)
}
