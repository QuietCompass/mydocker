//go:build linux && amd64

package mount

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/snapshot"
)

// quotaActorRootfsMountOps exposes actual metadata/readback boundaries only to
// ordinary fault tests. The public constructor always installs native methods.
type quotaActorRootfsMountOps struct {
	open       func(int, string) (*os.File, error)
	anchor     func(*os.File, string) (*os.File, error)
	identity   func(*os.File) (snapshot.QuotaNamespaceFileIdentity, error)
	attributes func(*os.File) ([28]byte, error)
	empty      func(*os.File) error
	chmod      func(int, uint32) error
	sync       func(*os.File) error
	close      func(*os.File) error
}

// openQuotaActorAnchor opens a fixed image directory beneath the retained
// original overlay; symlinks, magic links and submount crossings are rejected.
func openQuotaActorAnchor(root *os.File, relative string) (*os.File, error) {
	if root == nil {
		return nil, errors.New("actor root anchor lacks original root")
	}
	fd, err := unix.Openat2(int(root.Fd()), relative, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "actor-rootfs-anchor"), nil
}

// PrepareQuotaNamespaceActorRootfs runs the one metadata effect only after the
// creator persisted its disjoint actor intent. All control directories must be
// image-provided, root-protected and on the original overlay. It does not create
// a host-root reachability exception or claim E/C can safely enter this view.
func PrepareQuotaNamespaceActorRootfs(ctx context.Context, session *isolation.BorrowedMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion, intent snapshot.QuotaNamespaceActorRootfsIntent) (snapshot.QuotaNamespaceActorRootfs, error) {
	return prepareQuotaNamespaceActorRootfs(ctx, session, prepared, complete, intent, quotaActorRootfsMountOps{open: openQuotaNamespaceTarget, anchor: openQuotaActorAnchor, identity: snapshot.ReadQuotaNamespaceFileIdentity, attributes: quotaRootfsProjectAttributes, empty: emptyQuotaNamespaceTarget, chmod: unix.Fchmod, sync: func(file *os.File) error { return file.Sync() }, close: func(file *os.File) error { return file.Close() }})
}

// prepareQuotaNamespaceActorRootfs retains all actual originals until its sole
// Fchmod effect and exact post-readback finish. Any action, Close or borrowed
// session restoration failure prevents publication and is not retried here.
func prepareQuotaNamespaceActorRootfs(ctx context.Context, session quotaMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion, intent snapshot.QuotaNamespaceActorRootfsIntent, ops quotaActorRootfsMountOps) (out snapshot.QuotaNamespaceActorRootfs, resultErr error) {
	if ctx == nil || ctx.Err() != nil || session == nil || intent.ValidateFor(prepared, complete) != nil || ops.open == nil || ops.anchor == nil || ops.identity == nil || ops.attributes == nil || ops.empty == nil || ops.chmod == nil || ops.sync == nil || ops.close == nil {
		return out, errors.New("actor root metadata predecessor incomplete")
	}
	observation, err := session.Observe(ctx)
	if err != nil || observation.Namespace != prepared.Owner.Namespace || observation.Root != prepared.Owner.Root {
		return out, errors.Join(errors.New("actor root metadata session differs"), err)
	}
	before, err := session.ReadMountInfo(ctx)
	if err != nil {
		return out, err
	}
	rows, err := quotaNamespaceInventory(before, prepared.Target, true)
	if err != nil {
		return out, err
	}
	found := false
	for _, row := range rows {
		if row.MountPoint == prepared.Target {
			if found || row.controlFields != complete.Mount.MountInfo {
				return out, errors.New("actor root original overlay row differs")
			}
			found = true
		}
	}
	if !found {
		return out, errors.New("actor root original overlay missing")
	}
	defer func() {
		if resultErr != nil {
			out = snapshot.QuotaNamespaceActorRootfs{}
		}
	}()
	err = session.WithRoot(ctx, prepared.Owner.Root, func(root int) (effectErr error) {
		overlay, err := ops.open(root, prepared.Target)
		if err != nil {
			return err
		}
		files := []*os.File{overlay}
		defer func() {
			for i := len(files) - 1; i >= 0; i-- {
				effectErr = errors.Join(effectErr, ops.close(files[i]))
			}
		}()
		original, err := ops.identity(overlay)
		if err != nil || original != complete.Mount.Identity {
			return errors.Join(errors.New("actor root original descriptor differs"), err)
		}
		out = snapshot.QuotaNamespaceActorRootfs{SchemaVersion: 1, Intent: intent, MountInfo: complete.Mount.MountInfo}
		paths := []string{"run", "run/mydocker-executor", "run/mydocker-executor/control", "run/mydocker-executor/control/oldroot"}
		for i, path := range paths {
			file, err := ops.anchor(overlay, path)
			if err != nil {
				return err
			}
			files = append(files, file)
			out.Anchors[i], err = ops.identity(file)
			if err != nil {
				return err
			}
			if i == 3 {
				if err := ops.empty(file); err != nil {
					return err
				}
			}
		}
		out.Root = original
		out.Root.Mode = unix.S_IFDIR | 0755
		out.RootAttributes, err = ops.attributes(overlay)
		if err != nil {
			return err
		}
		if err := out.ValidateBorrowedFor(prepared, complete, prepared.Authority.Reservation); err != nil {
			return err
		}
		verify := func(mode uint32) error {
			current, err := session.ReadMountInfo(ctx)
			if err != nil || !bytesEqualMountInventory(before, current) {
				return errors.Join(errors.New("actor root full mount inventory changed"), err)
			}
			actual, err := ops.identity(overlay)
			want := original
			want.Mode = unix.S_IFDIR | mode
			if err != nil || actual != want {
				return errors.Join(errors.New("actor root identity changed"), err)
			}
			for i, path := range paths {
				named, err := ops.anchor(overlay, path)
				if err != nil {
					return err
				}
				id, readErr := ops.identity(named)
				var emptyErr error
				if i == 3 {
					emptyErr = ops.empty(named)
				}
				closeErr := ops.close(named)
				if readErr != nil || emptyErr != nil || closeErr != nil || id != out.Anchors[i] {
					return errors.Join(errors.New("actor protected image anchor changed"), readErr, emptyErr, closeErr)
				}
			}
			last, err := session.Observe(ctx)
			if err != nil || last != observation {
				return errors.Join(errors.New("actor metadata actual thread changed"), err)
			}
			return ctx.Err()
		}
		if err := verify(0700); err != nil {
			return err
		}
		if err := ops.chmod(int(overlay.Fd()), 0755); err != nil {
			return err
		}
		if err := ops.sync(overlay); err != nil {
			return err
		}
		out.Root, err = ops.identity(overlay)
		if err != nil {
			return err
		}
		out.RootAttributes, err = ops.attributes(overlay)
		if err != nil {
			return err
		}
		if err := out.ValidateBorrowedFor(prepared, complete, prepared.Authority.Reservation); err != nil {
			return err
		}
		return verify(0755)
	})
	if err != nil {
		return out, err
	}
	return out, ctx.Err()
}
