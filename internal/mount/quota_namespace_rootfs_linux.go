//go:build linux && amd64

package mount

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/snapshot"
	"os"
	"unsafe"
)

// quotaNamespaceRootfsOps exposes the actual metadata effects to deterministic
// fault tests; the production entry installs native operations only.
type quotaNamespaceRootfsOps struct {
	open       func(int, string) (*os.File, error)
	absent     func(*os.File) error
	openData   func(*os.File) (*os.File, error)
	identity   func(*os.File) (snapshot.QuotaNamespaceFileIdentity, error)
	attributes func(*os.File) ([28]byte, error)
	mkdir      func(int, string, uint32) error
	chmod      func(int, uint32) error
	chown      func(int, int, int) error
	sync       func(*os.File) error
	close      func(*os.File) error
}

// PrepareQuotaNamespaceFixedRootfs runs only after the actual owner has durably
// recorded its fixed metadata intent. It changes the root to 0755 and creates
// only data owned by UID/GID 65532; it never follows a caller-provided path.
// Unknown effects are retained, and all temporary Close/restore errors prevent
// the caller from publishing readiness or releasing C.
func PrepareQuotaNamespaceFixedRootfs(ctx context.Context, session *isolation.BorrowedMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion, intent snapshot.QuotaNamespaceRootfsIntent) (snapshot.QuotaNamespaceRuntimeRootfs, error) {
	ops := quotaNamespaceRootfsOps{open: openQuotaNamespaceTarget, absent: quotaRootfsDataAbsent, openData: openQuotaRootfsData, identity: snapshot.ReadQuotaNamespaceFileIdentity, attributes: quotaRootfsProjectAttributes, mkdir: unix.Mkdirat, chmod: unix.Fchmod, chown: unix.Fchown, sync: func(f *os.File) error { return f.Sync() }, close: func(f *os.File) error { return f.Close() }}
	return prepareQuotaNamespaceFixedRootfs(ctx, session, prepared, complete, intent, ops)
}

// quotaRootfsDataAbsent checks the fixed leaf without following symlinks; only
// the caller's explicit ENOENT check admits a fresh metadata effect.
func quotaRootfsDataAbsent(root *os.File) error {
	var st unix.Stat_t
	return unix.Fstatat(int(root.Fd()), "data", &st, unix.AT_SYMLINK_NOFOLLOW)
}

// openQuotaRootfsData acquires the newly created directory from the original root.
func openQuotaRootfsData(root *os.File) (*os.File, error) {
	fd, err := unix.Openat(int(root.Fd()), "data", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "fixed-rootfs-data"), nil
}

// quotaRootfsProjectAttributes preserves the kernel's full fsxattr readback;
// project and inherit checks are made against the original reservation.
func quotaRootfsProjectAttributes(file *os.File) (raw [28]byte, resultErr error) {
	if file == nil {
		return raw, errors.New("rootfs attributes lack original descriptor")
	}
	value, _, errno := unix.Syscall(unix.SYS_IOCTL, file.Fd(), 0x801c581f, uintptr(unsafe.Pointer(&raw[0])))
	if errno != 0 || value != 0 {
		return raw, errors.Join(errors.New("rootfs project attributes unavailable"), errno)
	}
	return raw, nil
}

// prepareQuotaNamespaceFixedRootfs brackets each effect with original session,
// mount and FD identity. It rejects preexisting data and retains partial effects.
func prepareQuotaNamespaceFixedRootfs(ctx context.Context, session quotaMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion, intent snapshot.QuotaNamespaceRootfsIntent, ops quotaNamespaceRootfsOps) (out snapshot.QuotaNamespaceRuntimeRootfs, resultErr error) {
	if ctx == nil || ctx.Err() != nil || session == nil || intent.ValidateFor(prepared, complete) != nil {
		return out, errors.New("fixed rootfs lacks original metadata predecessor")
	}
	observation, err := session.Observe(ctx)
	if err != nil || observation.Namespace != prepared.Owner.Namespace || observation.Root != prepared.Owner.Root {
		return out, errors.Join(errors.New("fixed rootfs session differs"), err)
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
				return out, errors.New("fixed rootfs original overlay row differs")
			}
			found = true
		}
	}
	if !found {
		return out, errors.New("fixed rootfs overlay missing")
	}
	err = session.WithRoot(ctx, prepared.Owner.Root, func(root int) (effectErr error) {
		overlay, err := ops.open(root, prepared.Target)
		if err != nil {
			return err
		}
		defer func() { effectErr = errors.Join(effectErr, ops.close(overlay)) }()
		original, err := ops.identity(overlay)
		if err != nil || original != complete.Mount.Identity {
			return errors.Join(errors.New("fixed rootfs original root differs"), err)
		}
		if err := ops.absent(overlay); !errors.Is(err, unix.ENOENT) {
			return errors.Join(errors.New("fixed rootfs data already exists or is unknown"), err)
		}
		verify := func() error {
			current, err := session.ReadMountInfo(ctx)
			if err != nil || !bytesEqualMountInventory(before, current) {
				return errors.Join(errors.New("fixed rootfs mount inventory changed"), err)
			}
			return ctx.Err()
		}
		if err := verify(); err != nil {
			return err
		}
		if err := ops.mkdir(int(overlay.Fd()), "data", 0700); err != nil {
			return err
		}
		data, err := ops.openData(overlay)
		if err != nil {
			return err
		}
		dataFD := int(data.Fd())
		defer func() { effectErr = errors.Join(effectErr, ops.close(data)) }()
		if err := ops.chown(dataFD, 65532, 65532); err != nil {
			return err
		}
		if err := ops.chmod(dataFD, 0700); err != nil {
			return err
		}
		if err := ops.sync(data); err != nil {
			return err
		}
		if err := verify(); err != nil {
			return err
		}
		current, err := ops.identity(overlay)
		if err != nil || current != original {
			return errors.Join(errors.New("fixed rootfs changed before permission transition"), err)
		}
		if err := ops.chmod(int(overlay.Fd()), 0755); err != nil {
			return err
		}
		if err := ops.sync(overlay); err != nil {
			return err
		}
		out = snapshot.QuotaNamespaceRuntimeRootfs{SchemaVersion: 1, Intent: intent, MountInfo: complete.Mount.MountInfo}
		out.Root, err = ops.identity(overlay)
		if err != nil {
			return err
		}
		out.Data, err = ops.identity(data)
		if err != nil {
			return err
		}
		out.RootAttributes, err = ops.attributes(overlay)
		if err != nil {
			return err
		}
		out.DataAttributes, err = ops.attributes(data)
		if err != nil {
			return err
		}
		named, err := ops.open(root, prepared.Target+"/data")
		if err != nil {
			return err
		}
		namedID, err := ops.identity(named)
		err = errors.Join(err, ops.close(named))
		if err != nil || namedID != out.Data {
			return errors.Join(errors.New("fixed data named identity differs"), err)
		}
		if err := verify(); err != nil {
			return err
		}
		last, err := session.Observe(ctx)
		if err != nil || last != observation {
			return errors.Join(errors.New("fixed rootfs actual thread changed"), err)
		}
		out, err = snapshot.SealQuotaNamespaceRuntimeRootfs(out, prepared, complete, prepared.Authority.Reservation)
		return err
	})
	if err != nil {
		return snapshot.QuotaNamespaceRuntimeRootfs{}, err
	}
	if err = ctx.Err(); err != nil {
		return snapshot.QuotaNamespaceRuntimeRootfs{}, err
	}
	return out, nil
}
