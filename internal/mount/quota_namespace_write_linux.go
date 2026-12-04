//go:build linux && amd64

package mount

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"mydocker/internal/isolation"
	"mydocker/internal/snapshot"
	"os"
)

// QuotaFixedWriteObservation records one fixed regular file read through the
// actual original overlay. It is diagnostic data and grants no release lease.
type QuotaFixedWriteObservation struct {
	RootfsSHA256  string   `json:"rootfs_sha256"`
	Device        uint64   `json:"device"`
	Inode         uint64   `json:"inode"`
	MountID       uint64   `json:"mount_id"`
	UniqueMountID uint64   `json:"unique_mount_id"`
	Mode          uint32   `json:"mode"`
	UID           uint32   `json:"uid"`
	GID           uint32   `json:"gid"`
	Links         uint64   `json:"links"`
	Size          int64    `json:"size"`
	Attributes    [28]byte `json:"attributes"`
	SHA256        string   `json:"sha256"`
}

// quotaFixedWriteOps isolates file observations for fault tests without any
// namespace, mount, ownership or quota effects on the development host.
type quotaFixedWriteOps struct {
	open       func(int, string) (*os.File, error)
	openFile   func(*os.File) (*os.File, error)
	identity   func(*os.File) (snapshot.QuotaNamespaceFileIdentity, error)
	stat       func(*os.File) (QuotaFixedWriteObservation, error)
	attributes func(*os.File) ([28]byte, error)
	read       func(*os.File) ([]byte, error)
	close      func(*os.File) error
}

// ReadQuotaNamespaceFixedWrite verifies the fixed C's file only inside the
// actual borrowed session. All original/name descriptors and restore operations
// must close successfully before any observation can be published.
func ReadQuotaNamespaceFixedWrite(ctx context.Context, session *isolation.BorrowedMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion, metadata snapshot.QuotaNamespaceRuntimeRootfs) (QuotaFixedWriteObservation, error) {
	ops := quotaFixedWriteOps{open: openQuotaNamespaceTarget, openFile: openQuotaFixedPayload, identity: snapshot.ReadQuotaNamespaceFileIdentity, stat: statQuotaFixedPayload, attributes: quotaRootfsProjectAttributes, read: readQuotaFixedPayload, close: func(file *os.File) error { return file.Close() }}
	return readQuotaNamespaceFixedWrite(ctx, session, prepared, complete, metadata, ops)
}

// openQuotaFixedPayload opens only the single immutable program's fixed leaf;
// nonblocking and no-follow reject FIFO or symlink substitution without waiting.
func openQuotaFixedPayload(data *os.File) (*os.File, error) {
	fd, err := unix.Openat(int(data.Fd()), "quota-fixed-command", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "fixed-quota-payload"), nil
}

// statQuotaFixedPayload preserves the original regular file's two mount IDs.
func statQuotaFixedPayload(file *os.File) (QuotaFixedWriteObservation, error) {
	var stat unix.Stat_t
	var fs unix.Statfs_t
	var ordinary, unique unix.Statx_t
	fd := int(file.Fd())
	err := errors.Join(unix.Fstat(fd, &stat), unix.Fstatfs(fd, &fs), unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &ordinary), unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, 0x4000, &unique))
	if err != nil || fs.Type != unix.OVERLAYFS_SUPER_MAGIC || ordinary.Mask&unix.STATX_MNT_ID == 0 || unique.Mask&0x4000 == 0 {
		return QuotaFixedWriteObservation{}, errors.Join(errors.New("fixed payload filesystem identity unavailable"), err)
	}
	return QuotaFixedWriteObservation{Device: uint64(stat.Dev), Inode: stat.Ino, MountID: ordinary.Mnt_id, UniqueMountID: unique.Mnt_id, Mode: stat.Mode, UID: stat.Uid, GID: stat.Gid, Links: stat.Nlink, Size: stat.Size}, nil
}

// readQuotaFixedPayload uses a bounded original-FD read and requires actual EOF.
func readQuotaFixedPayload(file *os.File) ([]byte, error) {
	raw := make([]byte, 4097)
	n, err := file.ReadAt(raw, 0)
	if n != 4096 || !errors.Is(err, io.EOF) {
		return nil, errors.Join(errors.New("fixed payload did not end at 4096 bytes"), err)
	}
	return raw[:n], nil
}

// readQuotaNamespaceFixedWrite joins metadata, complete private mount inventory,
// original/name equality and data bytes while preserving every Close error.
// With xino off across filesystems, Linux reports a per-layer anonymous st_dev
// for regular files. Preserve that actual device; the original overlay mount
// IDs and statfs, rather than a directory st_dev equality, bind its mount.
func readQuotaNamespaceFixedWrite(ctx context.Context, session quotaMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion, metadata snapshot.QuotaNamespaceRuntimeRootfs, ops quotaFixedWriteOps) (out QuotaFixedWriteObservation, resultErr error) {
	if ctx == nil || ctx.Err() != nil || session == nil || metadata.ValidateFor(prepared, complete, prepared.Authority.Reservation) != nil {
		return out, errors.New("fixed file read lacks original rootfs")
	}
	observed, err := session.Observe(ctx)
	if err != nil || observed.Namespace != prepared.Owner.Namespace || observed.Root != prepared.Owner.Root {
		return out, errors.Join(errors.New("fixed file read session differs"), err)
	}
	before, err := session.ReadMountInfo(ctx)
	if err != nil {
		return out, err
	}
	rows, err := quotaNamespaceInventory(before, prepared.Target, true)
	if err != nil {
		return out, err
	}
	count := 0
	for _, row := range rows {
		if row.MountPoint == prepared.Target {
			if row.controlFields != metadata.MountInfo {
				return out, errors.New("fixed file original overlay row differs")
			}
			count++
		}
	}
	if count != 1 {
		return out, errors.New("fixed file overlay missing or repeated")
	}
	err = session.WithRoot(ctx, prepared.Owner.Root, func(root int) (actionErr error) {
		overlay, e := ops.open(root, prepared.Target)
		if e != nil {
			return e
		}
		defer func() { actionErr = errors.Join(actionErr, ops.close(overlay)) }()
		id, e := ops.identity(overlay)
		if e != nil || id != metadata.Root {
			return errors.Join(errors.New("fixed read root identity changed"), e)
		}
		data, e := ops.open(root, prepared.Target+"/data")
		if e != nil {
			return e
		}
		defer func() { actionErr = errors.Join(actionErr, ops.close(data)) }()
		id, e = ops.identity(data)
		if e != nil || id != metadata.Data {
			return errors.Join(errors.New("fixed read data identity changed"), e)
		}
		file, e := ops.openFile(data)
		if e != nil {
			return e
		}
		defer func() { actionErr = errors.Join(actionErr, ops.close(file)) }()
		first, e := ops.stat(file)
		if e != nil {
			return e
		}
		if first.Mode != unix.S_IFREG|0600 || first.UID != 65532 || first.GID != 65532 || first.Links != 1 || first.Size != 4096 || first.Inode == 0 || first.Device == 0 || first.MountID != metadata.Root.MountID || first.UniqueMountID != metadata.Root.UniqueMountID {
			return errors.New("fixed payload original differs")
		}
		attributes, e := ops.attributes(file)
		if e != nil || binary.LittleEndian.Uint32(attributes[12:16]) != prepared.Authority.Reservation.ProjectID {
			return errors.Join(errors.New("fixed payload quota project differs"), e)
		}
		raw, e := ops.read(file)
		if e != nil || !bytes.Equal(raw, bytes.Repeat([]byte{0x5a}, 4096)) {
			return errors.Join(errors.New("fixed payload content differs"), e)
		}
		second, e := ops.stat(file)
		if e != nil || first != second {
			return errors.Join(errors.New("fixed payload changed during read"), e)
		}
		named, e := ops.openFile(data)
		if e != nil {
			return e
		}
		namedID, e := ops.stat(named)
		e = errors.Join(e, ops.close(named))
		if e != nil || namedID != first {
			return errors.Join(errors.New("fixed payload named identity differs"), e)
		}
		for _, item := range []struct {
			file *os.File
			want snapshot.QuotaNamespaceFileIdentity
		}{{overlay, metadata.Root}, {data, metadata.Data}} {
			actual, e := ops.identity(item.file)
			if e != nil || actual != item.want {
				return errors.Join(errors.New("fixed read root changed after payload"), e)
			}
		}
		after, e := session.ReadMountInfo(ctx)
		if e != nil || !bytesEqualMountInventory(before, after) {
			return errors.Join(errors.New("fixed read mount inventory changed"), e)
		}
		last, e := session.Observe(ctx)
		if e != nil || last != observed {
			return errors.Join(errors.New("fixed read original thread changed"), e)
		}
		sum := sha256.Sum256(raw)
		out = first
		out.RootfsSHA256 = metadata.Checksum
		out.Attributes = attributes
		out.SHA256 = hex.EncodeToString(sum[:])
		return ctx.Err()
	})
	if err != nil {
		return QuotaFixedWriteObservation{}, err
	}
	return out, ctx.Err()
}
