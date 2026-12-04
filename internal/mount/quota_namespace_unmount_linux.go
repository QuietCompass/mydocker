//go:build linux && amd64

package mount

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/snapshot"
)

// QuotaNamespaceUnmount records the exact normal-unmount observation. It is
// evidence for a live owner, not independently usable reference-release authority.
type QuotaNamespaceUnmount struct {
	PreparedSHA256 string                              `json:"prepared_sha256"`
	CompleteSHA256 string                              `json:"complete_sha256"`
	Before         string                              `json:"before"`
	After          string                              `json:"after"`
	Bare           snapshot.QuotaNamespaceFileIdentity `json:"bare"`
}

// quotaNamespaceUnmountOps exposes only deterministic syscall faults to tests.
type quotaNamespaceUnmountOps struct {
	open     func(int, string) (*os.File, error)
	identity func(*os.File) (snapshot.QuotaNamespaceFileIdentity, error)
	close    func(*os.File) error
	unmount  func(string, int) error
}

// UnmountQuotaNamespace removes only the original completed overlay in an actual
// borrowed namespace. The caller must own the stopped childless domain and have
// frozen all acquisition; this helper supplies no process or exported-FD proof.
// No lazy/forced unmount, already-absent success or automatic retry is permitted.
func UnmountQuotaNamespace(ctx context.Context, session *isolation.BorrowedMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion) (QuotaNamespaceUnmount, error) {
	return unmountQuotaNamespace(ctx, session, prepared, complete, quotaNamespaceUnmountOps{openQuotaNamespaceTarget, snapshot.ReadQuotaNamespaceFileIdentity, func(f *os.File) error { return f.Close() }, unix.Unmount})
}

// unmountQuotaNamespace verifies complete inventories and consumes the overlay
// verification FD before umount, avoiding a self-created busy mount reference.
func unmountQuotaNamespace(ctx context.Context, session quotaMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion, ops quotaNamespaceUnmountOps) (out QuotaNamespaceUnmount, resultErr error) {
	return unmountQuotaNamespaceIdentity(ctx, session, prepared, complete, complete.Mount.Identity, ops)
}

// UnmountQuotaNamespaceFixedRootfs consumes separately bound runtime metadata
// while preserving the historical v2 completion and the exact normal unmount.
func UnmountQuotaNamespaceFixedRootfs(ctx context.Context, session *isolation.BorrowedMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion, metadata snapshot.QuotaNamespaceRuntimeRootfs) (QuotaNamespaceUnmount, error) {
	if err := metadata.ValidateFor(prepared, complete, prepared.Authority.Reservation); err != nil {
		return QuotaNamespaceUnmount{}, err
	}
	return unmountQuotaNamespaceIdentity(ctx, session, prepared, complete, metadata.Root, quotaNamespaceUnmountOps{openQuotaNamespaceTarget, snapshot.ReadQuotaNamespaceFileIdentity, func(f *os.File) error { return f.Close() }, unix.Unmount})
}

// UnmountQuotaNamespaceActorRootfs compares actor-specific metadata against
// its actual original overlay. The caller holds the frozen actor pin after the
// completed reverse pivot, sole PID1 reap and closure of its own descriptors.
func UnmountQuotaNamespaceActorRootfs(ctx context.Context, session *isolation.BorrowedMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion, metadata snapshot.QuotaNamespaceActorRootfs) (QuotaNamespaceUnmount, error) {
	if err := metadata.ValidateFor(prepared, complete, prepared.Authority.Reservation); err != nil {
		return QuotaNamespaceUnmount{}, err
	}
	return unmountQuotaNamespaceIdentity(ctx, session, prepared, complete, metadata.Root, quotaNamespaceUnmountOps{openQuotaNamespaceTarget, snapshot.ReadQuotaNamespaceFileIdentity, func(file *os.File) error { return file.Close() }, unix.Unmount})
}

// unmountQuotaNamespaceIdentity accepts only the validated original or the
// separately authorized fixed runtime root identity; it never mutates receipts.
func unmountQuotaNamespaceIdentity(ctx context.Context, session quotaMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion, expected snapshot.QuotaNamespaceFileIdentity, ops quotaNamespaceUnmountOps) (out QuotaNamespaceUnmount, resultErr error) {
	if !filepath.IsAbs(prepared.Target) || filepath.Clean(prepared.Target) != prepared.Target || prepared.Target == "/" || strings.ContainsAny(prepared.Target, "\x00\n\r\t ,:\\") || ctx == nil || ctx.Err() != nil || session == nil || prepared.SchemaVersion != 2 || prepared.Borrowed == nil || complete.PreparedSHA256 != prepared.Checksum || complete.Mount.Target != prepared.Target || complete.Mount.Identity == prepared.BareTarget || complete.Mount.Identity.Magic != unix.OVERLAYFS_SUPER_MAGIC {
		return out, errors.New("normal namespace unmount requires exact v2 originals")
	}
	observation, err := session.Observe(ctx)
	if err != nil || observation.Namespace != prepared.Owner.Namespace || observation.Root != prepared.Owner.Root || observation.Root.Device == complete.Mount.Identity.Device {
		return out, errors.Join(errors.New("unmount session is not original management root"), err)
	}
	before, err := session.ReadMountInfo(ctx)
	if err != nil {
		return out, err
	}
	rows, err := quotaNamespaceInventory(before, prepared.Target, true)
	if err != nil {
		return out, err
	}
	remaining := make([]mountInfoEntry, 0, len(rows)-1)
	for _, row := range rows {
		if row.MountPoint != prepared.Target {
			remaining = append(remaining, row)
			continue
		}
		if row.controlFields != complete.Mount.MountInfo || row.Identity.MountID != complete.Mount.Identity.MountID || row.FilesystemType != "overlay" {
			return out, errors.New("original overlay mount row replaced")
		}
	}
	err = session.WithRoot(ctx, prepared.Owner.Root, func(root int) error {
		file, err := ops.open(root, prepared.Target)
		if err != nil {
			return err
		}
		id, readErr := ops.identity(file)
		closeErr := ops.close(file)
		if readErr != nil || closeErr != nil || id != expected {
			return errors.Join(errors.New("original overlay descriptor differs or close is unknown"), readErr, closeErr)
		}
		current, err := session.ReadMountInfo(ctx)
		if err != nil || !bytesEqualMountInventory(before, current) {
			return errors.Join(errors.New("namespace changed before normal unmount"), err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := ops.unmount(prepared.Target, 0); err != nil {
			return fmt.Errorf("normal unmount original quota overlay: %w", err)
		}
		after, err := session.ReadMountInfo(ctx)
		if err != nil {
			return err
		}
		actual, err := quotaNamespaceInventory(after, prepared.Target, false)
		if err != nil || !reflect.DeepEqual(actual, remaining) {
			return errors.Join(errors.New("normal unmount changed other mounts"), err)
		}
		bare, err := ops.open(root, prepared.Target)
		if err != nil {
			return err
		}
		id, readErr = ops.identity(bare)
		closeErr = ops.close(bare)
		if readErr != nil || closeErr != nil || id != prepared.BareTarget {
			return errors.Join(errors.New("unmounted target is not original bare directory"), readErr, closeErr)
		}
		last, err := session.Observe(ctx)
		if err != nil || last != observation {
			return errors.Join(errors.New("namespace thread changed during unmount"), err)
		}
		out = QuotaNamespaceUnmount{PreparedSHA256: prepared.Checksum, CompleteSHA256: complete.Checksum, Before: string(before), After: string(after), Bare: id}
		return nil
	})
	if err != nil {
		return QuotaNamespaceUnmount{}, err
	}
	return out, ctx.Err()
}
