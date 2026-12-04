//go:build linux && amd64

package filesystem

import (
	"context"
	"errors"
	"os"
	"reflect"

	mountapi "mydocker/internal/mount"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
)

// ioSnapshotSources borrows real source FDs under the snapshot and chain owners;
// a legacy mock or private quota backend cannot silently satisfy this authority.
type ioSnapshotSources interface {
	WithIOSources(context.Context, string, func(snapshot.MountSpec, [3]*os.File) error) error
}

// ioOverlaySources keeps the real mount-manager mutation guard through admission.
type ioOverlaySources interface {
	WithIORoot(context.Context, mountapi.Record, func(*os.File) error) error
}

// WithIOStorageSources guards the original snapshot publication and OverlayFS
// receipt for an entire final admission. It permits exactly one flattened,
// immutable lower and the Attempt's private upper/work, with no quota-v5 alias.
func (provider *Provider) WithIOStorageSources(ctx context.Context, request providerapi.IOStorageRequest, action func(providerapi.IOStorageReadback) error) (resultErr error) {
	if provider == nil || action == nil {
		return errors.New("I/O storage owner/callback absent")
	}
	if err := request.Validate(); err != nil {
		return err
	}
	provider.quotaLifecycle.RLock()
	defer provider.quotaLifecycle.RUnlock()
	if provider.quota != nil {
		return errors.New("managed I/O v1 does not admit the private quota snapshot path")
	}
	source, ok := provider.snapshots.(ioSnapshotSources)
	if !ok {
		return errors.New("snapshot owner lacks guarded original I/O sources")
	}
	mountOwner, ok := provider.mounts.(ioOverlaySources)
	if !ok {
		return errors.New("mount owner lacks guarded original I/O root")
	}
	snapshotScope := providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: request.Snapshot}
	overlayScope := providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: request.Overlay}
	before, err := provider.InspectSnapshot(ctx, snapshotScope)
	if err != nil {
		return err
	}
	if before.Presence != providerapi.PresencePresent {
		return errors.New("I/O snapshot original absent or unknown")
	}
	observed, original, err := provider.inspectOverlayMount(ctx, overlayScope)
	if err != nil {
		return err
	}
	if observed.Presence != providerapi.PresencePresent || original == nil || original.RootIdentity == nil {
		return errors.New("I/O overlay lacks original mounted-root identity")
	}
	key, attempt, err := snapshotIdentity(request.Snapshot)
	if err != nil {
		return err
	}
	if attempt != request.AttemptID {
		return errors.New("I/O snapshot Attempt differs")
	}
	err = source.WithIOSources(ctx, key, func(spec snapshot.MountSpec, files [3]*os.File) (callbackErr error) {
		if spec.Quota != nil || spec.RootAccess == nil || len(spec.LowerDirs) != 1 || len(original.Spec.LowerDirs) != 1 || spec.LowerDirs[0] != original.Spec.LowerDirs[0] || spec.UpperDir != original.Spec.UpperDir || spec.WorkDir != original.Spec.WorkDir {
			return errors.New("I/O guarded source set differs from actual original overlay")
		}
		return mountOwner.WithIORoot(ctx, *original, func(root *os.File) error {
			return action(providerapi.IOStorageReadback{LowerPath: spec.LowerDirs[0], UpperPath: spec.UpperDir, WorkPath: spec.WorkDir, Files: files, OverlayRoot: root, OverlayTarget: original.Target})
		})
	})
	after, afterErr := provider.InspectSnapshot(ctx, snapshotScope)
	mounted, record, mountErr := provider.inspectOverlayMount(ctx, overlayScope)
	if afterErr == nil && (after.Presence != providerapi.PresencePresent || after.EvidenceSHA256 != before.EvidenceSHA256) {
		afterErr = errors.New("I/O snapshot changed during admission")
	}
	if mountErr == nil && (mounted.Presence != providerapi.PresencePresent || !reflect.DeepEqual(record, original)) {
		mountErr = errors.New("I/O overlay changed during admission")
	}
	return errors.Join(err, afterErr, mountErr)
}

var _ providerapi.IOStorageSources = (*Provider)(nil)
