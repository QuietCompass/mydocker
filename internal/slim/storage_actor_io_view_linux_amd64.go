//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
)

// storageActorIOView is the concrete PID1 projection and ext4 runtime sample.
// Both observations are repeated across the daemon's persistent commit and the
// controller write while the original source and mount owners remain locked.
type storageActorIOView struct {
	WorkspaceSealSHA256 string                      `json:"workspace_seal_sha256,omitempty"`
	Root                quotaPinIdentity            `json:"root"`
	MountInfo           string                      `json:"mountinfo"`
	DNS                 ownership.IODNSOrigin       `json:"dns"`
	RuntimeUUID         string                      `json:"runtime_uuid"`
	RuntimeGeneration   uint32                      `json:"runtime_generation"`
	StaticSource        shim.ExecutorArtifactObject `json:"static_source"`
	SpoolSource         shim.ExecutorArtifactObject `json:"spool_source"`
	StaticProjection    shim.ExecutorArtifactObject `json:"static_projection"`
	SpoolProjection     shim.ExecutorArtifactObject `json:"spool_projection"`
	StaticDigest        string                      `json:"static_digest"`
}

// readIOView reuses the actual pivot, DNS, private devices, static binary and
// spool owners. An error is reported to the parent without ending the PID1 loop.
func (live *storageActorFinalRuntime) readIOView(ctx context.Context) (storageActorIOView, error) {
	var zero storageActorIOView
	if live == nil || live.owner == nil || live.artifact == nil || live.request.SchemaVersion != shim.IORootfsRequestVersion {
		return zero, errors.New("I/O final runtime unavailable")
	}
	view := live.inspectCurrentView(ctx)
	if view.Uncertain {
		return zero, errors.New("I/O final mount view uncertain")
	}
	runtime, dir, err := readIORuntimeDirectory(live.owner, actualIORuntimeOps())
	if err != nil || ioOwnershipObject(runtime) != view.DNS.RuntimeDirectory {
		return zero, errors.Join(errors.New("I/O original DNS directory replaced"), err)
	}
	raw, err := live.pivot.task.mounts(ctx)
	if err != nil {
		return zero, err
	}
	art := live.artifact.Evidence()
	if len(raw) == 0 || len(raw) > 1<<20 || string(raw) != art.FinalMountInfo || art.ApplicationSpool == nil || !art.FinalSealed || art.Closed || art.UnmountAttempted || art.Error != "" || art.NamespaceInode != live.request.MountNamespaceInode {
		return zero, errors.New("original I/O projection mount inventory changed")
	}
	if err := live.artifact.Verify(); err != nil {
		return zero, err
	}
	var seal string
	if live.pivot.workspaceSeal != nil {
		seal, err = storageActorRecoveryHash(*live.pivot.workspaceSeal)
		if err != nil {
			return zero, err
		}
	}
	return storageActorIOView{WorkspaceSealSHA256: seal, Root: view.Root, MountInfo: string(raw), DNS: view.DNS, RuntimeUUID: dir.FilesystemUUID, RuntimeGeneration: dir.Generation, StaticSource: art.Source, StaticProjection: art.Projection, SpoolSource: art.ApplicationSpool.Source, SpoolProjection: art.ApplicationSpool.Projection, StaticDigest: art.SHA256}, nil
}

// actorIOObject converts the observed namespace file without dropping either mount ID.
func actorIOObject(o quotaPinIdentity) iobinding.ObjectIdentity {
	return iobinding.ObjectIdentity{Device: o.Device, Inode: o.Inode, MountID: o.MountID, UniqueMountID: o.UniqueMountID, Mode: o.Mode, UID: o.UID, GID: o.GID}
}

// matchesActorProjection joins a host FD to PID1's actual inherited source;
// this requires the same device, inode, mount, access metadata and filesystem.
func matchesActorProjection(source shim.ExecutorArtifactObject, identity quotaPinIdentity) bool {
	o := source.Object
	return unix.Mkdev(o.DeviceMajor, o.DeviceMinor) == identity.Device && o.Inode == identity.Inode && o.Mode == identity.Mode && o.UID == identity.UID && o.GID == identity.GID && o.MountID == identity.MountID && source.UniqueMountID == identity.UniqueMountID && o.FilesystemMagic == identity.Magic
}

// currentIOView authenticates a read from the retained original PID1, joining
// it to the finalized quota Overlay, app spool and named static executable.
func (a *storageActorAttempt) currentIOView(ctx context.Context, server *storageActorServer, static quotaPinIdentity) (storageActorIOView, error) {
	var result storageActorIOView
	frame, err := a.child.exchange(ctx, "inspect-io-view", "io-view-inspected", nil)
	if err != nil {
		return result, err
	}
	var response struct {
		View  *storageActorIOView `json:"view,omitempty"`
		Error string              `json:"error,omitempty"`
	}
	if err := decodeStorageActorAction(frame.Payload, &response); err != nil {
		return result, err
	}
	if response.View == nil || response.Error != "" {
		return result, errors.New("original PID1 I/O view unavailable: " + response.Error)
	}
	result = *response.View
	root := a.finalObservation.Rootfs
	if root.IODNS == nil || !reflect.DeepEqual(*root.IODNS, result.DNS) || result.Root != storageActorSnapshotIdentity(a.rootMetadata.Root) || !matchesActorProjection(result.StaticSource, static) || !matchesActorProjection(result.SpoolSource, a.applicationSpool.record.Leaf) || result.StaticDigest != server.journal.origin.StaticShimSHA256 || result.MountInfo == "" {
		return storageActorIOView{}, errors.New("PID1 I/O source differs from held actor originals")
	}
	if a.workspaceSeal != nil {
		digest, err := storageActorRecoveryHash(*a.workspaceSeal)
		if err != nil || digest != result.WorkspaceSealSHA256 {
			return storageActorIOView{}, errors.Join(errors.New("I/O PID1 lost original Workspace mount seal"), err)
		}
	} else if result.WorkspaceSealSHA256 != "" {
		return storageActorIOView{}, errors.New("I/O PID1 unexpectedly carries a Workspace mount")
	}
	return result, nil
}
