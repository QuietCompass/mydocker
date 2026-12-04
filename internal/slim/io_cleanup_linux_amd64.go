//go:build linux && amd64

package slim

import (
	"context"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// ioOriginalCgroup preserves every durable actual field without deriving a
// current authority from logical paths or controller limits.
func ioOriginalCgroup(original ownership.IOObjectIdentity) cgroupv2.IOControlIdentity {
	return cgroupv2.IOControlIdentity{Device: original.Device, Inode: original.Inode, MountID: original.MountID, UniqueMountID: original.UniqueMountID, Mode: original.Mode, UID: original.UID, GID: original.GID}
}

// ObserveIOCgroup reads only original directory lifetime, independently of a
// terminal or absent init. Unknown identity never becomes cleanup authority.
func (provider *IOProvider) ObserveIOCgroup(ctx context.Context, request providerapi.IOCgroupRequest) (providerapi.ResourceObservation, error) {
	if err := request.Validate(); err != nil {
		return providerapi.ResourceObservation{}, err
	}
	present, err := provider.manager.ObserveOriginalIO(ctx, request.Intent.SandboxID, request.Intent.AttemptID, request.Intent.BootID, ioOriginalCgroup(request.Intent.Cgroup))
	if err != nil {
		return providerapi.ResourceObservation{Presence: providerapi.PresenceUnknown, Reason: "original I/O cgroup epoch or directory identity could not be verified"}, nil
	}
	if !present {
		return providerapi.ResourceObservation{Presence: providerapi.PresenceAbsent, Verified: true}, nil
	}
	return providerapi.ResourceObservation{Presence: providerapi.PresencePresent, Verified: true, EvidenceSHA256: request.Cgroup.EvidenceSHA256}, nil
}

// RemoveIOCgroup retains controls through normal removal of the exact empty
// original. It cannot refill rows, clear swap policy or touch a replacement.
func (provider *IOProvider) RemoveIOCgroup(ctx context.Context, request providerapi.IOCgroupRequest) (providerapi.CleanupObservation, error) {
	if err := request.Validate(); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	present, err := provider.manager.RemoveOriginalIO(ctx, request.Intent.SandboxID, request.Intent.AttemptID, request.Intent.BootID, ioOriginalCgroup(request.Intent.Cgroup))
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	disposition := providerapi.CleanupAlreadyAbsent
	if present {
		disposition = providerapi.CleanupRemoved
	}
	return providerapi.CleanupObservation{Disposition: disposition, After: providerapi.ResourceObservation{Presence: providerapi.PresenceAbsent, Verified: true}}, nil
}

var _ providerapi.IOCgroupOwner = (*IOProvider)(nil)
