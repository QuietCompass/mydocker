//go:build linux && amd64

package main

import (
	"mydocker/internal/cgroupv2"
	"mydocker/internal/filesystem"
	"mydocker/internal/provider"
	"mydocker/internal/slim"
	"mydocker/internal/workspace"
)

// wirePublicIO connects the public final stage to the exact production owners;
// missing OCI storage keeps the optional profile unavailable without effects.
func wirePublicIO(launcher *slim.LinuxShimLauncher, manager *cgroupv2.Manager, storage *filesystem.Provider, attachments *workspace.AttachmentStore) (provider.IOAdmission, error) {
	if storage == nil {
		return nil, nil
	}
	var source provider.IOWorkspaceSources
	if attachments != nil {
		source = attachments
	}
	return slim.NewIOProvider(launcher, manager, storage, source)
}
