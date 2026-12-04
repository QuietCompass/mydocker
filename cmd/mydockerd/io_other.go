//go:build !linux || !amd64

package main

import (
	"mydocker/internal/cgroupv2"
	"mydocker/internal/filesystem"
	"mydocker/internal/provider"
	"mydocker/internal/slim"
	"mydocker/internal/workspace"
)

// wirePublicIO keeps unsupported native identity ABIs unavailable; omission
// cannot be interpreted as successful I/O admission by the engine.
func wirePublicIO(_ *slim.LinuxShimLauncher, _ *cgroupv2.Manager, _ *filesystem.Provider, _ *workspace.AttachmentStore) (provider.IOAdmission, error) {
	return nil, nil
}
