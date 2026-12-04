//go:build linux && !amd64

package cgroupv2

import (
	"context"
	"errors"
	"mydocker/internal/domain"
)

// PrepareIOControllers refuses the public profile where its original-FD and
// filesystem generation ABI has not been implemented and verified.
func (m *Manager) PrepareIOControllers(context.Context, domain.SandboxID) error {
	return errors.New("managed I/O requires the verified Linux amd64 native ABI")
}
