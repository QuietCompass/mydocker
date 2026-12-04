//go:build !linux

package shim

import (
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
)

// NewPID1RootfsPreparerWithWorkspace refuses to create Linux mutation authority
// on unsupported platforms, including when an optional devpts view is absent.
func NewPID1RootfsPreparerWithWorkspace(int, ownership.WorkspaceAttachmentBinding, *rootfsview.Plan) (*PID1RootfsPreparer, error) {
	return nil, isolation.ErrUnsupportedPlatform
}

// PrepareWorkspaceRootfs cannot synthesize a Linux root/target observation.
func (*PID1RootfsPreparer) PrepareWorkspaceRootfs(RootfsRequest) (isolation.WorkspaceRootfsEvidence, *isolation.RootfsViewEvidence, error) {
	return isolation.WorkspaceRootfsEvidence{}, nil, isolation.ErrUnsupportedPlatform
}
