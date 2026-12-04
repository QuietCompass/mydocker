//go:build !linux

package shim

import (
	"mydocker/internal/isolation"
	"mydocker/internal/rootfsview"
)

// PID1RootfsPreparer is the fail-closed non-Linux placeholder for the rootful preparer.
type PID1RootfsPreparer struct{}

// NewPID1RootfsPreparer accepts the production constructor shape and returns a
// placeholder whose only operation reports the unsupported platform.
func NewPID1RootfsPreparer(int) *PID1RootfsPreparer { return &PID1RootfsPreparer{} }

// PrepareRootfs fails closed because PID namespaces, bind mounts, and pivot_root are Linux-only.
func (*PID1RootfsPreparer) PrepareRootfs(RootfsRequest) error {
	return isolation.ErrUnsupportedPlatform
}

// NewPID1RootfsPreparerWithView refuses to construct Linux view authority on
// unsupported platforms rather than silently creating a legacy preparer.
func NewPID1RootfsPreparerWithView(int, rootfsview.Plan) (*PID1RootfsPreparer, error) {
	return nil, isolation.ErrUnsupportedPlatform
}

// PrepareRootfsView cannot fabricate actual devpts evidence off Linux.
func (*PID1RootfsPreparer) PrepareRootfsView(RootfsRequest) (isolation.RootfsViewEvidence, error) {
	return isolation.RootfsViewEvidence{}, isolation.ErrUnsupportedPlatform
}
