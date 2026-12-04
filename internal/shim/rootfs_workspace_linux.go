//go:build linux

package shim

import (
	"context"
	"errors"
	"reflect"

	"golang.org/x/sys/unix"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
)

// NewPID1RootfsPreparerWithWorkspace binds the complete lease and optional view
// before DNS publication. The caller retains the validated private owner FD.
func NewPID1RootfsPreparerWithWorkspace(ownerDirectoryFD int, binding ownership.WorkspaceAttachmentBinding, plan *rootfsview.Plan) (*PID1RootfsPreparer, error) {
	if ownerDirectoryFD < 3 {
		return nil, errors.New("workspace rootfs preparer requires retained owner directory")
	}
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	var view *rootfsview.Plan
	if plan != nil {
		if err := plan.Validate(); err != nil {
			return nil, err
		}
		v := plan.Clone()
		view = &v
	}
	return &PID1RootfsPreparer{ops: isolation.NewSystemOps(), ownerDirectoryFD: ownerDirectoryFD, expectedWorkspace: binding.Clone(), expectedView: view}, nil
}

// validateWorkspaceRootfsRequest rejects downgrade and substitution before the
// DNS temporary source or any namespace/mount effect can be created.
func (preparer *PID1RootfsPreparer) validateWorkspaceRootfsRequest(request RootfsRequest) error {
	if preparer == nil || preparer.ops == nil || preparer.ownerDirectoryFD < 3 || preparer.expectedWorkspace == nil {
		return errors.New("workspace rootfs preparer is not configured")
	}
	if err := request.Validate(); err != nil {
		return err
	}
	if request.SchemaVersion != WorkspaceRootfsRequestVersion || !reflect.DeepEqual(preparer.expectedWorkspace, request.Workspace) || !reflect.DeepEqual(preparer.expectedView, request.RootfsView) {
		return errors.New("workspace rootfs request differs from immutable launch intent")
	}
	return nil
}

// PrepareWorkspaceRootfs owns the temporary DNS inode and returns the actual
// finalizer evidence only after the complete one-shot pivot and all cleanup succeed.
func (preparer *PID1RootfsPreparer) PrepareWorkspaceRootfs(request RootfsRequest) (actual isolation.WorkspaceRootfsEvidence, view *isolation.RootfsViewEvidence, resultErr error) {
	if err := preparer.validateWorkspaceRootfsRequest(request); err != nil {
		return isolation.WorkspaceRootfsEvidence{}, nil, err
	}
	dnsFD, err := createDNSMountSource(preparer.ownerDirectoryFD, request.DNS)
	if err != nil {
		return isolation.WorkspaceRootfsEvidence{}, nil, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, removeDNSMountSource(preparer.ownerDirectoryFD, dnsFD), unix.Close(dnsFD))
		if resultErr != nil {
			actual = isolation.WorkspaceRootfsEvidence{}
			view = nil
			preparer.ioDNS = nil
		}
	}()
	if err := preparer.captureIODNSOriginal(dnsFD); err != nil {
		return isolation.WorkspaceRootfsEvidence{}, nil, err
	}
	bootstrap := isolation.PID1Bootstrap{SchemaVersion: isolation.PID1BootstrapSchemaVersion, Namespaces: isolation.CreatedNamespaceSet{Inodes: map[isolation.NamespaceType]uint64{isolation.NamespacePID: request.PIDNamespaceInode, isolation.NamespaceMount: request.MountNamespaceInode}}, Rootfs: request.Source}
	resultErr = isolation.RunPID1Child(context.Background(), preparer.ops, bootstrap, func(ctx context.Context, helper *isolation.LockedHelper) error {
		var err error
		actual, view, err = helper.PrepareRootWithWorkspace(ctx, request.Source, dnsFD, request.RootfsView, request.WorkspaceBindingSHA256)
		if err == nil {
			err = preparer.captureIODNSTarget()
		}
		return err
	})
	return actual, view, resultErr
}
