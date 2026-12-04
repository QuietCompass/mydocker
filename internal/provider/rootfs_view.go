package provider

import (
	"errors"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
)

// validateBundleRootfsView binds explicit view vocabulary to the same receipt
// that covers the complete realized bundle, without upgrading legacy receipts.
func validateBundleRootfsView(view *domain.AttemptRootfsViewSpec, receipt ownership.Receipt) error {
	profile, present := receipt.Attributes["rootfs_view_profile"]
	if view == nil {
		if present {
			return errors.New("legacy bundle must not contain rootfs view metadata")
		}
		return nil
	}
	if err := view.Validate(); err != nil {
		return err
	}
	if !present || profile != view.Profile {
		return errors.New("bundle rootfs view differs from its receipt")
	}
	return nil
}

// validateRootfsView requires the new mount intent to use its exact pending
// image bundle; the isolation provider separately compares its runtime config
// and effective plan before any mount. A receipt alone does not prove a mount.
func (request RootfsRequest) validateRootfsView() error {
	if request.RootfsView == nil && request.Workspace == nil {
		if request.Bundle != nil {
			return errors.New("legacy rootfs request must not contain a bundle binding")
		}
		return nil
	}
	if request.Workspace != nil {
		if err := request.Workspace.Validate(); err != nil {
			return err
		}
		if request.Workspace.Owner != request.Owner || request.Workspace.AttemptID != request.AttemptID || request.Process.Attributes["sandbox_id"] != string(request.Workspace.SandboxID) {
			return errors.New("rootfs Workspace differs from exact init scope")
		}
	}
	if request.Bundle == nil {
		return errors.New("rootfs view requires a verified image bundle receipt")
	}
	if err := validateReceipt(request.Owner, *request.Bundle, ownership.ProviderFilesystem, ownership.KindBundle); err != nil {
		return fmt.Errorf("rootfs view bundle: %w", err)
	}
	if err := ValidateWorkspaceBundleBinding(request.Workspace, *request.Bundle); err != nil {
		return err
	}
	if request.Bundle.Adopted {
		return errors.New("rootfs view bundle must remain pending during acquisition")
	}
	if err := validateBundleRootfsView(request.RootfsView, *request.Bundle); err != nil {
		return err
	}
	attributes := request.Bundle.Attributes
	if err := domain.ValidateSHA256Digest("rootfs bundle image_digest", attributes["image_digest"]); err != nil {
		return err
	}
	if attributes["attempt_id"] != string(request.AttemptID) || attributes["rootfs_source_id"] != string(request.SourceID) {
		return errors.New("rootfs view bundle differs from the requested Attempt or source")
	}
	return nil
}

// Clone isolates mutable process and view inputs across image-resolution boundaries.
func (request ImageProcessRequest) Clone() ImageProcessRequest {
	request.Process = request.Process.Clone()
	request.RootfsView = request.RootfsView.Clone()
	return request
}

// Clone retains exact acquisition authority while isolating all bundle inputs from caller aliases.
func (request BundleRequest) Clone() BundleRequest {
	request.Workspace = request.Workspace.Clone()
	request.Snapshot = request.Snapshot.Clone()
	request.Overlay = request.Overlay.Clone()
	request.Cgroup = request.Cgroup.Clone()
	request.PID = request.PID.Clone()
	request.Mount = request.Mount.Clone()
	request.SandboxNamespaces = request.SandboxNamespaces.Clone()
	request.Process = request.Process.Clone()
	request.Limits = request.Limits.Clone()
	request.RootfsView = request.RootfsView.Clone()
	return request
}

// Clone keeps stable namespace receipts independently owned by each launcher request.
func (namespaces SandboxNamespaces) Clone() SandboxNamespaces {
	namespaces.UTS = namespaces.UTS.Clone()
	namespaces.IPC = namespaces.IPC.Clone()
	namespaces.Network = namespaces.Network.Clone()
	return namespaces
}

// Clone isolates init intent and dependency receipts before asynchronous launch bookkeeping.
func (request InitProcessRequest) Clone() InitProcessRequest {
	request.IO = request.IO.Clone()
	if request.WallTimeLimitMilliseconds != nil {
		value := *request.WallTimeLimitMilliseconds
		request.WallTimeLimitMilliseconds = &value
	}
	if request.OutputSpoolLimitBytes != nil {
		value := *request.OutputSpoolLimitBytes
		request.OutputSpoolLimitBytes = &value
	}
	request.Workspace = request.Workspace.Clone()
	request.Cgroup = request.Cgroup.Clone()
	request.Gate = request.Gate.Clone()
	request.Streams = request.Streams.Clone()
	request.SandboxNamespaces = request.SandboxNamespaces.Clone()
	request.Process = request.Process.Clone()
	request.RootfsView = request.RootfsView.Clone()
	return request
}

// Clone preserves legacy nil and independently retains the new image-bundle binding for rootfs preparation.
func (request RootfsRequest) Clone() RootfsRequest {
	request.Workspace = request.Workspace.Clone()
	request.Process = request.Process.Clone()
	request.PID = request.PID.Clone()
	request.Mount = request.Mount.Clone()
	request.DNS = append([]string(nil), request.DNS...)
	request.RootfsView = request.RootfsView.Clone()
	if request.Bundle != nil {
		bundle := request.Bundle.Clone()
		request.Bundle = &bundle
	}
	return request
}

// Clone returns a detached runtime projection without sharing process or mount-view intent.
func (bundle ResolvedBundle) Clone() ResolvedBundle {
	bundle.Workspace = bundle.Workspace.Clone()
	bundle.Process = bundle.Process.Clone()
	bundle.RootfsView = bundle.RootfsView.Clone()
	return bundle
}
