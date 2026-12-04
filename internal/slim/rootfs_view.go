package slim

import (
	"errors"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/rootfsview"
	"mydocker/internal/shim"
)

// resolveLaunchRootfsView validates the exact pending bundle/source binding
// before producing a fixed view plan; legacy requests cannot carry new evidence.
func resolveLaunchRootfsView(request RootfsLaunch) (*rootfsview.Plan, error) {
	if err := validateLaunchWorkspace(request); err != nil {
		return nil, err
	}
	if request.RootfsView == nil {
		if request.Workspace != nil {
			return nil, validateLaunchWorkspace(request)
		}
		if request.Bundle != nil {
			return nil, errors.New("legacy rootfs launch cannot contain view bundle evidence")
		}
		return nil, nil
	}
	if err := request.RootfsView.Validate(); err != nil {
		return nil, err
	}
	if request.Bundle == nil {
		return nil, errors.New("rootfs view requires exact bundle evidence")
	}
	bundle := *request.Bundle
	if err := (provider.OwnedReceiptRequest{Owner: request.Owner, Receipt: bundle}).ValidateFor(ownership.ProviderFilesystem, ownership.KindBundle); err != nil {
		return nil, err
	}
	if bundle.Adopted || bundle.Attributes["attempt_id"] != string(request.AttemptID) || bundle.Attributes["rootfs_source_id"] != string(request.SourceID) || bundle.Attributes["rootfs_view_profile"] != request.RootfsView.Profile {
		return nil, errors.New("rootfs view bundle does not bind the pending Attempt, source and profile")
	}
	if err := domain.ValidateSHA256Digest("rootfs view image", bundle.Attributes["image_digest"]); err != nil {
		return nil, err
	}
	plan, err := rootfsview.Resolve(request.RootfsView.Profile)
	if err != nil {
		return nil, err
	}
	return &plan, nil
}

// validateRuntimeRootfsView prevents a command or bundle from substituting
// the immutable view/image selected before PID1 launch; it performs no effect.
func validateRuntimeRootfsView(request RootfsLaunch, command shim.RootfsRequest, config shim.RuntimeConfig) error {
	if err := validateRuntimeWorkspace(request, command, config); err != nil {
		return err
	}
	if !reflect.DeepEqual(config.RootfsView, request.RootfsView) || !reflect.DeepEqual(config.EffectiveRootfsView, command.RootfsView) || config.RootfsViewSHA256 != command.RootfsViewSHA256 {
		return errors.New("rootfs view command differs from immutable init configuration")
	}
	if request.RootfsView == nil {
		if config.RootfsViewImageDigest != "" || (request.Workspace == nil && command.BundleEvidenceSHA256 != "") {
			return errors.New("legacy rootfs command carries new image evidence")
		}
		return nil
	}
	if request.Bundle == nil || request.Bundle.EvidenceSHA256 != command.BundleEvidenceSHA256 || request.Bundle.Attributes["image_digest"] != config.RootfsViewImageDigest {
		return errors.New("rootfs bundle differs from the image selected before init launch")
	}
	return request.RootfsView.ValidateFor(config.RootfsViewImageDigest, "", config.Process)
}
