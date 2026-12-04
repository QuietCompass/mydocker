package shim

import (
	"errors"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/rootfsview"
)

// BindRuntimeRootfsView freezes explicit mount intent after security binding,
// before launch publication. Nil preserves exact v1/v2 bytes; a prior view
// cannot be overwritten or removed by another binding call.
func BindRuntimeRootfsView(config RuntimeConfig, view *domain.AttemptRootfsViewSpec, imageDigest string) (RuntimeConfig, error) {
	if config.RootfsView != nil || config.EffectiveRootfsView != nil || config.RootfsViewSHA256 != "" || config.RootfsViewImageDigest != "" || config.SchemaVersion == RootfsViewRuntimeConfigVersion || config.SchemaVersion == WorkspaceRuntimeConfigVersion || config.Workspace != nil || config.WorkspaceBindingSHA256 != "" || config.WorkspaceImageDigest != "" {
		return RuntimeConfig{}, errors.New("runtime rootfs view requires an unbound view intent")
	}
	if err := config.validateSecurity(); err != nil {
		return RuntimeConfig{}, err
	}
	if view == nil {
		if imageDigest != "" {
			return RuntimeConfig{}, errors.New("legacy runtime view cannot carry image evidence")
		}
		return config, nil
	}
	if config.SchemaVersion != RestrictedRuntimeConfigVersion || config.Mode != ModeInit || config.Process.Security == nil {
		return RuntimeConfig{}, errors.New("runtime rootfs view requires explicit restricted init security")
	}
	if err := view.ValidateFor(imageDigest, "", config.Process); err != nil {
		return RuntimeConfig{}, err
	}
	plan, err := rootfsview.Resolve(view.Profile)
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("resolve runtime rootfs view: %w", err)
	}
	digest, err := plan.EvidenceDigest()
	if err != nil {
		return RuntimeConfig{}, err
	}
	config.RootfsView = view.Clone()
	config.EffectiveRootfsView = &plan
	config.RootfsViewSHA256 = digest
	config.RootfsViewImageDigest = imageDigest
	config.SchemaVersion = RootfsViewRuntimeConfigVersion
	return config, nil
}

// validateRootfsView enforces an independent complete v3 view while retaining
// the original security policy and refusing new view vocabulary in older versions.
// Workspace v4 permits an absent view only when every associated field is absent.
func (config RuntimeConfig) validateRootfsView() error {
	if config.SchemaVersion != RootfsViewRuntimeConfigVersion && (config.SchemaVersion != WorkspaceRuntimeConfigVersion || config.RootfsView == nil) {
		if config.RootfsView != nil || config.EffectiveRootfsView != nil || config.RootfsViewSHA256 != "" || config.RootfsViewImageDigest != "" {
			return errors.New("runtime config before v3 cannot contain a rootfs view")
		}
		return nil
	}
	if config.RootfsView == nil || config.EffectiveRootfsView == nil || config.Mode != ModeInit || config.Process.Security == nil {
		return errors.New("runtime config v3 requires a restricted init and complete rootfs view")
	}
	if err := config.RootfsView.ValidateFor(config.RootfsViewImageDigest, "", config.Process); err != nil {
		return err
	}
	if err := config.EffectiveRootfsView.Validate(); err != nil {
		return err
	}
	if config.EffectiveRootfsView.Profile != config.RootfsView.Profile {
		return errors.New("runtime effective rootfs view differs from explicit intent")
	}
	digest, err := config.EffectiveRootfsView.EvidenceDigest()
	if err != nil {
		return err
	}
	if !validDigest(config.RootfsViewSHA256) || config.RootfsViewSHA256 != digest {
		return errors.New("runtime effective rootfs view digest does not match")
	}
	return nil
}
