package bundle

import (
	"errors"
	"fmt"

	"mydocker/internal/rootfsview"
)

// bindRootfsView resolves only explicit image-backed restricted input and
// freezes its complete plan in v3 without changing the existing security policy.
func (bundle *Bundle) bindRootfsView(input Input) error {
	if input.RootfsView == nil {
		return nil
	}
	if err := input.RootfsView.ValidateFor(input.ImageDigest, "", input.Process); err != nil {
		return fmt.Errorf("validate bundle rootfs view: %w", err)
	}
	plan, err := rootfsview.Resolve(input.RootfsView.Profile)
	if err != nil {
		return fmt.Errorf("resolve bundle rootfs view: %w", err)
	}
	digest, err := plan.EvidenceDigest()
	if err != nil {
		return fmt.Errorf("bind bundle rootfs view: %w", err)
	}
	bundle.SchemaVersion = RootfsViewSchemaVersion
	bundle.RootfsView = input.RootfsView.Clone()
	bundle.EffectiveRootfsView = &plan
	bundle.RootfsViewSHA256 = digest
	return nil
}

// validateRootfsView rejects reinterpretation of legacy bundles and requires
// every v3 intent, effective plan and digest to describe the same fixed view.
// Workspace v4 may omit the entire view, but never part of a supplied view.
func (bundle Bundle) validateRootfsView() error {
	if bundle.SchemaVersion == WallTimeSchemaVersion {
		return bundle.wallTimeBase().validateRootfsView()
	}
	if bundle.SchemaVersion == OutputQuotaSchemaVersion {
		return bundle.outputQuotaBase().validateRootfsView()
	}
	if bundle.SchemaVersion != RootfsViewSchemaVersion && (bundle.SchemaVersion != WorkspaceSchemaVersion || bundle.RootfsView == nil) {
		if bundle.RootfsView != nil || bundle.EffectiveRootfsView != nil || bundle.RootfsViewSHA256 != "" {
			return errors.New("bundle schema before v3 cannot contain a rootfs view")
		}
		return nil
	}
	if bundle.RootfsView == nil || bundle.EffectiveRootfsView == nil {
		return errors.New("bundle schema v3 requires explicit and effective rootfs view")
	}
	if err := bundle.RootfsView.ValidateFor(bundle.ImageDigest, "", bundle.Process); err != nil {
		return err
	}
	if err := bundle.EffectiveRootfsView.Validate(); err != nil {
		return err
	}
	if bundle.EffectiveRootfsView.Profile != bundle.RootfsView.Profile {
		return errors.New("effective rootfs view differs from immutable intent")
	}
	digest, err := bundle.EffectiveRootfsView.EvidenceDigest()
	if err != nil {
		return err
	}
	if digest != bundle.RootfsViewSHA256 {
		return errors.New("effective rootfs view digest does not match")
	}
	return nil
}
