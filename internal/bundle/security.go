package bundle

import (
	"encoding/json"
	"errors"
	"fmt"

	"mydocker/internal/rootfsview"
	"mydocker/internal/security"
	"mydocker/internal/strictjson"
)

// validateSecurityPolicy binds v2/v3/v4 to the exact versioned built-in policy while
// keeping nil legacy semantics and refusing OCI User/security reinterpretation.
func (bundle Bundle) validateSecurityPolicy() error {
	if bundle.SchemaVersion == WallTimeSchemaVersion {
		return bundle.wallTimeBase().validateSecurityPolicy()
	}
	if bundle.SchemaVersion == OutputQuotaSchemaVersion {
		return bundle.outputQuotaBase().validateSecurityPolicy()
	}
	if bundle.SchemaVersion == SchemaVersion {
		if bundle.Process.Security != nil || bundle.EffectiveSecurity != nil || bundle.SecurityPolicySHA256 != "" {
			return errors.New("schema v1 cannot contain execution security")
		}
		return nil
	}
	if bundle.Process.Security == nil || bundle.EffectiveSecurity == nil {
		return errors.New("schema v2 requires explicit and effective execution security")
	}
	if bundle.User != "" {
		return errors.New("schema v2 does not resolve OCI User; use explicit execution security")
	}
	if err := bundle.EffectiveSecurity.ValidateFor(*bundle.Process.Security); err != nil {
		return err
	}
	digest, err := bundle.EffectiveSecurity.EvidenceDigest()
	if err != nil {
		return err
	}
	if bundle.SecurityPolicySHA256 != digest {
		return errors.New("effective execution policy digest does not match")
	}
	return nil
}

// decodeBundlePayload preserves raw version boundaries before typed defaults
// could erase a forbidden null. Duplicate, unknown, or case-aliased fields are
// rejected by strictjson; effective security and v3 view must be complete.
func decodeBundlePayload(payload []byte) (Bundle, error) {
	var value Bundle
	if err := strictjson.Decode(payload, &value); err != nil {
		return Bundle{}, fmt.Errorf("%w: decode bundle: %v", ErrCorrupt, err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		return Bundle{}, fmt.Errorf("%w: decode bundle members: %v", ErrCorrupt, err)
	}
	if err := validateExecutorVocabulary(raw, value); err != nil {
		return Bundle{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	executorBase := value.executorBase()
	if err := validateIOVocabulary(raw, executorBase); err != nil {
		return Bundle{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if err := validateWallTimeVocabulary(raw, executorBase.ioBase()); err != nil {
		return Bundle{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	base := executorBase.ioBase().wallTimeBase()
	if err := validateOutputQuotaVocabulary(raw, base); err != nil {
		return Bundle{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	version := base.SchemaVersion
	if version == OutputQuotaSchemaVersion {
		version = base.outputQuotaBase().SchemaVersion
	}
	if version == SchemaVersion {
		for _, field := range []string{"effective_security", "security_policy_sha256"} {
			if _, present := raw[field]; present {
				return Bundle{}, fmt.Errorf("%w: schema v1 forbids %s, including null", ErrCorrupt, field)
			}
		}
		var process map[string]json.RawMessage
		if err := json.Unmarshal(raw["process"], &process); err != nil {
			return Bundle{}, fmt.Errorf("%w: decode legacy process: %v", ErrCorrupt, err)
		}
		if _, present := process["security"]; present {
			return Bundle{}, fmt.Errorf("%w: schema v1 forbids process.security, including null", ErrCorrupt)
		}
	}
	if version == SchemaVersion || version == RestrictedSchemaVersion {
		for _, field := range []string{"rootfs_view", "effective_rootfs_view", "rootfs_view_sha256"} {
			if _, present := raw[field]; present {
				return Bundle{}, fmt.Errorf("%w: bundle schema before v3 forbids %s, including null", ErrCorrupt, field)
			}
		}
	}
	if err := value.Validate(); err != nil {
		return Bundle{}, err
	}
	if err := validateWorkspaceVocabulary(raw, base.outputQuotaBase()); err != nil {
		return Bundle{}, fmt.Errorf("%w: workspace vocabulary: %v", ErrCorrupt, err)
	}
	if version == RestrictedSchemaVersion || version == RootfsViewSchemaVersion || version == WorkspaceSchemaVersion {
		if err := security.ValidatePolicyJSON(raw["effective_security"], *value.EffectiveSecurity); err != nil {
			return Bundle{}, fmt.Errorf("%w: effective security document: %v", ErrCorrupt, err)
		}
	}
	if version == RootfsViewSchemaVersion || version == WorkspaceSchemaVersion && value.RootfsView != nil {
		if err := rootfsview.ValidatePlanJSON(raw["effective_rootfs_view"], *value.EffectiveRootfsView); err != nil {
			return Bundle{}, fmt.Errorf("%w: effective rootfs view document: %v", ErrCorrupt, err)
		}
	}
	return value, nil
}
