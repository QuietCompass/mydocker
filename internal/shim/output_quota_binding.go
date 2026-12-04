package shim

import (
	"errors"

	"mydocker/internal/logstore"
)

// RuntimeOutputQuotaBinding converts a complete immutable init config into
// writer/reader authority without reading a log or performing filesystem work.
// It verifies the original wrapper digest, never re-signs the config, and keeps
// nil quotas on the legacy format. Callers must not sniff headers and fall back.
func RuntimeOutputQuotaBinding(config RuntimeConfig) (*logstore.QuotaBinding, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if config.Mode != ModeInit {
		return nil, errors.New("output quota binding requires an init config")
	}
	digest, err := RuntimeConfigEvidence(config)
	if err != nil || config.WrapperEvidence == "" || digest != config.WrapperEvidence {
		return nil, errors.Join(errors.New("output quota runtime configuration evidence differs"), err)
	}
	if config.EffectiveOutputQuota == nil {
		return nil, nil
	}
	binding := logstore.QuotaBinding{
		Owner:                 config.Owner,
		Identity:              logstore.Identity{ContainerID: config.ContainerID, AttemptID: config.AttemptID},
		WrapperEvidenceSHA256: config.WrapperEvidence,
		Policy:                config.EffectiveOutputQuota.Clone(),
		PolicySHA256:          config.OutputQuotaSHA256,
	}
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	return &binding, nil
}
