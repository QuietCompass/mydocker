package shim

import (
	"fmt"

	"mydocker/internal/strictjson"
)

// DecodeRuntimeConfig validates immutable config bytes already read through a
// caller-owned secure descriptor. It performs no path lookup or host action.
func DecodeRuntimeConfig(payload []byte) (RuntimeConfig, error) {
	if len(payload) > maxRuntimeConfigBytes {
		return RuntimeConfig{}, fmt.Errorf("runtime config exceeds size limit")
	}
	if err := validateRuntimeConfigVocabulary(payload); err != nil {
		return RuntimeConfig{}, fmt.Errorf("runtime config version vocabulary: %w", err)
	}
	var config RuntimeConfig
	if err := strictjson.Decode(payload, &config); err != nil {
		return RuntimeConfig{}, fmt.Errorf("decode runtime config: %w", err)
	}
	if err := config.Validate(); err != nil {
		return RuntimeConfig{}, err
	}
	return config, nil
}
