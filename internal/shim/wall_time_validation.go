package shim

import (
	"errors"
	"reflect"
)

// ValidateRuntimeWallTimeObservation binds a private observation to the complete
// original runtime config, without promoting policy alone into timer evidence.
// Consumers must separately authenticate the live peer and persisted anchor.
func ValidateRuntimeWallTimeObservation(config RuntimeConfig, observation Observation) error {
	if config.EffectiveWallTime == nil && observation.WallTime == nil {
		return nil
	}
	if err := config.Validate(); err != nil {
		return err
	}
	digest, err := RuntimeConfigEvidence(config)
	if err != nil {
		return err
	}
	if digest != config.WrapperEvidence {
		return errors.New("wall-time config evidence changed")
	}
	if err := observation.Validate(); err != nil {
		return err
	}
	if config.EffectiveWallTime == nil {
		if observation.WallTime != nil {
			return errors.New("untimed config cannot adopt wall-time observations")
		}
		return nil
	}
	if observation.WallTime == nil {
		return errors.New("timed config lacks real supervisor observation")
	}
	expected, err := RuntimeWallTimeAnchorBinding(config, observation.WallTime.Binding.Clock)
	if err != nil {
		return err
	}
	if expected == nil || !reflect.DeepEqual(*expected, observation.WallTime.Binding) {
		return errors.New("wall-time observation changed full runtime authority")
	}
	return nil
}

// ValidateRuntimeWallTimeTerminal checks the complete original config binding
// behind a timed terminal, preserving the legacy nil vocabulary exactly.
func ValidateRuntimeWallTimeTerminal(config RuntimeConfig, terminal TerminalRecord) error {
	if config.EffectiveWallTime == nil && terminal.WallTime == nil {
		return nil
	}
	if err := config.Validate(); err != nil {
		return err
	}
	digest, err := RuntimeConfigEvidence(config)
	if err != nil {
		return err
	}
	if digest != config.WrapperEvidence {
		return errors.New("wall-time config evidence changed")
	}
	if err := terminal.Validate(); err != nil {
		return err
	}
	if config.EffectiveWallTime == nil {
		if terminal.WallTime != nil {
			return errors.New("untimed config cannot adopt wall-time terminal")
		}
		return nil
	}
	if terminal.WallTime == nil {
		return errors.New("timed config lacks real terminal supervision")
	}
	expected, err := RuntimeWallTimeAnchorBinding(config, terminal.WallTime.Binding.Clock)
	if err != nil {
		return err
	}
	if expected == nil || !reflect.DeepEqual(*expected, terminal.WallTime.Binding) {
		return errors.New("wall-time terminal changed full runtime authority")
	}
	return nil
}
