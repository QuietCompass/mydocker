//go:build !linux

package shim

import (
	"errors"
	"os"
)

// NewRuntimeWallTimeController preserves nil legacy behavior while rejecting
// explicit policies on kernels without the required PID1/timerfd protocol.
func NewRuntimeWallTimeController(config RuntimeConfig, _ *os.File) (*WallTimeController, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if config.EffectiveWallTime == nil {
		return nil, nil
	}
	return nil, errors.New("Attempt wall-time enforcement requires Linux")
}
