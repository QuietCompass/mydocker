package v1

import "mydocker/internal/walltime"

// validateWallTimeLimit checks explicit milliseconds without treating nil as a default.
func validateWallTimeLimit(value *int64) error {
	if value == nil {
		return nil
	}
	if _, err := walltime.Resolve(*value); err != nil {
		return NewError(CodeInvalidArgument, "wall_time_limit_ms", err.Error())
	}
	return nil
}
