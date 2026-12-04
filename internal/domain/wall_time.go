package domain

import "mydocker/internal/walltime"

// validateWallTimeLimit validates only explicit intent, preserving old omission.
func validateWallTimeLimit(value *int64) error {
	if value == nil {
		return nil
	}
	if _, err := walltime.Resolve(*value); err != nil {
		return NewError(CodeInvalidArgument, "wall_time_limit_ms", err.Error())
	}
	return nil
}

// ValidateWallTimeProcess requires a fixed non-root restricted process whenever
// a copied Attempt limit is present. It validates intent, never timer execution.
func ValidateWallTimeProcess(value *int64, process ProcessSpec) error {
	if err := validateWallTimeLimit(value); err != nil {
		return err
	}
	if value == nil {
		return nil
	}
	if process.Security == nil {
		return NewError(CodeInvalidArgument, "wall_time_limit_ms", "requires explicit restricted-v1 execution security")
	}
	return process.Security.Validate()
}
