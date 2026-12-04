package v1

import (
	"mydocker/internal/storagepolicy"
	"mydocker/internal/strictjson"
)

// StorageLimits requires finite allocated-byte and inode limits for each
// Attempt's upper/work tree. It contains no project ID or host path.
type StorageLimits storagepolicy.Limits

// StoragePolicy projects complete immutable accounting semantics; it describes
// intent and cannot prove quota activation or remaining capacity.
type StoragePolicy storagepolicy.Policy

// Validate applies the fixed admission units before public request effects.
func (limits StorageLimits) Validate() error { return storagepolicy.Limits(limits).Validate() }

// Validate rejects weakened policies and the separate Workspace accounting scope.
func (policy StoragePolicy) Validate() error {
	value := storagepolicy.Policy(policy)
	if err := value.Validate(); err != nil {
		return err
	}
	return validateAttemptStorageScope(value)
}

// validateAttemptStorageScope prevents a Workspace budget from replacing the
// independent Attempt upper/work budget in a Sandbox resource projection.
func validateAttemptStorageScope(policy storagepolicy.Policy) error {
	if policy.Scope != storagepolicy.AttemptUpperWork {
		return NewError(CodeInvalidArgument, "storage.scope", "must be attempt_upper_work")
	}
	return nil
}

// UnmarshalJSON requires both exact non-null finite dimensions on the wire.
func (limits *StorageLimits) UnmarshalJSON(raw []byte) error {
	var value storagepolicy.Limits
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	if err := storagepolicy.ValidateLimitsJSON(raw, value); err != nil {
		return err
	}
	*limits = StorageLimits(value)
	return nil
}

// UnmarshalJSON validates the complete fixed effective policy before projection.
func (policy *StoragePolicy) UnmarshalJSON(raw []byte) error {
	var value storagepolicy.Policy
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	if err := storagepolicy.ValidatePolicyJSON(raw, value); err != nil {
		return err
	}
	if err := validateAttemptStorageScope(value); err != nil {
		return err
	}
	*policy = StoragePolicy(value)
	return nil
}
