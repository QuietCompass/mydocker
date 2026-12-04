package daemon

import (
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/storagepolicy"
)

// storageLimitsToDomain copies public intent before Sandbox lifecycle ownership.
func storageLimitsToDomain(limits *v1.StorageLimits) *storagepolicy.Limits {
	if limits == nil {
		return nil
	}
	value := storagepolicy.Limits(*limits)
	return &value
}

// projectStorageLimits returns detached Sandbox input without allocation data.
func projectStorageLimits(limits *storagepolicy.Limits) *v1.StorageLimits {
	if limits == nil {
		return nil
	}
	value := v1.StorageLimits(*limits)
	return &value
}

// projectStoragePolicy copies the effective immutable policy for Attempt output.
func projectStoragePolicy(policy *storagepolicy.Policy) *v1.StoragePolicy {
	if policy == nil {
		return nil
	}
	value := v1.StoragePolicy(*policy)
	return &value
}

// projectWorkspaceStoragePolicy copies the independent persistent data budget
// without exposing project identifiers or aliasing immutable domain state.
func projectWorkspaceStoragePolicy(policy *storagepolicy.Policy) *v1.WorkspaceStoragePolicy {
	if policy == nil {
		return nil
	}
	value := v1.WorkspaceStoragePolicy(*policy)
	return &value
}
