// Package storagequota implements fixed ext4 project quota allocation and its
// narrow kernel boundary. A policy alone is not enforcement authority.
package storagequota

import "mydocker/internal/storagepolicy"

const (
	// SchemaVersion preserves the allocator's existing complete policy format.
	SchemaVersion = storagepolicy.SchemaVersion
	// Profile selects fixed native ext4 project accounting and its execution guard.
	Profile = storagepolicy.Profile
	// QuotaBlockBytes is the hard-limit unit, distinct from usage bytes.
	QuotaBlockBytes = storagepolicy.QuotaBlockBytes
	// MinAllocatedBytes is the fixed product admission lower bound.
	MinAllocatedBytes = storagepolicy.MinAllocatedBytes
	// MaxAllocatedBytes is the fixed product admission upper bound.
	MaxAllocatedBytes = storagepolicy.MaxAllocatedBytes
	// MinInodes includes every charged directory and other inode.
	MinInodes = storagepolicy.MinInodes
	// MaxInodes bounds the first profile's accepted inode intent.
	MaxInodes = storagepolicy.MaxInodes
	// MaxPolicyJSONBytes bounds complete policy decoding before allocation.
	MaxPolicyJSONBytes = storagepolicy.MaxPolicyJSONBytes
)

// Scope aliases the pure resource scope without introducing allocator authority.
type Scope = storagepolicy.Scope

const (
	// AttemptUpperWork charges one Attempt's exclusive writable OverlayFS trees.
	AttemptUpperWork = storagepolicy.AttemptUpperWork
	// WorkspaceData charges persistent data across successive attachments.
	WorkspaceData = storagepolicy.WorkspaceData
)

// Limits retains the existing paired admission API and its validation methods.
type Limits = storagepolicy.Limits

// Policy retains the existing immutable semantics, JSON and evidence digest;
// domain values can use the same pure type without importing the allocator.
type Policy = storagepolicy.Policy

// Resolve delegates pure intent validation; allocation and kernel evidence are
// still separate operations and no storage effect is performed here.
func Resolve(scope Scope, limits Limits) (Policy, error) {
	return storagepolicy.Resolve(scope, limits)
}

// ValidateLimitsJSON retains strict complete-member validation for allocator
// callers and rejects a document that disagrees with the supplied value.
func ValidateLimitsJSON(payload []byte, limits Limits) error {
	return storagepolicy.ValidateLimitsJSON(payload, limits)
}

// ValidatePolicyJSON preserves the existing complete wire contract, including
// explicit false members and rejection of missing, aliased or duplicate keys.
func ValidatePolicyJSON(payload []byte, policy Policy) error {
	return storagepolicy.ValidatePolicyJSON(payload, policy)
}
