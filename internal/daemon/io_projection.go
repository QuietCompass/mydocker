package daemon

import (
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
)

// ioPolicyToDomain copies the complete API policy without borrowing caller
// memory; validation belongs to the request and immutable domain boundaries.
func ioPolicyToDomain(policy *v1.IOPolicy) *domain.IOPolicy {
	if policy == nil {
		return nil
	}
	return &domain.IOPolicy{Profile: policy.Profile,
		ReadBytesPerSecond:  domain.IOScalar(policy.ReadBytesPerSecond),
		WriteBytesPerSecond: domain.IOScalar(policy.WriteBytesPerSecond),
		ReadIOPS:            domain.IOScalar(policy.ReadIOPS), WriteIOPS: domain.IOScalar(policy.WriteIOPS)}
}

// projectIOPolicy preserves every requested axis in an independent response;
// the policy alone does not assert that kernel enforcement has been verified.
func projectIOPolicy(policy *domain.IOPolicy) *v1.IOPolicy {
	if policy == nil {
		return nil
	}
	return &v1.IOPolicy{Profile: policy.Profile,
		ReadBytesPerSecond:  v1.IOScalar(policy.ReadBytesPerSecond),
		WriteBytesPerSecond: v1.IOScalar(policy.WriteBytesPerSecond),
		ReadIOPS:            v1.IOScalar(policy.ReadIOPS), WriteIOPS: v1.IOScalar(policy.WriteIOPS)}
}
