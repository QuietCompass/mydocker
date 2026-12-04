// Package storagepolicy defines pure, fixed ext4 project quota intent shared by
// domain values and the allocator. It performs no allocation or kernel operation.
package storagepolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/strictjson"
)

const (
	// SchemaVersion identifies complete fixed storage intent, not persisted allocations.
	SchemaVersion uint32 = 1
	// Profile selects native ext4 project accounting with a separate execution guard.
	Profile = "ext4-project-v1"
	// QuotaBlockBytes is the hard-limit unit, distinct from current usage's byte unit.
	QuotaBlockBytes int64 = 1024
	// MinAllocatedBytes is a product admission bound, not a measured filesystem limit.
	MinAllocatedBytes int64 = 16 << 20
	// MaxAllocatedBytes bounds the first profile without overflowing native qsize_t.
	MaxAllocatedBytes int64 = 1 << 40
	// MinInodes bounds admission including directory and other charged inodes.
	MinInodes int64 = 128
	// MaxInodes is the first profile's admission bound, not ext4's maximum.
	MaxInodes int64 = 1 << 20
	// MaxPolicyJSONBytes bounds complete policy decoding before allocation.
	MaxPolicyJSONBytes = 16 << 10
)

// Scope separates persistent Workspace data from each Attempt's upper/work tree.
type Scope string

const (
	// AttemptUpperWork charges one Attempt's exclusive OverlayFS writable trees.
	AttemptUpperWork Scope = "attempt_upper_work"
	// WorkspaceData charges persistent data across successive Attempt attachments.
	WorkspaceData Scope = "workspace_data"
)

// Limits requires both allocated bytes and total charged inodes; omission never
// means an unlimited dimension. Logical sparse file size is not allocated space.
type Limits struct {
	AllocatedBytes int64 `json:"allocated_bytes"`
	Inodes         int64 `json:"inodes"`
}

// Validate enforces exact admission units before any quota allocation or syscall.
func (limits Limits) Validate() error {
	if limits.AllocatedBytes < MinAllocatedBytes || limits.AllocatedBytes > MaxAllocatedBytes || limits.AllocatedBytes%QuotaBlockBytes != 0 {
		return errors.New("storage allocated_bytes must be a multiple of 1024 from 16777216 through 1099511627776")
	}
	if limits.Inodes < MinInodes || limits.Inodes > MaxInodes {
		return errors.New("storage inodes must be from 128 through 1048576")
	}
	return nil
}

// Policy records complete immutable semantics without filesystem/project IDs or
// host paths. Native ext4 metadata accounting is not an absolute volume-size cap.
type Policy struct {
	SchemaVersion   uint32 `json:"schema_version"`
	Profile         string `json:"profile"`
	Scope           Scope  `json:"scope"`
	AllocatedBytes  int64  `json:"allocated_bytes"`
	Inodes          int64  `json:"inodes"`
	QuotaBlockBytes int64  `json:"quota_block_bytes"`
	Accounting      string `json:"accounting"`
	SoftLimits      bool   `json:"soft_limits"`
	OverflowAction  string `json:"overflow_action"`
	ExecutionGuard  string `json:"execution_guard"`
}

// Resolve binds a validated pair to one fixed resource scope without touching
// storage. Callers must separately obtain durable allocation and kernel evidence.
func Resolve(scope Scope, limits Limits) (Policy, error) {
	if err := limits.Validate(); err != nil {
		return Policy{}, err
	}
	if scope != AttemptUpperWork && scope != WorkspaceData {
		return Policy{}, errors.New("storage scope must be attempt_upper_work or workspace_data")
	}
	return Policy{SchemaVersion: SchemaVersion, Profile: Profile, Scope: scope,
		AllocatedBytes: limits.AllocatedBytes, Inodes: limits.Inodes, QuotaBlockBytes: QuotaBlockBytes,
		Accounting: "ext4_native_allocated_blocks", SoftLimits: false,
		OverflowAction: "allocation_edquot", ExecutionGuard: "deny_project_mutation_v1"}, nil
}

// Validate rejects incomplete, unknown or weakened effective policies.
func (policy Policy) Validate() error {
	want, err := Resolve(policy.Scope, Limits{AllocatedBytes: policy.AllocatedBytes, Inodes: policy.Inodes})
	if err != nil {
		return err
	}
	if policy != want {
		return errors.New("storage policy differs from fixed ext4-project-v1 semantics")
	}
	return nil
}

// Clone returns an independent intent value; no pointer or mutable collection is shared.
func (policy Policy) Clone() Policy { return policy }

// EvidenceDigest binds the complete validated policy; it never proves a kernel effect.
func (policy Policy) EvidenceDigest() (string, error) {
	if err := policy.Validate(); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// ValidateLimitsJSON rejects absent/null dimensions, aliases, unknown/duplicate
// members and noninteger units before an already decoded pair can be used.
func ValidateLimitsJSON(payload []byte, limits Limits) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	return validateCompleteJSON(payload, limits, &Limits{})
}

// ValidatePolicyJSON binds exact complete semantics, including explicit false;
// omitting or nulling a zero-valued member must not weaken the policy contract.
func ValidatePolicyJSON(payload []byte, policy Policy) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	return validateCompleteJSON(payload, policy, &Policy{})
}

// validateCompleteJSON preserves harmless JSON member order/whitespace while
// requiring exactly the canonical typed members and values within a fixed bound.
func validateCompleteJSON(payload []byte, expected any, destination any) error {
	if len(payload) > MaxPolicyJSONBytes {
		return errors.New("storage policy JSON exceeds its bound")
	}
	if err := strictjson.Decode(payload, destination); err != nil {
		return err
	}
	canonical, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	var actual, want any
	for _, item := range []struct {
		raw []byte
		out *any
	}{{payload, &actual}, {canonical, &want}} {
		decoder := json.NewDecoder(bytes.NewReader(item.raw))
		decoder.UseNumber()
		if err := decoder.Decode(item.out); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(actual, want) {
		return errors.New("storage JSON requires every exact non-null member of the bound value")
	}
	return nil
}
