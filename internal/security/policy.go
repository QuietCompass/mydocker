// Package security resolves and enforces the versioned built-in workload policy.
// A resolved policy is immutable launch input, not permission to execute a
// workload or evidence that a kernel has applied the requested restrictions.
package security

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"runtime"

	"mydocker/internal/domain"
)

// Policy contains every effective restricted-v1 setting bound into a bundle.
// Callers must ValidateFor before use; serialized instructions are never a
// configurable filter input and must equal the current fixed profile exactly.
type Policy struct {
	SchemaVersion       uint32          `json:"schema_version"`
	Profile             string          `json:"profile"`
	OS                  string          `json:"os"`
	Architecture        string          `json:"architecture"`
	UID                 uint32          `json:"uid"`
	GID                 uint32          `json:"gid"`
	SupplementaryGroups []uint32        `json:"supplementary_groups"`
	Capabilities        CapabilitySets  `json:"capabilities"`
	NoNewPrivileges     bool            `json:"no_new_privileges"`
	Rlimits             []ResourceLimit `json:"rlimits"`
	Seccomp             SeccompPolicy   `json:"seccomp"`
}

// CapabilitySets names all five process capability sets that must read back zero.
type CapabilitySets struct {
	Inheritable uint64 `json:"inheritable"`
	Permitted   uint64 `json:"permitted"`
	Effective   uint64 `json:"effective"`
	Bounding    uint64 `json:"bounding"`
	Ambient     uint64 `json:"ambient"`
}

// ResourceLimit binds one fixed resource's soft and hard limits independently.
type ResourceLimit struct {
	Resource string `json:"resource"`
	Soft     uint64 `json:"soft"`
	Hard     uint64 `json:"hard"`
}

// SeccompPolicy records the exact Linux filter and installation flags in a policy.
type SeccompPolicy struct {
	AuditArchitecture uint32        `json:"audit_architecture"`
	Flags             uint32        `json:"flags"`
	DefaultAction     uint32        `json:"default_action"`
	Instructions      []Instruction `json:"instructions"`
	SHA256            string        `json:"sha256"`
}

// Instruction is the complete stable representation of one classic BPF instruction.
type Instruction struct {
	Code uint16 `json:"code"`
	Jt   uint8  `json:"jt"`
	Jf   uint8  `json:"jf"`
	K    uint32 `json:"k"`
}

// Resolve returns complete fixed settings only for explicit supported non-root
// intent. Nil legacy security is handled by callers and is never defaulted here.
func Resolve(spec domain.ExecutionSecuritySpec) (Policy, error) {
	if err := spec.Validate(); err != nil {
		return Policy{}, err
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return Policy{}, errors.New("restricted-v1 supports only Linux amd64")
	}
	filter, err := restrictedSeccomp()
	if err != nil {
		return Policy{}, err
	}
	return Policy{
		SchemaVersion: 1, Profile: spec.Profile, OS: "linux", Architecture: "amd64",
		UID: spec.UID, GID: spec.GID, SupplementaryGroups: []uint32{}, NoNewPrivileges: true,
		Rlimits: []ResourceLimit{{Resource: "nofile", Soft: 1024, Hard: 1024},
			{Resource: "fsize", Soft: 1 << 30, Hard: 1 << 30}, {Resource: "core", Soft: 0, Hard: 0}},
		Seccomp: filter,
	}, nil
}

// ValidateFor rejects changed policy fields, omitted empty groups, unknown
// versions, and forged digests by comparing every field to the resolved profile.
func (policy Policy) ValidateFor(spec domain.ExecutionSecuritySpec) error {
	expected, err := Resolve(spec)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(policy, expected) {
		return errors.New("effective security policy differs from fixed restricted-v1 intent")
	}
	return nil
}

// Clone preserves explicit empty groups and isolates retained mutable slices.
func (policy Policy) Clone() Policy {
	clone := policy
	if policy.SupplementaryGroups != nil {
		clone.SupplementaryGroups = append(make([]uint32, 0, len(policy.SupplementaryGroups)), policy.SupplementaryGroups...)
	}
	clone.Rlimits = append([]ResourceLimit(nil), policy.Rlimits...)
	clone.Seccomp.Instructions = append([]Instruction(nil), policy.Seccomp.Instructions...)
	return clone
}

// EvidenceDigest validates fixed values before hashing deterministic JSON;
// the returned lowercase SHA-256 binds intent, effective limits, and exact BPF.
func (policy Policy) EvidenceDigest() (string, error) {
	if err := policy.ValidateFor(policy.spec()); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// spec reconstructs only the public selector for full fixed-policy validation.
func (policy Policy) spec() domain.ExecutionSecuritySpec {
	return domain.ExecutionSecuritySpec{Profile: policy.Profile, UID: policy.UID, GID: policy.GID}
}

// instructionDigest hashes little-endian Linux amd64 sock_filter bytes, avoiding
// padding, host struct layout, or JSON formatting as a filter identity source.
func instructionDigest(instructions []Instruction) string {
	encoded := make([]byte, 8*len(instructions))
	for index, instruction := range instructions {
		part := encoded[index*8:]
		binary.LittleEndian.PutUint16(part, instruction.Code)
		part[2], part[3] = instruction.Jt, instruction.Jf
		binary.LittleEndian.PutUint32(part[4:], instruction.K)
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}
