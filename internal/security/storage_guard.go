package security

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"runtime"
)

// StorageGuardDenyProjectMutationV1 selects the fixed additional filter required
// by storage quota intent; it is never a replacement for restricted-v1.
const StorageGuardDenyProjectMutationV1 = "deny_project_mutation_v1"

// StorageGuardPolicy binds one fixed storage filter independently of the original
// execution policy. Callers must bind both policies to the same launch intent;
// this value alone neither enables quotas nor authorizes workload execution.
type StorageGuardPolicy struct {
	SchemaVersion uint32        `json:"schema_version"`
	Profile       string        `json:"profile"`
	OS            string        `json:"os"`
	Architecture  string        `json:"architecture"`
	Seccomp       SeccompPolicy `json:"seccomp"`
}

// ResolveStorageGuard builds the sole supported guard without changing process
// state. Empty and unknown selectors fail instead of silently omitting a filter.
func ResolveStorageGuard(profile string) (StorageGuardPolicy, error) {
	if profile != StorageGuardDenyProjectMutationV1 {
		return StorageGuardPolicy{}, errors.New("unsupported storage execution guard")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return StorageGuardPolicy{}, errors.New("storage execution guard requires linux/amd64")
	}
	seccomp, err := storageGuardSeccomp()
	if err != nil {
		return StorageGuardPolicy{}, err
	}
	return StorageGuardPolicy{SchemaVersion: 1, Profile: profile, OS: "linux", Architecture: "amd64", Seccomp: seccomp}, nil
}

// Validate requires every field and instruction to equal the fixed local guard;
// a matching caller-supplied digest cannot authorize modified bytecode.
func (guard StorageGuardPolicy) Validate() error {
	expected, err := ResolveStorageGuard(guard.Profile)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(guard, expected) {
		return errors.New("effective storage guard differs from fixed deny_project_mutation_v1 intent")
	}
	return nil
}

// Clone isolates instructions before a caller retains guard evidence in memory.
func (guard StorageGuardPolicy) Clone() StorageGuardPolicy {
	clone := guard
	clone.Seccomp.Instructions = append([]Instruction(nil), guard.Seccomp.Instructions...)
	return clone
}

// EvidenceDigest validates the fixed guard before hashing deterministic JSON;
// callers still need their own versioned strict decoding and launch binding.
func (guard StorageGuardPolicy) EvidenceDigest() (string, error) {
	if err := guard.Validate(); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(guard)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}
