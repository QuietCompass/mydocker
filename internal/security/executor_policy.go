package security

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"runtime"
)

// ExecutorECV1 names a fixed filter family; it is not a public execution selector or proof of an E/C security boundary.
const ExecutorECV1 = "executor-ec-v1"

// ExecutorCommandV1 names the immutable supplemental command filter within the executor-ec-v1 family.
const ExecutorCommandV1 = "executor-command-v1"

// ExecutorECV2 names an internal filter family with additional command reference-transfer restrictions; it does not establish a closed reference domain.
const ExecutorECV2 = "executor-ec-v2"

// ExecutorCommandV2 names the immutable command supplement that restricts Unix endpoints, reference-transfer syscalls and process-group changes.
const ExecutorCommandV2 = "executor-command-v2"

// ExecutorFilterPolicy is compile-time launch input for a future privileged verifier.
// It deliberately contains no process authority, LSM admission or Apply method.
// A command inherits Executor and adds Command; neither may be replaced by supplied bytecode.
type ExecutorFilterPolicy struct {
	SchemaVersion  uint32        `json:"schema_version"`
	Profile        string        `json:"profile"`
	CommandProfile string        `json:"command_profile"`
	OS             string        `json:"os"`
	Architecture   string        `json:"architecture"`
	Executor       SeccompPolicy `json:"executor"`
	Command        SeccompPolicy `json:"command"`
}

// ResolveExecutorFilters compiles the fixed E/C filter family without mutating process state or advertising a runtime capability.
func ResolveExecutorFilters(profile string) (ExecutorFilterPolicy, error) {
	if (profile != ExecutorECV1 && profile != ExecutorECV2) || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		if profile == ExecutorECV2 {
			return ExecutorFilterPolicy{}, errors.New("executor filter compilation requires executor-ec-v2 on linux/amd64")
		}
		return ExecutorFilterPolicy{}, errors.New("executor filter compilation requires executor-ec-v1 on linux/amd64")
	}
	executor, command, err := executorSeccompFilters()
	if err != nil {
		return ExecutorFilterPolicy{}, err
	}
	commandProfile := ExecutorCommandV1
	if profile == ExecutorECV2 {
		command, err = executorCommandSeccompV2(command)
		if err != nil {
			return ExecutorFilterPolicy{}, err
		}
		commandProfile = ExecutorCommandV2
	}
	return ExecutorFilterPolicy{SchemaVersion: 1, Profile: profile, CommandProfile: commandProfile, OS: "linux", Architecture: "amd64", Executor: executor, Command: command}, nil
}

// Validate checks all fixed instructions and metadata independently of caller-provided hashes; it does not establish live enforcement.
func (policy ExecutorFilterPolicy) Validate() error {
	expected, err := ResolveExecutorFilters(policy.Profile)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(policy, expected) {
		if policy.Profile == ExecutorECV2 {
			return errors.New("executor filters differ from fixed executor-ec-v2 family")
		}
		return errors.New("executor filters differ from fixed executor-ec-v1 family")
	}
	return nil
}

// Clone returns independent instruction slices for retained policy and verifier evidence.
func (policy ExecutorFilterPolicy) Clone() ExecutorFilterPolicy {
	result := policy
	result.Executor = cloneExecutorSeccomp(policy.Executor)
	result.Command = cloneExecutorSeccomp(policy.Command)
	return result
}

// cloneExecutorSeccomp preserves the full fixed filter metadata while isolating its mutable program slice.
func cloneExecutorSeccomp(policy SeccompPolicy) SeccompPolicy {
	policy.Instructions = append([]Instruction(nil), policy.Instructions...)
	return policy
}

// EvidenceDigest validates and hashes canonical complete policy JSON; the hash is intended input evidence, never kernel readback.
func (policy ExecutorFilterPolicy) EvidenceDigest() (string, error) {
	if err := policy.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

// InstallationStack returns the exact installation order, including the separately bound optional storage guard.
// A command inherits existing filters; this function is not an instruction to reinstall inherited programs.
// Kernel readback indexing must be independently established by the privileged final-exec verifier.
func (policy ExecutorFilterPolicy) InstallationStack(role string, guard *StorageGuardPolicy) ([]SeccompPolicy, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if role != "executor" && role != "command" {
		return nil, errors.New("executor filter role must be executor or command")
	}
	var result []SeccompPolicy
	if guard != nil {
		if err := guard.Validate(); err != nil {
			return nil, err
		}
		result = append(result, cloneExecutorSeccomp(guard.Seccomp))
	}
	result = append(result, cloneExecutorSeccomp(policy.Executor))
	if role == "command" {
		result = append(result, cloneExecutorSeccomp(policy.Command))
	}
	return result, nil
}
