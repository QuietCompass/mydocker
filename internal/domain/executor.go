package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
)

const (
	// ExecutorBindingVersion binds an approved launch to one persistent identity lease.
	ExecutorBindingVersion uint32 = 1
	// ExecutorABI names the inherited-pipe protocol implemented by the external E adapter.
	ExecutorABI = "executor-birth-v1"
	// ExecutorFilterFamily preserves the reviewed E v1 and C v2 fixed filter pair.
	ExecutorFilterFamily = "executor-ec-v2"
)

// ExecutorSpec selects an administrator-approved artifact by opaque ID. Client
// declarations of executable hashes, ABI versions or leases confer no authority.
type ExecutorSpec struct {
	ArtifactID string `json:"artifact_id"`
}

// Validate rejects absent or malformed catalog selectors before admission.
func (spec ExecutorSpec) Validate() error {
	return validateID("executor.artifact_id", spec.ArtifactID)
}

// Clone separates immutable request ownership while preserving legacy absence.
func (spec *ExecutorSpec) Clone() *ExecutorSpec {
	if spec == nil {
		return nil
	}
	copy := *spec
	return &copy
}

// ExecutorBinding records the exact administrator-approved artifact, complete
// launch digest and node identity lease. It is internal resolved authority, not
// a public request type or proof of an observed kernel effect.
type ExecutorBinding struct {
	ApplicationSpool *ExecutorApplicationSpoolPolicy `json:"application_spool,omitempty"`
	Version          uint32                          `json:"version"`
	ArtifactID       string                          `json:"artifact_id"`
	ImageDigest      string                          `json:"image_digest"`
	ExecutablePath   string                          `json:"executable_path"`
	ExecutableSHA256 string                          `json:"executable_sha256"`
	ProcessSHA256    string                          `json:"process_sha256"`
	ABI              string                          `json:"abi"`
	FilterFamily     string                          `json:"filter_family"`
	UID              uint32                          `json:"uid"`
	GID              uint32                          `json:"gid"`
	IdentityLeaseID  string                          `json:"identity_lease_id"`
}

// Validate checks complete resolved intent without allocating a lease, opening
// an executable or treating a digest as evidence of its current kernel identity.
func (binding ExecutorBinding) Validate() error {
	if binding.ApplicationSpool != nil {
		if err := binding.ApplicationSpool.Validate(); err != nil {
			return err
		}
	}
	if binding.Version != ExecutorBindingVersion || binding.ABI != ExecutorABI || binding.FilterFamily != ExecutorFilterFamily {
		return NewError(CodeInvalidArgument, "executor.binding", "unsupported binding version, ABI or filter family")
	}
	if err := (ExecutorSpec{ArtifactID: binding.ArtifactID}).Validate(); err != nil {
		return err
	}
	if err := validateID("executor.identity_lease_id", binding.IdentityLeaseID); err != nil {
		return err
	}
	if err := ValidateSHA256Digest("executor.image_digest", binding.ImageDigest); err != nil {
		return err
	}
	if binding.ExecutablePath == "/" || !filepath.IsAbs(binding.ExecutablePath) || filepath.Clean(binding.ExecutablePath) != binding.ExecutablePath || strings.ContainsRune(binding.ExecutablePath, '\x00') {
		return NewError(CodeInvalidArgument, "executor.executable_path", "must be a clean absolute non-root path")
	}
	for _, digest := range []string{binding.ExecutableSHA256, binding.ProcessSHA256} {
		if err := ValidateSHA256Digest("executor.sha256", "sha256:"+digest); err != nil {
			return err
		}
	}
	return (ExecutionSecuritySpec{Profile: "restricted-v1", UID: binding.UID, GID: binding.GID}).Validate()
}

// ValidateFor binds resolved catalog authority to the immutable image and full
// Process intent. Executable measurement and live lease verification remain the
// provider's responsibility immediately before each execution effect.
func (binding ExecutorBinding) ValidateFor(imageDigest string, process ProcessSpec) error {
	if err := binding.Validate(); err != nil {
		return err
	}
	if err := process.Validate(); err != nil {
		return err
	}
	if process.Executor == nil || process.Executor.ArtifactID != binding.ArtifactID || process.Security == nil || process.Security.UID != binding.UID || process.Security.GID != binding.GID || imageDigest != binding.ImageDigest || process.Argv[0] != binding.ExecutablePath {
		return NewError(CodeInvalidArgument, "executor.binding", "differs from the requested artifact, image, executable or identity")
	}
	digest, err := ExecutorProcessDigest(process)
	if err != nil {
		return err
	}
	if digest != binding.ProcessSHA256 {
		return NewError(CodeInvalidArgument, "executor.process_sha256", "differs from the complete approved launch")
	}
	return nil
}

// Clone preserves optional binding absence and never shares mutable authority.
func (binding *ExecutorBinding) Clone() *ExecutorBinding {
	if binding == nil {
		return nil
	}
	copy := *binding
	copy.ApplicationSpool = binding.ApplicationSpool.Clone()
	return &copy
}

// EvidenceDigest hashes complete validated resolved intent for bundle and
// bootstrap joins; this value does not assert runtime readiness or cleanup.
func (binding ExecutorBinding) EvidenceDigest() (string, error) {
	if err := binding.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

// ExecutorProcessDigest includes argv, environment, cwd, termination, identity
// and catalog selection, preventing a fixed executable from authorizing a
// different loader environment or application launch mode.
func ExecutorProcessDigest(process ProcessSpec) (string, error) {
	if err := process.Validate(); err != nil {
		return "", err
	}
	if process.Executor == nil {
		return "", NewError(CodeInvalidArgument, "executor", "explicit artifact selection is required")
	}
	raw, err := json.Marshal(process)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}
