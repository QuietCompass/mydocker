package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"mydocker/internal/domain"
	"mydocker/internal/outputquota"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
	"mydocker/internal/security"
	"mydocker/internal/walltime"
)

const (
	// SchemaVersion preserves the legacy M4B bundle vocabulary and checksum.
	SchemaVersion uint32 = 1
	// RestrictedSchemaVersion binds a complete explicit execution policy to one Attempt.
	RestrictedSchemaVersion uint32 = 2
	// RootfsViewSchemaVersion binds a fixed private-devpts view independently of security.
	RootfsViewSchemaVersion uint32 = 3
	// WorkspaceSchemaVersion binds one immutable exclusive Workspace attachment.
	WorkspaceSchemaVersion uint32 = 4
	maximumProcessValues          = 4096
	maximumOpaqueIDBytes          = 512
	maximumUserBytes              = 256
)

// ImageDefaults is the bounded OCI image process subset used only when the
// corresponding Container process input is absent. Environment strings use
// the OCI KEY=value representation and are converted to structured entries.
type ImageDefaults struct {
	Entrypoint       []string `json:"entrypoint,omitempty"`
	Cmd              []string `json:"cmd,omitempty"`
	Environment      []string `json:"environment,omitempty"`
	WorkingDirectory string   `json:"working_directory,omitempty"`
	User             string   `json:"user,omitempty"`
}

// RootFSIdentity binds a safely resolved managed mount target to the
// snapshot and action-time evidence supplied by MountManager.
type RootFSIdentity struct {
	SnapshotKey    string `json:"snapshot_key"`
	ManagedRoot    string `json:"managed_root"`
	Path           string `json:"path"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}

// NamespaceInputs contains opaque namespace identities rather than host paths
// or bare process IDs. Sandbox namespaces may be reused by later Attempts;
// PID and mount namespace identities belong to this Attempt.
type NamespaceInputs struct {
	SandboxUTS     string `json:"sandbox_uts"`
	SandboxIPC     string `json:"sandbox_ipc"`
	SandboxNetwork string `json:"sandbox_network"`
	AttemptPID     string `json:"attempt_pid"`
	AttemptMount   string `json:"attempt_mount"`
}

// Input contains already resolved and verified data for one immutable bundle
// publication. Process remains structured; no field is shell-serialized.
type Input struct {
	Executor              *domain.ExecutorBinding               `json:"executor,omitempty"`
	ExecutorBindingSHA256 string                                `json:"executor_binding_sha256,omitempty"`
	AttemptID             domain.AttemptID                      `json:"attempt_id"`
	ImageDigest           string                                `json:"image_digest"`
	ChainID               string                                `json:"chain_id"`
	RootFS                RootFSIdentity                        `json:"rootfs"`
	Image                 ImageDefaults                         `json:"image_defaults"`
	Process               domain.ProcessSpec                    `json:"process"`
	Limits                domain.ResolvedResourceLimits         `json:"limits"`
	Namespaces            NamespaceInputs                       `json:"namespaces"`
	CgroupID              string                                `json:"cgroup_id"`
	RootfsView            *domain.AttemptRootfsViewSpec         `json:"rootfs_view,omitempty"`
	Workspace             *ownership.WorkspaceAttachmentBinding `json:"workspace,omitempty"`
}

// Owner records the sole Attempt authorized to replay or remove a bundle.
type Owner struct {
	AttemptID domain.AttemptID `json:"attempt_id"`
}

// Bundle is a versioned realized runtime input. Version 1 preserves legacy
// process semantics; version 2 binds an explicit effective execution policy,
// version 3 binds an immutable effective rootfs view, and version 4 binds a
// Workspace attachment with an optional complete rootfs view.
// It deliberately contains no image reference, registry location, shell command,
// numeric PID, or claim of
// compatibility with an external runtime specification.
type Bundle struct {
	Executor               *domain.ExecutorBinding               `json:"executor,omitempty"`
	ExecutorBindingSHA256  string                                `json:"executor_binding_sha256,omitempty"`
	IOPolicySHA256         string                                `json:"io_policy_sha256,omitempty"`
	EffectiveWallTime      *walltime.Policy                      `json:"effective_wall_time,omitempty"`
	WallTimeSHA256         string                                `json:"wall_time_sha256,omitempty"`
	EffectiveOutputQuota   *outputquota.Policy                   `json:"effective_output_quota,omitempty"`
	OutputQuotaSHA256      string                                `json:"output_quota_sha256,omitempty"`
	SchemaVersion          uint32                                `json:"schema_version"`
	Owner                  Owner                                 `json:"owner"`
	ImageDigest            string                                `json:"image_digest"`
	ChainID                string                                `json:"chain_id"`
	RootFS                 RootFSIdentity                        `json:"rootfs"`
	Process                domain.ProcessSpec                    `json:"process"`
	User                   string                                `json:"user,omitempty"`
	Limits                 domain.ResolvedResourceLimits         `json:"limits"`
	Namespaces             NamespaceInputs                       `json:"namespaces"`
	CgroupID               string                                `json:"cgroup_id"`
	EffectiveSecurity      *security.Policy                      `json:"effective_security,omitempty"`
	SecurityPolicySHA256   string                                `json:"security_policy_sha256,omitempty"`
	RootfsView             *domain.AttemptRootfsViewSpec         `json:"rootfs_view,omitempty"`
	EffectiveRootfsView    *rootfsview.Plan                      `json:"effective_rootfs_view,omitempty"`
	RootfsViewSHA256       string                                `json:"rootfs_view_sha256,omitempty"`
	Workspace              *ownership.WorkspaceAttachmentBinding `json:"workspace,omitempty"`
	WorkspaceBindingSHA256 string                                `json:"workspace_binding_sha256,omitempty"`
	ChecksumSHA256         string                                `json:"checksum_sha256"`
}

// BuildResult distinguishes an exact replay from a newly published bundle.
type BuildResult struct {
	Bundle Bundle
	Reused bool
}

// RuntimeUsePrecondition is action-time evidence from the runtime coordinator
// that removal cannot race an init process still consuming the bundle.
type RuntimeUsePrecondition struct {
	NotInUse       bool   `json:"not_in_use"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}

// RecoveryReport reports valid publications and staging transactions whose
// durable sibling marker proved package ownership. Unknown staging blocks all
// cleanup. Discover never increments RemovedStaging; Recover counts a marker-only
// transaction once when its stale proof is removed.
type RecoveryReport struct {
	ValidatedBundles int `json:"validated_bundles"`
	RemovedStaging   int `json:"removed_staging"`
	PreservedStaging int `json:"preserved_staging"`
}

// Validate verifies the complete schema, owner, process, rootfs, resource,
// namespace, cgroup, security policy, rootfs view and checksum contract without consulting
// live host state. Legacy bundles never acquire a restricted policy implicitly.
func (bundle Bundle) Validate() error {
	if bundle.SchemaVersion != SchemaVersion && bundle.SchemaVersion != RestrictedSchemaVersion && bundle.SchemaVersion != RootfsViewSchemaVersion && bundle.SchemaVersion != WorkspaceSchemaVersion && bundle.SchemaVersion != OutputQuotaSchemaVersion && bundle.SchemaVersion != WallTimeSchemaVersion && bundle.SchemaVersion != IOSchemaVersion && bundle.SchemaVersion != ExecutorSchemaVersion {
		return fmt.Errorf("%w: unsupported schema version %d", ErrCorrupt, bundle.SchemaVersion)
	}
	if err := bundle.Owner.AttemptID.Validate(); err != nil {
		return fmt.Errorf("%w: owner: %v", ErrCorrupt, err)
	}
	if err := domain.ValidateSHA256Digest("bundle.image_digest", bundle.ImageDigest); err != nil {
		return fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if err := domain.ValidateSHA256Digest("bundle.chain_id", bundle.ChainID); err != nil {
		return fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if err := bundle.RootFS.validate(); err != nil {
		return fmt.Errorf("%w: rootfs: %v", ErrCorrupt, err)
	}
	if err := validateFinalProcess(bundle.Process); err != nil {
		return fmt.Errorf("%w: process: %v", ErrCorrupt, err)
	}
	if err := validateUser(bundle.User); err != nil {
		return fmt.Errorf("%w: user: %v", ErrCorrupt, err)
	}
	if err := bundle.validateExecutor(); err != nil {
		return fmt.Errorf("%w: executor: %v", ErrCorrupt, err)
	}
	base := bundle.executorBase()
	if err := base.validateIO(); err != nil {
		return fmt.Errorf("%w: I/O: %v", ErrCorrupt, err)
	}
	base = base.ioBase()
	if err := base.validateSecurityPolicy(); err != nil {
		return fmt.Errorf("%w: security: %v", ErrCorrupt, err)
	}
	if err := base.validateRootfsView(); err != nil {
		return fmt.Errorf("%w: rootfs view: %v", ErrCorrupt, err)
	}
	if err := base.validateWorkspace(); err != nil {
		return fmt.Errorf("%w: workspace: %v", ErrCorrupt, err)
	}
	if err := base.validateWallTime(); err != nil {
		return fmt.Errorf("%w: wall time: %v", ErrCorrupt, err)
	}
	if err := base.validateOutputQuota(); err != nil {
		return fmt.Errorf("%w: output quota: %v", ErrCorrupt, err)
	}
	if err := bundle.Limits.Validate(); err != nil {
		return fmt.Errorf("%w: limits: %v", ErrCorrupt, err)
	}
	if err := bundle.Namespaces.validate(); err != nil {
		return fmt.Errorf("%w: namespaces: %v", ErrCorrupt, err)
	}
	if err := validateOpaqueID("cgroup_id", bundle.CgroupID); err != nil {
		return fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	want, err := bundleChecksum(bundle)
	if err != nil {
		return fmt.Errorf("%w: checksum input: %v", ErrCorrupt, err)
	}
	if bundle.ChecksumSHA256 != want {
		return fmt.Errorf("%w: checksum does not match contents", ErrCorrupt)
	}
	return nil
}

// Validate applies the pure version-specific contract to a realized bundle.
func Validate(bundle Bundle) error {
	return bundle.Validate()
}

// validate checks that the rootfs target is strictly below its declared
// managed root and carries canonical mount evidence.
func (identity RootFSIdentity) validate() error {
	if err := validateOpaqueID("rootfs.snapshot_key", identity.SnapshotKey); err != nil {
		return err
	}
	if err := validateManagedPath(identity.ManagedRoot, identity.Path); err != nil {
		return err
	}
	if !validSHA256Digest(identity.EvidenceSHA256) {
		return errors.New("rootfs evidence must be a canonical SHA-256 digest")
	}
	return nil
}

// validate requires every namespace identity to be an opaque, non-path value.
func (inputs NamespaceInputs) validate() error {
	fields := []struct {
		name  string
		value string
	}{
		{"namespaces.sandbox_uts", inputs.SandboxUTS},
		{"namespaces.sandbox_ipc", inputs.SandboxIPC},
		{"namespaces.sandbox_network", inputs.SandboxNetwork},
		{"namespaces.attempt_pid", inputs.AttemptPID},
		{"namespaces.attempt_mount", inputs.AttemptMount},
	}
	for _, field := range fields {
		if err := validateOpaqueID(field.name, field.value); err != nil {
			return err
		}
	}
	return nil
}

// validateManagedPath accepts only canonical absolute non-root paths and
// requires the target to be a strict lexical descendant of its managed root.
func validateManagedPath(root, path string) error {
	for field, value := range map[string]string{"rootfs.managed_root": root, "rootfs.path": path} {
		if value == "" || strings.ContainsRune(value, '\x00') || !filepath.IsAbs(value) || filepath.Clean(value) != value || value == string(filepath.Separator) {
			return fmt.Errorf("%s must be a clean absolute non-root path", field)
		}
	}
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return errors.New("rootfs path must be strictly below its managed root")
	}
	return nil
}

// validateOpaqueID rejects path-like, ambiguous, unbounded, or control-bearing
// identities before they can enter a realized runtime bundle.
func validateOpaqueID(field, value string) error {
	if value == "" || strings.TrimSpace(value) != value || len(value) > maximumOpaqueIDBytes || !utf8.ValidString(value) || value == "." || value == ".." {
		return fmt.Errorf("%s must be a non-empty bounded opaque identity", field)
	}
	for _, character := range value {
		if unicode.IsControl(character) || unicode.IsSpace(character) || character == '/' || character == '\\' {
			return fmt.Errorf("%s must not contain whitespace, controls, or path separators", field)
		}
	}
	return nil
}

// validateUser bounds the uninterpreted image user default while refusing
// path, whitespace, control, and shell-like forms at this runtime boundary.
func validateUser(user string) error {
	if user == "" {
		return nil
	}
	if len(user) > maximumUserBytes || !utf8.ValidString(user) || strings.TrimSpace(user) != user {
		return errors.New("must be bounded UTF-8 without surrounding whitespace")
	}
	for _, character := range user {
		if unicode.IsControl(character) || unicode.IsSpace(character) || character == '/' || character == '\\' {
			return errors.New("must not contain whitespace, controls, or path separators")
		}
	}
	return nil
}

// validateFinalProcess enforces a concrete work directory and unique
// structured environment names in addition to domain ProcessSpec validation.
func validateFinalProcess(process domain.ProcessSpec) error {
	if err := process.Validate(); err != nil {
		return err
	}
	if process.WorkingDirectory == "" {
		return errors.New("working directory must be resolved explicitly")
	}
	if len(process.Argv) > maximumProcessValues || len(process.Environment) > maximumProcessValues {
		return errors.New("argv or environment exceeds the bundle value limit")
	}
	seen := make(map[string]struct{}, len(process.Environment))
	for _, variable := range process.Environment {
		if _, duplicate := seen[variable.Name]; duplicate {
			return fmt.Errorf("environment name %q is duplicated", variable.Name)
		}
		seen[variable.Name] = struct{}{}
	}
	return nil
}

// validSHA256Digest reports whether a value uses the exact lowercase digest
// spelling used for bundle content and evidence identities.
func validSHA256Digest(value string) bool {
	return domain.ValidateSHA256Digest("digest", value) == nil
}

// bundleChecksum hashes canonical JSON after omitting the self-referential checksum field.
func bundleChecksum(bundle Bundle) (string, error) {
	bundle.ChecksumSHA256 = ""
	payload, err := json.Marshal(bundle)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

// cloneBundle isolates process, resource, security and rootfs-view values
// so callers cannot change an immutable publication through returned pointers.
func cloneBundle(bundle Bundle) Bundle {
	bundle.Executor = bundle.Executor.Clone()
	bundle.Process = bundle.Process.Clone()
	bundle.Limits = bundle.Limits.Clone()
	if bundle.EffectiveWallTime != nil {
		policy := bundle.EffectiveWallTime.Clone()
		bundle.EffectiveWallTime = &policy
	}
	if bundle.EffectiveOutputQuota != nil {
		policy := bundle.EffectiveOutputQuota.Clone()
		bundle.EffectiveOutputQuota = &policy
	}
	if bundle.EffectiveSecurity != nil {
		policy := bundle.EffectiveSecurity.Clone()
		bundle.EffectiveSecurity = &policy
	}
	if bundle.RootfsView != nil {
		bundle.RootfsView = bundle.RootfsView.Clone()
	}
	if bundle.EffectiveRootfsView != nil {
		plan := bundle.EffectiveRootfsView.Clone()
		bundle.EffectiveRootfsView = &plan
	}
	bundle.Workspace = bundle.Workspace.Clone()
	return bundle
}
