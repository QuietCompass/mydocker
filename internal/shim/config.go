package shim

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"mydocker/internal/domain"
	"mydocker/internal/outputquota"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
	"mydocker/internal/security"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/strictjson"
	"mydocker/internal/walltime"
)

const maxRuntimeConfigBytes = 1 << 20

// RestrictedRuntimeConfigVersion adds an immutable effective execution policy
// without changing the existing control, terminal, or legacy config protocols.
const RestrictedRuntimeConfigVersion uint32 = 2

// RootfsViewRuntimeConfigVersion adds a separately bound fixed mount view;
// existing security profiles, control messages and terminal versions are unchanged.
const RootfsViewRuntimeConfigVersion uint32 = 3

// WorkspaceRuntimeConfigVersion binds an exclusive Workspace lease to the
// image-backed restricted init without changing keeper or control protocols.
const WorkspaceRuntimeConfigVersion uint32 = 4

// RuntimeConfig is the restricted file-only bootstrap contract for the production shim command.
type RuntimeConfig struct {
	Storage                   *storagepolicy.Policy                 `json:"storage,omitempty"`
	StoragePolicySHA256       string                                `json:"storage_policy_sha256,omitempty"`
	Executor                  *domain.ExecutorBinding               `json:"executor,omitempty"`
	ExecutorBindingSHA256     string                                `json:"executor_binding_sha256,omitempty"`
	IO                        *domain.IOPolicy                      `json:"io,omitempty"`
	IOPolicySHA256            string                                `json:"io_policy_sha256,omitempty"`
	WallTimeLimitMilliseconds *int64                                `json:"wall_time_limit_ms,omitempty"`
	EffectiveWallTime         *walltime.Policy                      `json:"effective_wall_time,omitempty"`
	WallTimeSHA256            string                                `json:"wall_time_sha256,omitempty"`
	OutputSpoolLimitBytes     *int64                                `json:"output_spool_limit_bytes,omitempty"`
	EffectiveOutputQuota      *outputquota.Policy                   `json:"effective_output_quota,omitempty"`
	OutputQuotaSHA256         string                                `json:"output_quota_sha256,omitempty"`
	SchemaVersion             uint32                                `json:"schema_version"`
	Mode                      Mode                                  `json:"mode"`
	Owner                     ownership.OwnerKey                    `json:"owner"`
	SandboxID                 domain.SandboxID                      `json:"sandbox_id"`
	ContainerID               domain.ContainerID                    `json:"container_id,omitempty"`
	AttemptID                 domain.AttemptID                      `json:"attempt_id,omitempty"`
	WrapperEvidence           string                                `json:"wrapper_evidence_sha256"`
	BootstrapEvidence         string                                `json:"bootstrap_evidence_sha256,omitempty"`
	ControlSocket             string                                `json:"control_socket"`
	TerminalPath              string                                `json:"terminal_path,omitempty"`
	LogPath                   string                                `json:"log_path,omitempty"`
	Process                   domain.ProcessSpec                    `json:"process,omitempty"`
	EffectiveSecurity         *security.Policy                      `json:"effective_security,omitempty"`
	SecurityPolicySHA256      string                                `json:"security_policy_sha256,omitempty"`
	RootfsView                *domain.AttemptRootfsViewSpec         `json:"rootfs_view,omitempty"`
	EffectiveRootfsView       *rootfsview.Plan                      `json:"effective_rootfs_view,omitempty"`
	RootfsViewSHA256          string                                `json:"rootfs_view_sha256,omitempty"`
	RootfsViewImageDigest     string                                `json:"rootfs_view_image_digest,omitempty"`
	Workspace                 *ownership.WorkspaceAttachmentBinding `json:"workspace,omitempty"`
	WorkspaceBindingSHA256    string                                `json:"workspace_binding_sha256,omitempty"`
	WorkspaceImageDigest      string                                `json:"workspace_image_digest,omitempty"`
}

// BindRuntimeSecurity resolves a new launch intent's explicit profile once;
// legacy intents retain their exact v1 representation and evidence digest.
// It refuses already bound inputs so callers cannot overwrite retained policy.
func BindRuntimeSecurity(config RuntimeConfig) (RuntimeConfig, error) {
	if config.Storage != nil || config.StoragePolicySHA256 != "" || config.Executor != nil || config.ExecutorBindingSHA256 != "" || config.IO != nil || config.IOPolicySHA256 != "" || config.WallTimeLimitMilliseconds != nil || config.EffectiveWallTime != nil || config.WallTimeSHA256 != "" || config.OutputSpoolLimitBytes != nil || config.EffectiveOutputQuota != nil || config.OutputQuotaSHA256 != "" || config.SchemaVersion != SchemaVersion || config.EffectiveSecurity != nil || config.SecurityPolicySHA256 != "" || config.RootfsView != nil || config.EffectiveRootfsView != nil || config.RootfsViewSHA256 != "" || config.RootfsViewImageDigest != "" || config.Workspace != nil || config.WorkspaceBindingSHA256 != "" || config.WorkspaceImageDigest != "" {
		return RuntimeConfig{}, errors.New("runtime security binding requires a new unbound v1 intent")
	}
	config.Process = config.Process.Clone()
	if config.Process.Security == nil {
		return config, nil
	}
	if config.Mode != ModeInit {
		return RuntimeConfig{}, errors.New("only init config may bind an execution security profile")
	}
	policy, err := security.Resolve(*config.Process.Security)
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("resolve runtime execution security: %w", err)
	}
	digest, err := policy.EvidenceDigest()
	if err != nil {
		return RuntimeConfig{}, err
	}
	config.SchemaVersion = RestrictedRuntimeConfigVersion
	config.EffectiveSecurity = &policy
	config.SecurityPolicySHA256 = digest
	return config, nil
}

// RuntimeConfigEvidence hashes every immutable bootstrap field except the
// self-describing WrapperEvidence slot; production launchers persist this
// digest in that slot and use it to reject configuration replacement.
func RuntimeConfigEvidence(config RuntimeConfig) (string, error) {
	config.WrapperEvidence = ""
	return ownership.EvidenceDigest(config)
}

// Validate binds role, private paths, process and immutable security/view/lease
// and I/O intent; projected old validators retain their original contracts.
func (config RuntimeConfig) Validate() error {
	if err := config.validateExecutor(); err != nil {
		return err
	}
	if config.SchemaVersion == ExecutorRuntimeConfigVersion {
		return config.executorBase().Validate()
	}
	if err := config.validateIO(); err != nil {
		return err
	}
	if config.SchemaVersion == IORuntimeConfigVersion {
		return config.ioBase().Validate()
	}
	if err := config.validateWallTime(); err != nil {
		return err
	}
	if config.SchemaVersion == WallTimeRuntimeConfigVersion {
		return config.wallTimeBase().Validate()
	}
	if err := config.validateOutputQuota(); err != nil {
		return err
	}
	if config.SchemaVersion == OutputQuotaRuntimeConfigVersion {
		return config.outputQuotaBase().Validate()
	}
	if (config.SchemaVersion != SchemaVersion && config.SchemaVersion != RestrictedRuntimeConfigVersion && config.SchemaVersion != RootfsViewRuntimeConfigVersion && config.SchemaVersion != WorkspaceRuntimeConfigVersion) || !config.Mode.Valid() {
		return errors.New("unsupported runtime config schema or mode")
	}
	if err := config.validateSecurity(); err != nil {
		return err
	}
	if err := config.validateRootfsView(); err != nil {
		return err
	}
	if err := config.validateWorkspace(); err != nil {
		return err
	}
	if err := validateAbsolutePath("control socket", config.ControlSocket); err != nil {
		return err
	}
	switch config.Mode {
	case ModeKeeper:
		spec := KeeperSpec{Owner: config.Owner, SandboxID: config.SandboxID, WrapperEvidence: config.WrapperEvidence}
		if err := spec.Validate(); err != nil {
			return err
		}
		if config.ContainerID != "" || config.AttemptID != "" || config.BootstrapEvidence != "" || config.TerminalPath != "" || config.LogPath != "" ||
			len(config.Process.Argv) != 0 || len(config.Process.Environment) != 0 || config.Process.WorkingDirectory != "" ||
			config.Process.Termination.Signal != "" || config.Process.Termination.GracePeriod != 0 || config.Process.Termination.EscalationSignal != "" {
			return errors.New("keeper config must not contain Attempt process or artifact fields")
		}
	case ModeInit:
		spec := config.InitSpec()
		if err := spec.Validate(); err != nil {
			return err
		}
		if err := validateAbsolutePath("terminal path", config.TerminalPath); err != nil {
			return err
		}
		if err := validateAbsolutePath("log path", config.LogPath); err != nil {
			return err
		}
		if config.BootstrapEvidence != "" && !validDigest(config.BootstrapEvidence) {
			return errors.New("init bootstrap evidence must be a lowercase SHA-256 digest")
		}
		if config.ControlSocket == config.TerminalPath || config.ControlSocket == config.LogPath || config.TerminalPath == config.LogPath {
			return errors.New("control socket, terminal path, and log path must be distinct")
		}
		if !filepath.IsAbs(config.Process.Argv[0]) || filepath.Clean(config.Process.Argv[0]) != config.Process.Argv[0] {
			return errors.New("runtime config executable must be a clean absolute path")
		}
	}
	return nil
}

// validateSecurity prevents omitted, substituted, or wrong-version policy
// from reaching the workload runner, while keeping legacy recovery readable.
func (config RuntimeConfig) validateSecurity() error {
	if config.Process.Security == nil {
		if config.SchemaVersion != SchemaVersion || config.EffectiveSecurity != nil || config.SecurityPolicySHA256 != "" {
			return errors.New("legacy runtime config must use v1 without security policy")
		}
		return nil
	}
	if config.Mode != ModeInit || (config.SchemaVersion != RestrictedRuntimeConfigVersion && config.SchemaVersion != RootfsViewRuntimeConfigVersion && config.SchemaVersion != WorkspaceRuntimeConfigVersion) || config.EffectiveSecurity == nil {
		return errors.New("restricted runtime config requires init v2/v3/v4 and effective security policy")
	}
	if err := config.EffectiveSecurity.ValidateFor(*config.Process.Security); err != nil {
		return fmt.Errorf("runtime effective security differs from process: %w", err)
	}
	digest, err := config.EffectiveSecurity.EvidenceDigest()
	if err != nil {
		return err
	}
	if !validDigest(config.SecurityPolicySHA256) || config.SecurityPolicySHA256 != digest {
		return errors.New("runtime security policy digest does not match effective policy")
	}
	return nil
}

// validateRuntimeConfigVocabulary preserves v1/v2 raw field boundaries,
// including explicit null, and requires complete effective security and v3 view
// before typed defaults could hide an incomplete immutable launch document.
func validateRuntimeConfigVocabulary(payload []byte) error {
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(payload, &fields); err != nil {
		return err
	}
	var version uint32
	if err := strictjson.Decode(fields["schema_version"], &version); err != nil {
		return err
	}
	if err := validateRuntimeExecutorVocabulary(payload, fields, version); err != nil {
		return err
	}
	if version == ExecutorRuntimeConfigVersion {
		return nil
	}
	if err := validateRuntimeIOVocabulary(payload, fields, version); err != nil {
		return err
	}
	if version == IORuntimeConfigVersion {
		return nil
	}
	if err := validateRuntimeWallTimeVocabulary(fields, version); err != nil {
		return err
	}
	if version == WallTimeRuntimeConfigVersion {
		return validateRuntimeWallTimeBaseVocabulary(payload, fields)
	}
	if err := validateRuntimeOutputQuotaVocabulary(fields, version); err != nil {
		return err
	}
	if version == OutputQuotaRuntimeConfigVersion {
		return validateRuntimeOutputQuotaBaseVocabulary(payload, fields)
	}
	if err := validateRuntimeWorkspaceVocabulary(fields, version); err != nil {
		return err
	}
	if version == SchemaVersion || version == RestrictedRuntimeConfigVersion {
		for _, name := range []string{"rootfs_view", "effective_rootfs_view", "rootfs_view_sha256", "rootfs_view_image_digest"} {
			if _, present := fields[name]; present {
				return fmt.Errorf("runtime config before v3 must not contain %s", name)
			}
		}
	}
	if version == RestrictedRuntimeConfigVersion || version == RootfsViewRuntimeConfigVersion || version == WorkspaceRuntimeConfigVersion {
		var policy security.Policy
		if err := strictjson.Decode(fields["effective_security"], &policy); err != nil {
			return fmt.Errorf("runtime effective security: %w", err)
		}
		if err := security.ValidatePolicyJSON(fields["effective_security"], policy); err != nil {
			return err
		}
		_, hasView := fields["rootfs_view"]
		if version == RootfsViewRuntimeConfigVersion || version == WorkspaceRuntimeConfigVersion && hasView {
			var plan rootfsview.Plan
			if err := strictjson.Decode(fields["effective_rootfs_view"], &plan); err != nil {
				return fmt.Errorf("runtime effective rootfs view: %w", err)
			}
			return rootfsview.ValidatePlanJSON(fields["effective_rootfs_view"], plan)
		}
		return nil
	}
	if version != SchemaVersion {
		return nil
	}
	for _, name := range []string{"effective_security", "security_policy_sha256"} {
		if _, present := fields[name]; present {
			return fmt.Errorf("v1 runtime config must not contain %s", name)
		}
	}
	if raw, present := fields["process"]; present {
		var process map[string]json.RawMessage
		if err := strictjson.Decode(raw, &process); err != nil {
			return err
		}
		if _, present := process["security"]; present {
			return errors.New("v1 runtime config must not contain process security")
		}
	}
	return nil
}

// InitSpec extracts the immutable gated wrapper inputs without retaining filesystem bootstrap paths.
func (config RuntimeConfig) InitSpec() InitSpec {
	var policy *walltime.Policy
	if config.EffectiveWallTime != nil {
		value := config.EffectiveWallTime.Clone()
		policy = &value
	}
	return InitSpec{
		Owner: config.Owner, SandboxID: config.SandboxID, ContainerID: config.ContainerID,
		AttemptID: config.AttemptID, WrapperEvidence: config.WrapperEvidence, Process: config.Process.Clone(), WallTime: policy,
		IO: config.IO.Clone(), IOPolicySHA256: config.IOPolicySHA256,
		Executor: config.Executor.Clone(), ExecutorBindingSHA256: config.ExecutorBindingSHA256,
		Storage: storagepolicy.ClonePolicy(config.Storage), StoragePolicySHA256: config.StoragePolicySHA256,
	}
}

// KeeperSpec extracts the immutable minimal keeper identity from a validated runtime configuration.
func (config RuntimeConfig) KeeperSpec() KeeperSpec {
	return KeeperSpec{Owner: config.Owner, SandboxID: config.SandboxID, WrapperEvidence: config.WrapperEvidence}
}

// LoadRuntimeConfig securely opens a same-owner mode-0600 file, rejects swaps and unknown JSON fields, and validates it.
func LoadRuntimeConfig(path string) (RuntimeConfig, error) {
	if err := validateAbsolutePath("runtime config", path); err != nil {
		return RuntimeConfig{}, err
	}
	if err := validatePrivateDirectory(osTerminalFS{}, filepath.Dir(path)); err != nil {
		return RuntimeConfig{}, err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("inspect runtime config: %w", err)
	}
	if err := validatePrivateFile(before); err != nil {
		return RuntimeConfig{}, err
	}
	file, err := os.Open(path)
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("open runtime config: %w", err)
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("inspect opened runtime config: %w", err)
	}
	if !os.SameFile(before, after) {
		return RuntimeConfig{}, fmt.Errorf("%w: runtime config changed while opening", ErrUnsafeArtifact)
	}
	payload, err := io.ReadAll(io.LimitReader(file, maxRuntimeConfigBytes+1))
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("read runtime config: %w", err)
	}
	if len(payload) > maxRuntimeConfigBytes {
		return RuntimeConfig{}, errors.New("runtime config exceeds size limit")
	}
	return DecodeRuntimeConfig(payload)
}
