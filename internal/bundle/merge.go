package bundle

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"mydocker/internal/domain"
	"mydocker/internal/security"
)

// MergeProcess combines bounded image defaults with an explicit Container
// ProcessSpec without shell serialization. A non-nil Container argv is the
// complete final argv. Environment entries override image defaults by unique
// name while retaining image order; new names append in Container order.
// Schema v1 has no environment-unset operation. A non-empty Container working
// directory overrides the image value, and an otherwise absent value resolves
// to root. The explicit security request is cloned unchanged; image defaults
// neither supply nor override execution security.
func MergeProcess(defaults ImageDefaults, process domain.ProcessSpec) (domain.ProcessSpec, string, error) {
	imageEnvironment, err := validateImageDefaults(defaults)
	if err != nil {
		return domain.ProcessSpec{}, "", err
	}
	merged := process.Clone()
	if process.Argv == nil {
		merged.Argv = append(append([]string(nil), defaults.Entrypoint...), defaults.Cmd...)
	}
	environment, err := mergeEnvironment(imageEnvironment, process.Environment)
	if err != nil {
		return domain.ProcessSpec{}, "", err
	}
	merged.Environment = environment
	if merged.WorkingDirectory == "" {
		merged.WorkingDirectory = defaults.WorkingDirectory
		if merged.WorkingDirectory == "" {
			merged.WorkingDirectory = "/"
		}
	}
	if err := validateFinalProcess(merged); err != nil {
		return domain.ProcessSpec{}, "", err
	}
	return merged, defaults.User, nil
}

// validateImageDefaults rejects an ambiguous OCI environment, unsafe default
// directory/user, excessive arrays, or NUL-bearing argv before merge.
func validateImageDefaults(defaults ImageDefaults) ([]domain.EnvVar, error) {
	if len(defaults.Entrypoint) > maximumProcessValues || len(defaults.Cmd) > maximumProcessValues || len(defaults.Environment) > maximumProcessValues {
		return nil, errors.New("image process defaults exceed the bundle value limit")
	}
	for field, values := range map[string][]string{"entrypoint": defaults.Entrypoint, "cmd": defaults.Cmd} {
		for _, value := range values {
			if strings.ContainsRune(value, '\x00') {
				return nil, fmt.Errorf("image %s must not contain NUL", field)
			}
		}
	}
	if defaults.WorkingDirectory != "" && (strings.ContainsRune(defaults.WorkingDirectory, '\x00') || !filepath.IsAbs(defaults.WorkingDirectory) || filepath.Clean(defaults.WorkingDirectory) != defaults.WorkingDirectory) {
		return nil, errors.New("image working directory must be empty or a clean absolute path")
	}
	if err := validateUser(defaults.User); err != nil {
		return nil, fmt.Errorf("image user: %w", err)
	}
	return parseImageEnvironment(defaults.Environment)
}

// parseImageEnvironment converts each OCI KEY=value string at its first '='
// and rejects missing/empty names, invalid structured values, and duplicate
// names instead of silently choosing one duplicate.
func parseImageEnvironment(values []string) ([]domain.EnvVar, error) {
	result := make([]domain.EnvVar, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for index, value := range values {
		separator := strings.IndexByte(value, '=')
		if separator <= 0 {
			return nil, fmt.Errorf("image environment[%d] must use a non-empty KEY=value form", index)
		}
		variable := domain.EnvVar{Name: value[:separator], Value: value[separator+1:]}
		if err := variable.Validate(); err != nil {
			return nil, fmt.Errorf("image environment[%d]: %w", index, err)
		}
		if _, duplicate := seen[variable.Name]; duplicate {
			return nil, fmt.Errorf("image environment name %q is duplicated", variable.Name)
		}
		seen[variable.Name] = struct{}{}
		result = append(result, variable)
	}
	return result, nil
}

// mergeEnvironment overlays unique Container variables on unique image
// defaults by name while preserving deterministic ordering and values with '='.
func mergeEnvironment(image, overrides []domain.EnvVar) ([]domain.EnvVar, error) {
	merged := append([]domain.EnvVar(nil), image...)
	positions := make(map[string]int, len(image)+len(overrides))
	for index, variable := range image {
		positions[variable.Name] = index
	}
	seenOverrides := make(map[string]struct{}, len(overrides))
	for index, variable := range overrides {
		if err := variable.Validate(); err != nil {
			return nil, fmt.Errorf("container environment[%d]: %w", index, err)
		}
		if _, duplicate := seenOverrides[variable.Name]; duplicate {
			return nil, fmt.Errorf("container environment name %q is duplicated", variable.Name)
		}
		seenOverrides[variable.Name] = struct{}{}
		if position, exists := positions[variable.Name]; exists {
			merged[position] = variable
			continue
		}
		positions[variable.Name] = len(merged)
		merged = append(merged, variable)
	}
	return merged, nil
}

// bundleFromInput validates immutable identities and returns the deterministic
// checksum-bound publication value used for both first build and replay. Only
// explicit security produces v2, a fixed rootfs view produces v3, and an
// exclusive Workspace produces v4; nil inputs preserve historical bytes.
func bundleFromInput(input Input) (Bundle, error) {
	if err := input.AttemptID.Validate(); err != nil {
		return Bundle{}, err
	}
	if err := domain.ValidateSHA256Digest("image_digest", input.ImageDigest); err != nil {
		return Bundle{}, err
	}
	if err := domain.ValidateSHA256Digest("chain_id", input.ChainID); err != nil {
		return Bundle{}, err
	}
	if err := input.RootFS.validate(); err != nil {
		return Bundle{}, fmt.Errorf("rootfs: %w", err)
	}
	if err := input.Limits.Validate(); err != nil {
		return Bundle{}, fmt.Errorf("limits: %w", err)
	}
	if err := input.Namespaces.validate(); err != nil {
		return Bundle{}, err
	}
	if err := validateOpaqueID("cgroup_id", input.CgroupID); err != nil {
		return Bundle{}, err
	}
	process, user, err := MergeProcess(input.Image, input.Process)
	if err != nil {
		return Bundle{}, fmt.Errorf("merge process: %w", err)
	}
	bundle := Bundle{
		SchemaVersion: SchemaVersion,
		Owner:         Owner{AttemptID: input.AttemptID},
		ImageDigest:   input.ImageDigest,
		ChainID:       input.ChainID,
		RootFS:        input.RootFS,
		Process:       process,
		User:          user,
		Limits:        input.Limits.Clone(),
		Namespaces:    input.Namespaces,
		CgroupID:      input.CgroupID,
	}
	if process.Security != nil {
		policy, err := security.Resolve(*process.Security)
		if err != nil {
			return Bundle{}, fmt.Errorf("resolve bundle security: %w", err)
		}
		digest, err := policy.EvidenceDigest()
		if err != nil {
			return Bundle{}, fmt.Errorf("bind bundle security: %w", err)
		}
		bundle.SchemaVersion = RestrictedSchemaVersion
		bundle.EffectiveSecurity = &policy
		bundle.SecurityPolicySHA256 = digest
	}
	if err := bundle.bindRootfsView(input); err != nil {
		return Bundle{}, err
	}
	if err := bundle.bindWorkspace(input); err != nil {
		return Bundle{}, err
	}
	if err := bundle.bindOutputQuota(); err != nil {
		return Bundle{}, err
	}
	if err := bundle.bindWallTime(); err != nil {
		return Bundle{}, err
	}
	if err := bundle.bindIO(); err != nil {
		return Bundle{}, err
	}
	if err := bundle.bindExecutor(input); err != nil {
		return Bundle{}, err
	}
	checksum, err := bundleChecksum(bundle)
	if err != nil {
		return Bundle{}, err
	}
	bundle.ChecksumSHA256 = checksum
	if err := bundle.Validate(); err != nil {
		return Bundle{}, err
	}
	return bundle, nil
}
