package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"

	"mydocker/internal/lifecycle"
	"mydocker/internal/logstore"
	"mydocker/internal/shim"
	"mydocker/internal/strictjson"
)

const maximumCompletionArtifactBytes = 1 << 20

// completionArtifact captures one immutable private regular file for a second
// byte-and-inode comparison after the log durability boundary.
type completionArtifact struct {
	path string
	info os.FileInfo
	data []byte
}

// completionDirectory fences each fixed owner-path component against rename,
// symlink, permission or ownership substitution during observation.
type completionDirectory struct {
	path string
	info os.FileInfo
}

// SupportsLogCompletion reports configured provenance only; mutable path checks
// remain request-time failures and never make an unsafe root appear supported.
func (registry *LogRegistry) SupportsLogCompletion() bool {
	return registry != nil && registry.root != "" && registry.rootInfo != nil
}

// LocateCompletion follows only the original init owner's fixed artifact paths.
// It never consults or mutates registry maps. Existing log and parent descriptors
// may be synchronized to prove current durability, but no bytes are changed.
func (registry *LogRegistry) LocateCompletion(ctx context.Context, authority lifecycle.ContainerOutputAuthority) (*logCompletionEvidence, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := authority.Validate(); err != nil {
		return nil, err
	}
	if authority.InitReceipt == nil {
		return nil, nil
	}
	if err := registry.validateRoot(); err != nil {
		return nil, err
	}
	owner := authority.HostBinding.Owner
	logPath, err := registry.logPath(owner)
	if err != nil {
		return nil, err
	}
	ownerRoot := filepath.Dir(logPath)
	directories, err := captureCompletionDirectories(filepath.Join(registry.root, "owners"), ownerRoot)
	if err != nil {
		return nil, err
	}
	configArtifact, err := readCompletionArtifact(ctx, filepath.Join(ownerRoot, "shim.json"))
	if err != nil {
		return nil, err
	}
	config, err := shim.DecodeRuntimeConfig(configArtifact.data)
	if err != nil {
		return nil, err
	}
	if err := registry.validateDiscoveredConfig(owner.Token, config); err != nil {
		return nil, err
	}
	if err := validateOutputConfig(authority, config, configArtifact.data); err != nil {
		return nil, err
	}
	if err := validateOutputWallTimeConfig(authority, config); err != nil {
		return nil, err
	}
	terminalArtifact, err := readCompletionArtifact(ctx, filepath.Join(ownerRoot, "terminal.json"))
	if errors.Is(err, os.ErrNotExist) {
		if authority.Pair.Attempt.Outcome.WallTime != nil {
			return nil, errors.New("timed final outcome lacks its original terminal artifact")
		}
		if err := recheckCompletionArtifacts(ctx, registry, directories, configArtifact); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var terminal shim.TerminalRecord
	if err := strictjson.Decode(terminalArtifact.data, &terminal); err != nil {
		return nil, err
	}
	if err := terminal.Validate(); err != nil {
		return nil, err
	}
	if terminal.Owner != owner || terminal.ContainerID != config.ContainerID || terminal.AttemptID != config.AttemptID ||
		terminal.WrapperEvidence != config.WrapperEvidence {
		return nil, fmt.Errorf("%w: terminal differs from exact runtime config", ErrLogRegistrationUnsafe)
	}
	if err := validateOutputWallTimeOutcome(authority, terminal.Outcome); err != nil {
		return nil, err
	}
	if err := verifyOutputWallTimeTerminal(ctx, config, terminal); err != nil {
		return nil, err
	}
	if terminal.Reason != shim.TerminalChildExit {
		if err := recheckCompletionArtifacts(ctx, registry, directories, configArtifact, terminalArtifact); err != nil {
			return nil, err
		}
		return nil, nil
	}
	identity := logstore.Identity{ContainerID: config.ContainerID, AttemptID: config.AttemptID}
	reader, err := logstore.OpenReader(logPath, identity)
	if err != nil {
		return nil, err
	}
	proof, err := reader.Completion(ctx, logstore.SealRequest{Owner: owner, Identity: identity,
		WrapperEvidenceSHA256: config.WrapperEvidence, TerminalSHA256: terminal.ChecksumSHA256})
	if err != nil {
		return nil, err
	}
	if err := verifyOutputWallTimeTerminal(ctx, config, terminal); err != nil {
		return nil, err
	}
	if err := recheckCompletionArtifacts(ctx, registry, directories, configArtifact, terminalArtifact); err != nil {
		return nil, err
	}
	if proof == nil {
		return nil, nil
	}
	evidence := &logCompletionEvidence{Seal: proof.Clone(), Terminal: terminal.Clone()}
	if err := validateCompletionEvidence(authority, *evidence); err != nil {
		return nil, err
	}
	return evidence, nil
}

// captureCompletionDirectories requires fixed owner components to be real
// private directories owned by this daemon before any artifact is opened.
func captureCompletionDirectories(paths ...string) ([]completionDirectory, error) {
	directories := make([]completionDirectory, 0, len(paths))
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if err := validateLogRegistryDirectory(info); err != nil {
			return nil, err
		}
		directories = append(directories, completionDirectory{path: path, info: info})
	}
	return directories, nil
}

// readCompletionArtifact uses a bounded no-follow descriptor and checks both
// path identity and every close error; missing files remain distinct errors.
func readCompletionArtifact(ctx context.Context, path string) (artifact completionArtifact, resultErr error) {
	if err := ctx.Err(); err != nil {
		return artifact, err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return artifact, err
	}
	if err := validateLogRegistrationFile(before); err != nil {
		return artifact, err
	}
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return artifact, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, file.Close(), ctx.Err())
		if resultErr != nil {
			artifact = completionArtifact{}
		}
	}()
	opened, err := file.Stat()
	if err != nil {
		return artifact, err
	}
	if !os.SameFile(before, opened) {
		return artifact, fmt.Errorf("%w: completion artifact was replaced while opening", ErrLogRegistrationUnsafe)
	}
	if err := validateLogRegistrationFile(opened); err != nil {
		return artifact, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maximumCompletionArtifactBytes+1))
	if err != nil {
		return artifact, err
	}
	if len(data) > maximumCompletionArtifactBytes {
		return artifact, errors.New("completion artifact exceeds size limit")
	}
	after, err := os.Lstat(path)
	if err != nil {
		return artifact, err
	}
	if !os.SameFile(opened, after) || opened.Size() != after.Size() || opened.Size() != int64(len(data)) {
		return artifact, fmt.Errorf("%w: completion artifact changed while reading", ErrLogRegistrationUnsafe)
	}
	if err := validateLogRegistrationFile(after); err != nil {
		return artifact, err
	}
	return completionArtifact{path: path, info: after, data: data}, nil
}

// recheckCompletionArtifacts fences all parent components and immutable bytes
// after potentially blocking log I/O; errors always suppress completion proof.
func recheckCompletionArtifacts(ctx context.Context, registry *LogRegistry, directories []completionDirectory, artifacts ...completionArtifact) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := registry.validateRoot(); err != nil {
		return err
	}
	for _, directory := range directories {
		info, err := os.Lstat(directory.path)
		if err != nil {
			return err
		}
		if !os.SameFile(directory.info, info) {
			return fmt.Errorf("%w: completion owner directory was replaced", ErrLogRegistrationUnsafe)
		}
		if err := validateLogRegistryDirectory(info); err != nil {
			return err
		}
	}
	for _, artifact := range artifacts {
		current, err := readCompletionArtifact(ctx, artifact.path)
		if err != nil {
			return err
		}
		if !os.SameFile(artifact.info, current.info) || !bytes.Equal(artifact.data, current.data) {
			return fmt.Errorf("%w: completion config or terminal changed", ErrLogRegistrationUnsafe)
		}
	}
	return ctx.Err()
}

// validateOutputConfig binds an authenticated config file to its Attempt,
// independently recomputing the wrapper digest. The external image profile
// additionally requires the finalizer's exact byte hash and admitted binding.
func validateOutputConfig(a lifecycle.ContainerOutputAuthority, c shim.RuntimeConfig, raw []byte) error {
	digest, err := shim.RuntimeConfigEvidence(c)
	if err != nil {
		return err
	}
	if a.HostBinding == nil || c.Owner != a.HostBinding.Owner || c.ContainerID != a.Pair.Container.ID || c.AttemptID != a.Pair.Attempt.ID || c.SandboxID != a.Pair.Container.SandboxID || c.WrapperEvidence != a.WrapperEvidenceSHA256() || digest != c.WrapperEvidence {
		return fmt.Errorf("%w: config differs from original wrapper authority", ErrLogRegistrationUnsafe)
	}
	if a.Executor != nil {
		original := sha256.Sum256(raw)
		if !reflect.DeepEqual(c.Executor, &a.Executor.Binding) || hex.EncodeToString(original[:]) != a.Executor.Rootfs.Attributes["configuration_sha256"] {
			return fmt.Errorf("%w: config differs from finalized Executor publication", ErrLogRegistrationUnsafe)
		}
	} else if c.Executor != nil {
		return fmt.Errorf("%w: external config lacks finalized Executor authority", ErrLogRegistrationUnsafe)
	}
	return nil
}
