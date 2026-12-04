package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"mydocker/internal/lifecycle"
	"mydocker/internal/logstore"
	"mydocker/internal/outputquota"
	"mydocker/internal/shim"
	"mydocker/internal/strictjson"
)

// quotaSnapshotRead is a narrow I/O seam; production always uses an explicitly bound, context-aware reader.
type quotaSnapshotRead func(context.Context, string, logstore.QuotaBinding, logstore.Cursor, int, *logstore.SealRequest) (logstore.QuotaSnapshot, error)

// readBoundQuotaSnapshot requires externally validated policy before opening; construction and snapshot retain no descriptors.
func readBoundQuotaSnapshot(ctx context.Context, path string, binding logstore.QuotaBinding, after logstore.Cursor, limit int, request *logstore.SealRequest) (logstore.QuotaSnapshot, error) {
	reader, err := logstore.OpenQuotaReader(ctx, path, binding.Identity, binding)
	if err != nil {
		return logstore.QuotaSnapshot{}, err
	}
	return reader.ReadQuotaSnapshot(ctx, after, limit, request)
}

// LocateQuotaSnapshot follows only fixed original-owner paths and never discovers, registers or adopts log policy.
func (r *LogRegistry) LocateQuotaSnapshot(ctx context.Context, a lifecycle.ContainerOutputAuthority, after logstore.Cursor, limit int) (quotaLogEvidence, error) {
	return r.locateQuotaSnapshot(ctx, a, after, limit, readBoundQuotaSnapshot)
}

// locateQuotaSnapshot binds complete config, receipt, state intent and optional terminal before one synchronized data/status read.
// Repeated immutable-artifact and log-inode fences suppress evidence after replacement, including changes during the second state query.
func (r *LogRegistry) locateQuotaSnapshot(ctx context.Context, a lifecycle.ContainerOutputAuthority, after logstore.Cursor, limit int, read quotaSnapshotRead) (quotaLogEvidence, error) {
	if err := ctx.Err(); err != nil {
		return quotaLogEvidence{}, err
	}
	if err := a.Validate(); err != nil {
		return quotaLogEvidence{}, err
	}
	if a.InitReceipt == nil || a.HostBinding == nil || a.Pair.Container.Spec.Limits.OutputSpoolLimitBytes == nil {
		return quotaLogEvidence{}, ErrLogRegistrationUnsafe
	}
	if err := r.validateRoot(); err != nil {
		return quotaLogEvidence{}, err
	}
	owner := a.HostBinding.Owner
	logPath, err := r.logPath(owner)
	if err != nil {
		return quotaLogEvidence{}, err
	}
	ownerRoot := filepath.Dir(logPath)
	dirs, err := captureCompletionDirectories(filepath.Join(r.root, "owners"), ownerRoot)
	if err != nil {
		return quotaLogEvidence{}, err
	}
	configFile, err := readCompletionArtifact(ctx, filepath.Join(ownerRoot, "shim.json"))
	if err != nil {
		return quotaLogEvidence{}, err
	}
	config, err := shim.DecodeRuntimeConfig(configFile.data)
	if err != nil {
		return quotaLogEvidence{}, err
	}
	if err := r.validateDiscoveredConfig(owner.Token, config); err != nil {
		return quotaLogEvidence{}, err
	}
	binding, err := shim.RuntimeOutputQuotaBinding(config)
	if err != nil {
		return quotaLogEvidence{}, err
	}
	policy, err := outputquota.Resolve(*a.Pair.Container.Spec.Limits.OutputSpoolLimitBytes)
	if err != nil {
		return quotaLogEvidence{}, err
	}
	if binding == nil || binding.Policy != policy || config.OutputSpoolLimitBytes == nil || *config.OutputSpoolLimitBytes != policy.MaxSpoolBytes {
		return quotaLogEvidence{}, ErrLogRegistrationUnsafe
	}
	if err := validateOutputConfig(a, config, configFile.data); err != nil {
		return quotaLogEvidence{}, err
	}
	if err := validateOutputWallTimeConfig(a, config); err != nil {
		return quotaLogEvidence{}, err
	}
	artifacts := []completionArtifact{configFile}
	terminalPath := filepath.Join(ownerRoot, "terminal.json")
	terminalFile, err := readCompletionArtifact(ctx, terminalPath)
	var terminal *shim.TerminalRecord
	var request *logstore.SealRequest
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return quotaLogEvidence{}, err
	}
	if err == nil {
		var value shim.TerminalRecord
		if err := strictjson.Decode(terminalFile.data, &value); err != nil {
			return quotaLogEvidence{}, err
		}
		if err := value.Validate(); err != nil {
			return quotaLogEvidence{}, err
		}
		if value.Owner != owner || value.ContainerID != config.ContainerID || value.AttemptID != config.AttemptID || value.WrapperEvidence != config.WrapperEvidence {
			return quotaLogEvidence{}, ErrLogRegistrationUnsafe
		}
		if err := verifyOutputWallTimeTerminal(ctx, config, value); err != nil {
			return quotaLogEvidence{}, err
		}
		terminal = &value
		artifacts = append(artifacts, terminalFile)
		request = &logstore.SealRequest{Owner: owner, Identity: binding.Identity, WrapperEvidenceSHA256: config.WrapperEvidence, TerminalSHA256: value.ChecksumSHA256}
	}
	logInfo, err := os.Lstat(logPath)
	if err != nil {
		return quotaLogEvidence{}, err
	}
	if err := validateLogRegistrationFile(logInfo); err != nil {
		return quotaLogEvidence{}, err
	}
	snapshot, err := read(ctx, logPath, *binding, after, limit, request)
	if err != nil {
		return quotaLogEvidence{}, err
	}
	evidence := quotaLogEvidence{Snapshot: snapshot, Terminal: terminal}
	evidence.recheck = func(ctx context.Context) error {
		if terminal != nil {
			if err := verifyOutputWallTimeTerminal(ctx, config, *terminal); err != nil {
				return err
			}
		}
		if err := recheckCompletionArtifacts(ctx, r, dirs, artifacts...); err != nil {
			return err
		}
		current, err := os.Lstat(logPath)
		if err != nil {
			return err
		}
		if !os.SameFile(logInfo, current) {
			return ErrLogRegistrationUnsafe
		}
		if current.Size() < 0 || uint64(current.Size()) < snapshot.EncodedSpoolBytes || (snapshot.Observation.Final != nil && uint64(current.Size()) != snapshot.EncodedSpoolBytes) {
			return errors.New("quota log changed after synchronized snapshot")
		}
		if err := validateLogRegistrationFile(current); err != nil {
			return err
		}
		if terminal == nil {
			if _, err := os.Lstat(terminalPath); !errors.Is(err, os.ErrNotExist) {
				if err != nil {
					return err
				}
				return errors.New("quota terminal appeared during observation")
			}
		}
		return ctx.Err()
	}
	if err := evidence.recheck(ctx); err != nil {
		return quotaLogEvidence{}, err
	}
	if err := validateQuotaEvidence(a, evidence); err != nil {
		return quotaLogEvidence{}, err
	}
	return evidence, nil
}
