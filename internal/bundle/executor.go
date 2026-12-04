package bundle

import (
	"encoding/json"
	"errors"
)

// ExecutorSchemaVersion binds resolved external-executor authority to the full
// realized process; independent actor proofs are not part of this document.
const ExecutorSchemaVersion uint32 = 8

// bindExecutor accepts only a complete pre-resolved binding for the final merged
// process. It never repairs a digest or authorizes an image default implicitly.
func (bundle *Bundle) bindExecutor(input Input) error {
	if input.Executor == nil {
		if input.ExecutorBindingSHA256 != "" || bundle.Process.Executor != nil {
			return errors.New("executor selection requires complete bundle binding")
		}
		return nil
	}
	bundle.Executor = input.Executor.Clone()
	bundle.ExecutorBindingSHA256 = input.ExecutorBindingSHA256
	bundle.SchemaVersion = ExecutorSchemaVersion
	return bundle.validateExecutor()
}

// validateExecutor rejects old-version authority and joins all v8 fields to the
// immutable managed image, effective restricted process and private rootfs view.
func (bundle Bundle) validateExecutor() error {
	if bundle.SchemaVersion != ExecutorSchemaVersion {
		if bundle.Executor != nil || bundle.ExecutorBindingSHA256 != "" || bundle.Process.Executor != nil || bundle.Limits.Storage != nil || bundle.Limits.WorkspaceStorage != nil {
			return errors.New("bundle before v8 forbids executor binding and selection")
		}
		return nil
	}
	if bundle.Executor == nil || bundle.RootfsView == nil || bundle.RootfsView.Profile != "private-devpts-v1" {
		return errors.New("executor bundle requires complete binding and managed private view")
	}
	if err := bundle.Executor.ValidateFor(bundle.ImageDigest, bundle.Process); err != nil {
		return err
	}
	digest, err := bundle.Executor.EvidenceDigest()
	if err != nil {
		return err
	}
	if digest != bundle.ExecutorBindingSHA256 {
		return errors.New("bundle executor binding digest differs")
	}
	return nil
}

// executorBase selects existing feature validators without mutating the original
// Process or publishing a downgraded bundle/checksum as resolved authority.
func (bundle Bundle) executorBase() Bundle {
	if bundle.SchemaVersion != ExecutorSchemaVersion {
		return bundle
	}
	bundle.Executor = nil
	bundle.ExecutorBindingSHA256 = ""
	bundle.Process = bundle.Process.Clone()
	bundle.Process.Executor = nil
	bundle.Limits = bundle.Limits.Clone()
	bundle.Limits.Storage = nil
	bundle.Limits.WorkspaceStorage = nil
	bundle.SchemaVersion = SchemaVersion
	if bundle.Process.Security != nil {
		bundle.SchemaVersion = RestrictedSchemaVersion
	}
	if bundle.RootfsView != nil {
		bundle.SchemaVersion = RootfsViewSchemaVersion
	}
	if bundle.Workspace != nil {
		bundle.SchemaVersion = WorkspaceSchemaVersion
	}
	if bundle.Limits.OutputSpoolLimitBytes != nil {
		bundle.SchemaVersion = OutputQuotaSchemaVersion
	}
	if bundle.Limits.WallTimeLimitMilliseconds != nil {
		bundle.SchemaVersion = WallTimeSchemaVersion
	}
	if bundle.Limits.IO != nil {
		bundle.SchemaVersion = IOSchemaVersion
	}
	return bundle
}

// validateExecutorVocabulary preserves forbidden old raw fields including null;
// strictjson has already rejected duplicates, aliases and unknown nested fields.
func validateExecutorVocabulary(raw map[string]json.RawMessage, bundle Bundle) error {
	if bundle.SchemaVersion == ExecutorSchemaVersion {
		return bundle.validateExecutor()
	}
	var limits map[string]json.RawMessage
	if err := json.Unmarshal(raw["limits"], &limits); err != nil {
		return err
	}
	if _, present := limits["workspace_storage"]; present {
		return errors.New("bundle before v8 forbids limits.workspace_storage")
	}
	if _, present := limits["storage"]; present {
		return errors.New("bundle before v8 forbids limits.storage")
	}
	for _, key := range []string{"executor", "executor_binding_sha256"} {
		if _, found := raw[key]; found {
			return errors.New("bundle before v8 forbids " + key)
		}
	}
	var process map[string]json.RawMessage
	if err := json.Unmarshal(raw["process"], &process); err != nil {
		return err
	}
	if _, found := process["executor"]; found {
		return errors.New("bundle before v8 forbids process.executor")
	}
	return nil
}
