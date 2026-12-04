package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/bundle"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/strictjson"
)

// validateExecutorPublication independently joins the actor's full immutable
// Bundle and RuntimeConfig to durable admission before Finalize. Returned paths
// remain actor-owned opaque data; the engine neither opens nor reconstructs them.
func validateExecutorPublication(birth provider.ExecutorNewbornRequest, request provider.ExecutorBundleRequest, result provider.ExecutorBundleResult) error {
	if err := request.ValidateFor(request.Reference.Incarnation, birth); err != nil {
		return err
	}
	if err := validateExecutorTransport(result.Bundle, result.BundleSHA256); err != nil {
		return err
	}
	var value bundle.Bundle
	if err := strictjson.Decode(result.Bundle, &value); err != nil {
		return err
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, result.Bundle) {
		return errors.Join(errors.New("Executor Bundle response is not canonical"), err)
	}
	if err := value.Validate(); err != nil {
		return err
	}
	receipt, err := bundle.ExecutorReceipt(birth.Owner, value)
	if err != nil || !reflect.DeepEqual(receipt, result.Receipt) {
		return errors.Join(errors.New("Executor Bundle receipt does not bind complete publication"), err)
	}
	var defaults bundle.ImageDefaults
	if err := strictjson.Decode(request.ImageDefaults, &defaults); err != nil {
		return err
	}
	merged, user, err := bundle.MergeProcess(defaults, birth.Process)
	if err != nil || !reflect.DeepEqual(merged, birth.Process) || !reflect.DeepEqual(value.Process, birth.Process) || value.User != user {
		return errors.Join(errors.New("Executor Bundle changed the approved complete image launch"), err)
	}
	expected := request.Request
	if value.SchemaVersion != bundle.ExecutorSchemaVersion || value.Owner.AttemptID != birth.AttemptID || value.ImageDigest != birth.ImageDigest || value.ChainID != birth.ParentChainID ||
		!reflect.DeepEqual(value.Executor, &birth.Executor) || !reflect.DeepEqual(value.Limits, birth.Limits) || !reflect.DeepEqual(value.RootfsView, birth.RootfsView) || !reflect.DeepEqual(value.Workspace, expected.Workspace) ||
		value.CgroupID != birth.Cgroup.LocalID || value.RootFS.SnapshotKey != expected.Snapshot.Attributes["snapshot_key"] || value.RootFS.EvidenceSHA256 != "sha256:"+expected.Overlay.Attributes["overlay_checksum"] ||
		value.Namespaces != (bundle.NamespaceInputs{SandboxUTS: birth.SandboxNamespaces.UTS.LocalID, SandboxIPC: birth.SandboxNamespaces.IPC.LocalID, SandboxNetwork: birth.SandboxNamespaces.Network.LocalID, AttemptPID: expected.PID.LocalID, AttemptMount: expected.Mount.LocalID}) {
		return errors.New("Executor Bundle differs from admitted birth or original namespace/source receipts")
	}
	if err := validateExecutorTransport(result.Configuration, result.ConfigurationSHA256); err != nil {
		return err
	}
	config, err := shim.DecodeRuntimeConfig(result.Configuration)
	if err != nil {
		return err
	}
	canonical, err = json.Marshal(config)
	if err != nil || !bytes.Equal(canonical, result.Configuration) {
		return errors.Join(errors.New("Executor final RuntimeConfig is not canonical"), err)
	}
	configDigest, err := shim.RuntimeConfigEvidence(config)
	if err != nil || configDigest != config.WrapperEvidence {
		return errors.Join(errors.New("Executor final RuntimeConfig full evidence differs"), err)
	}
	if birth.Limits.Storage == nil {
		return errors.New("Executor publication lost original Sandbox storage policy")
	}
	storageDigest, err := birth.Limits.Storage.EvidenceDigest()
	if err != nil || !reflect.DeepEqual(config.Storage, birth.Limits.Storage) || config.StoragePolicySHA256 != storageDigest {
		return errors.Join(errors.New("Executor final RuntimeConfig changed original storage policy"), err)
	}
	if config.SchemaVersion != shim.ExecutorRuntimeConfigVersion || config.Mode != shim.ModeInit || config.Owner != birth.Owner || config.SandboxID != birth.SandboxID || config.AttemptID != birth.AttemptID || string(config.ContainerID) != birth.Owner.Target.ID ||
		!reflect.DeepEqual(config.Executor, &birth.Executor) || config.ExecutorBindingSHA256 != value.ExecutorBindingSHA256 || !reflect.DeepEqual(config.Process, birth.Process) ||
		!reflect.DeepEqual(config.RootfsView, value.RootfsView) || !reflect.DeepEqual(config.EffectiveRootfsView, value.EffectiveRootfsView) || config.RootfsViewSHA256 != value.RootfsViewSHA256 || config.RootfsViewImageDigest != value.ImageDigest ||
		!reflect.DeepEqual(config.EffectiveSecurity, value.EffectiveSecurity) || config.SecurityPolicySHA256 != value.SecurityPolicySHA256 ||
		!reflect.DeepEqual(config.Workspace, value.Workspace) || config.WorkspaceBindingSHA256 != value.WorkspaceBindingSHA256 ||
		!reflect.DeepEqual(config.IO, birth.Limits.IO) || config.IOPolicySHA256 != value.IOPolicySHA256 ||
		!reflect.DeepEqual(config.WallTimeLimitMilliseconds, birth.Limits.WallTimeLimitMilliseconds) || !reflect.DeepEqual(config.EffectiveWallTime, value.EffectiveWallTime) || config.WallTimeSHA256 != value.WallTimeSHA256 ||
		!reflect.DeepEqual(config.OutputSpoolLimitBytes, birth.Limits.OutputSpoolLimitBytes) || !reflect.DeepEqual(config.EffectiveOutputQuota, value.EffectiveOutputQuota) || config.OutputQuotaSHA256 != value.OutputQuotaSHA256 {
		return errors.New("Executor final RuntimeConfig differs from admitted birth and complete Bundle")
	}
	return nil
}

// validateExecutorTransport bounds and hashes one exact canonical object before
// typed decoding; a declared transport hash is never treated as kernel evidence.
func validateExecutorTransport(raw []byte, expected string) error {
	if len(raw) == 0 || len(raw) > 1<<20 || raw[0] != '{' || !bytes.Equal(bytes.TrimSpace(raw), raw) {
		return errors.New("Executor publication transport is absent, oversized or noncanonical")
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != expected {
		return errors.New("Executor publication transport digest differs")
	}
	return nil
}
