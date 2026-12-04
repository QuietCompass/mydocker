//go:build linux && amd64

package slim

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"mydocker/internal/bundle"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/strictjson"
)

// storageActorConfiguration binds the actual actor publication and immutable
// newborn to the ordinary complete RuntimeConfig builder. Paths come only from
// the operator runtime root whose Gate/Streams originals the actor retains;
// neither daemon receipt attributes nor an API path can choose this endpoint.
func storageActorConfiguration(runtimeRoot string, birth providerapi.ExecutorNewbornRequest, reference providerapi.ExecutorActorReference, request providerapi.ExecutorBundleRequest, result providerapi.ExecutorBundleResult) (json.RawMessage, string, error) {
	if err := request.ValidateFor(reference.Incarnation, birth); err != nil || request.Reference != reference {
		return nil, "", errors.Join(errors.New("actor config birth/reference differs"), err)
	}
	paths, err := deriveArtifactPaths(runtimeRoot, birth.Owner)
	if err != nil {
		return nil, "", err
	}
	var published bundle.Bundle
	if err := strictjson.Decode(result.Bundle, &published); err != nil {
		return nil, "", err
	}
	if err := published.Validate(); err != nil {
		return nil, "", err
	}
	canonical, err := json.Marshal(published)
	digest := sha256.Sum256(result.Bundle)
	receipt, receiptErr := bundle.ExecutorReceipt(birth.Owner, published)
	if err != nil || receiptErr != nil || !bytes.Equal(canonical, result.Bundle) || hex.EncodeToString(digest[:]) != result.BundleSHA256 || !reflect.DeepEqual(receipt, result.Receipt) || !reflect.DeepEqual(published.Process, birth.Process) || !reflect.DeepEqual(published.Executor, &birth.Executor) || !reflect.DeepEqual(published.Limits, birth.Limits) || !reflect.DeepEqual(published.Workspace, request.Request.Workspace) {
		return nil, "", errors.Join(errors.New("actor config requires its complete original Bundle"), err, receiptErr)
	}
	// This new-profile bootstrap is intentionally separate from the legacy
	// InitLaunch recipe. Finalization rechecks the full objects behind this hash.
	bootstrap, err := storageActorConfigurationBootstrap(request, result.BundleSHA256, paths)
	if err != nil {
		return nil, "", err
	}
	config, err := prepareInitRuntimeConfig(InitLaunch{Owner: birth.Owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, Cgroup: birth.Cgroup, Gate: birth.Gate, Streams: birth.Streams, Process: birth.Process, RootfsView: birth.RootfsView, ImageDigest: birth.ImageDigest, Workspace: published.Workspace, IO: birth.IO, WallTimeLimitMilliseconds: birth.WallTimeLimitMilliseconds, OutputSpoolLimitBytes: birth.OutputSpoolLimitBytes, Paths: paths}, bootstrap)
	if err != nil {
		return nil, "", err
	}
	config, err = shim.BindRuntimeExecutor(config, &birth.Executor)
	if err != nil {
		return nil, "", err
	}
	config, err = shim.BindRuntimeExecutorStorage(config, birth.Storage)
	if err != nil {
		return nil, "", err
	}
	config, err = prepareLauncherConfig(config)
	if err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(config)
	if err != nil || len(raw) > 1<<20 {
		return nil, "", errors.Join(errors.New("actor final config exceeds bound"), err)
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

// validateStorageActorConfiguration compares all domain-controlled fields with
// the complete Bundle and stage request after strict canonical decoding. It
// validates the actor-owned endpoint shape but never opens that returned path.
func validateStorageActorConfiguration(result providerapi.ExecutorBundleResult, request providerapi.ExecutorBundleRequest, published bundle.Bundle) error {
	if len(result.Configuration) == 0 || len(result.Configuration) > 1<<20 {
		return errors.New("actor final config is absent or oversized")
	}
	sum := sha256.Sum256(result.Configuration)
	if hex.EncodeToString(sum[:]) != result.ConfigurationSHA256 {
		return errors.New("actor final config digest differs")
	}
	var config shim.RuntimeConfig
	if err := strictjson.Decode(result.Configuration, &config); err != nil {
		return err
	}
	canonical, err := json.Marshal(config)
	if err != nil || !bytes.Equal(canonical, result.Configuration) {
		return errors.Join(errors.New("actor final config bytes are not canonical"), err)
	}
	if err := config.Validate(); err != nil {
		return err
	}
	suffix := "/owners/" + request.Reference.Owner.Token + "/control.sock"
	if !strings.HasSuffix(config.ControlSocket, suffix) {
		return errors.New("actor final control path is not owner-derived")
	}
	runtimeRoot := strings.TrimSuffix(config.ControlSocket, suffix)
	if runtimeRoot == "/tmp" || strings.HasPrefix(runtimeRoot, "/tmp/") {
		return errors.New("actor final endpoints are hidden by scratch")
	}
	paths, err := deriveArtifactPaths(runtimeRoot, request.Reference.Owner)
	if err != nil || paths.ControlSocket != config.ControlSocket || paths.Terminal != config.TerminalPath || paths.Log != config.LogPath {
		return errors.Join(errors.New("actor final endpoint paths do not share the original owner"), err)
	}
	bootstrap, err := storageActorConfigurationBootstrap(request, result.BundleSHA256, paths)
	if err != nil || config.BootstrapEvidence != bootstrap {
		return errors.Join(errors.New("actor final bootstrap differs from original stage graph"), err)
	}
	value := request.Request
	if !reflect.DeepEqual(config.Storage, published.Limits.Storage) {
		return errors.New("actor final config storage differs from resolved Sandbox policy")
	}
	if config.SchemaVersion != shim.ExecutorRuntimeConfigVersion || config.Mode != shim.ModeInit || config.Owner != request.Reference.Owner || config.SandboxID != value.SandboxID || config.AttemptID != value.AttemptID || string(config.ContainerID) != request.Reference.Owner.Target.ID || !reflect.DeepEqual(config.Process, published.Process) || !reflect.DeepEqual(config.Executor, published.Executor) || config.ExecutorBindingSHA256 != published.ExecutorBindingSHA256 || !reflect.DeepEqual(config.RootfsView, published.RootfsView) || config.RootfsViewImageDigest != published.ImageDigest || !reflect.DeepEqual(config.Workspace, published.Workspace) || !reflect.DeepEqual(config.IO, published.Limits.IO) || !reflect.DeepEqual(config.WallTimeLimitMilliseconds, published.Limits.WallTimeLimitMilliseconds) || !reflect.DeepEqual(config.OutputSpoolLimitBytes, published.Limits.OutputSpoolLimitBytes) {
		return errors.New("actor final config differs from complete original Bundle")
	}
	return nil
}

// storageActorConfigurationBootstrap binds the full stage request and complete
// Bundle transport bytes to this actor's deterministic endpoint projection.
// Both producer and consumer recompute it; it cannot reconstruct live originals.
func storageActorConfigurationBootstrap(request providerapi.ExecutorBundleRequest, bundleSHA256 string, paths ArtifactPaths) (string, error) {
	return ownership.EvidenceDigest(struct {
		Version      uint32                             `json:"version"`
		Reference    providerapi.ExecutorActorReference `json:"reference"`
		Request      providerapi.ExecutorBundleRequest  `json:"request"`
		BundleSHA256 string                             `json:"bundle_sha256"`
		Paths        ArtifactPaths                      `json:"paths"`
	}{1, request.Reference, request, bundleSHA256, paths})
}
