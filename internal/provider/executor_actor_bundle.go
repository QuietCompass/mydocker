package provider

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
)

// ExecutorBundleRequest asks the live filesystem actor to use its own Builder
// in the original pinned namespace. ImageDefaults contains the complete
// canonical OCI process-default projection resolved by the daemon; the actor
// strictly decodes it and requires the merged process to equal approved birth.
// No mount path, source FD, or caller-supplied RuntimeConfig is accepted here.
type ExecutorBundleRequest struct {
	Reference     ExecutorActorReference `json:"reference"`
	Pin           ownership.Receipt      `json:"pin"`
	Request       BundleRequest          `json:"request"`
	ImageDefaults json.RawMessage        `json:"image_defaults"`
}

// ValidateFor checks complete immutable intent before the actor compares every
// dependency with its held original. Raw defaults are only bounded here; their
// concrete vocabulary and canonical representation are checked by the consumer.
func (request ExecutorBundleRequest) ValidateFor(incarnation string, birth ExecutorNewbornRequest) error {
	if err := request.Reference.ValidateFor(incarnation, birth); err != nil {
		return err
	}
	if err := validateExecutorActorDependency(request.Reference, request.Pin, ownership.ProviderLinux, ownership.KindMountNamespacePin, "executor-namespace-v1"); err != nil {
		return err
	}
	if err := request.Request.Validate(); err != nil {
		return err
	}
	value := request.Request
	if value.Owner != birth.Owner || value.SandboxID != birth.SandboxID || value.AttemptID != birth.AttemptID || value.ImageDigest != birth.ImageDigest || !reflect.DeepEqual(value.Process, birth.Process) || !reflect.DeepEqual(value.Limits, birth.Limits) || !reflect.DeepEqual(value.RootfsView, birth.RootfsView) || !reflect.DeepEqual(value.Cgroup, birth.Cgroup) || !reflect.DeepEqual(value.SandboxNamespaces, birth.SandboxNamespaces) {
		return errors.New("actor bundle intent differs from original newborn")
	}
	if (birth.WorkspaceIntent == nil) != (value.Workspace == nil) {
		return errors.New("actor bundle Workspace presence differs from original newborn")
	}
	if value.Workspace != nil {
		binding := value.Workspace
		if err := binding.ValidateFor(birth.Owner, birth.SandboxID, birth.AttemptID, birth.ImageDigest, birth.Process); err != nil {
			return err
		}
		if binding.WorkspaceID != birth.WorkspaceIntent.WorkspaceID || binding.Mode != birth.WorkspaceIntent.Mode || binding.Target != domain.WorkspaceTarget || binding.ContainerID != domain.ContainerID(birth.Owner.Target.ID) || binding.Fingerprint != birth.CreateBinding.RequestFingerprint || binding.Source.UID != birth.Executor.UID || binding.Source.GID != birth.Executor.GID {
			return errors.New("actor bundle Workspace differs from original requested lease")
		}
	}
	for _, dependency := range []struct {
		receipt  ownership.Receipt
		provider ownership.Provider
		kind     ownership.Kind
		profile  string
	}{{value.Snapshot, ownership.ProviderFilesystem, ownership.KindSnapshot, "namespace-executor-v1"}, {value.Overlay, ownership.ProviderFilesystem, ownership.KindOverlayMount, "namespace-executor-v1"}, {value.PID, ownership.ProviderLinux, ownership.KindPIDNamespace, "executor-namespace-v1"}, {value.Mount, ownership.ProviderLinux, ownership.KindMountNamespace, "executor-namespace-v1"}} {
		if err := validateExecutorActorDependency(request.Reference, dependency.receipt, dependency.provider, dependency.kind, dependency.profile); err != nil {
			return err
		}
	}
	if len(request.ImageDefaults) == 0 || len(request.ImageDefaults) > 256<<10 || !json.Valid(request.ImageDefaults) || !bytes.Equal(bytes.TrimSpace(request.ImageDefaults), request.ImageDefaults) {
		return errors.New("actor image-default bytes invalid")
	}
	return nil
}

// ExecutorBundleResult returns the actor's actual complete Builder publication.
// BundleSHA256 hashes the exact canonical transport bytes; the Bundle's own
// version/checksum and its ownership receipt remain independently validated.
type ExecutorBundleResult struct {
	Receipt             ownership.Receipt `json:"receipt"`
	Bundle              json.RawMessage   `json:"bundle"`
	BundleSHA256        string            `json:"bundle_sha256"`
	Configuration       json.RawMessage   `json:"configuration"`
	ConfigurationSHA256 string            `json:"configuration_sha256"`
}

// Clone prevents a transport caller from mutating the actor's retained result.
func (result ExecutorBundleResult) Clone() ExecutorBundleResult {
	result.Receipt = result.Receipt.Clone()
	result.Bundle = append(json.RawMessage(nil), result.Bundle...)
	result.Configuration = append(json.RawMessage(nil), result.Configuration...)
	return result
}
