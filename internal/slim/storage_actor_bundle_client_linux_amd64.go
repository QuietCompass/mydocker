//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/bundle"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

// storageActorBundleRPCResponse carries full publication bytes separately from
// the immutable receipt; both are canonical and bound to this connection nonce.
type storageActorBundleRPCResponse struct {
	Nonce  string                           `json:"nonce"`
	Result providerapi.ExecutorBundleResult `json:"result"`
}

// EnsureBundle asks only the authenticated same actor to use its original
// namespace and Builder. It never invokes the daemon's legacy mount catalog or
// treats the returned RootFS path as local filesystem authority.
func (client *StorageActorClient) EnsureBundle(ctx context.Context, request providerapi.ExecutorBundleRequest) (providerapi.ExecutorBundleResult, error) {
	response, nonce, err := client.callOriginalFrame(ctx, "bundle", request, request.Reference)
	if err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	return validateStorageActorBundleResponse(response, nonce, request)
}

// validateStorageActorBundleResponse joins exact receipt, complete v8 Bundle,
// approved process and all stage identities after peer/FD closure. The daemon
// separately compares the returned Executor binding with its admitted birth.
func validateStorageActorBundleResponse(frame storageActorFrame, nonce string, request providerapi.ExecutorBundleRequest) (providerapi.ExecutorBundleResult, error) {
	var response storageActorBundleRPCResponse
	if err := strictjson.Decode(frame.Payload, &response); err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	canonical, err := json.Marshal(response)
	if err != nil || !bytes.Equal(canonical, frame.Payload) || response.Nonce != nonce {
		return providerapi.ExecutorBundleResult{}, errors.New("actor bundle response nonce or bytes differ")
	}
	result := response.Result
	if frame.SchemaVersion != 1 || frame.Binding != request.Reference.Incarnation || frame.Sequence != 0 || frame.Action != "bundle-result" || frame.Failure != "" {
		return providerapi.ExecutorBundleResult{}, errors.New("actor bundle response phase differs")
	}
	if len(result.Bundle) == 0 || len(result.Bundle) > 1<<20 {
		return providerapi.ExecutorBundleResult{}, errors.New("actor Bundle bytes exceed bound")
	}
	digest := sha256.Sum256(result.Bundle)
	if hex.EncodeToString(digest[:]) != result.BundleSHA256 {
		return providerapi.ExecutorBundleResult{}, errors.New("actor Bundle transport digest differs")
	}
	var value bundle.Bundle
	if err := strictjson.Decode(result.Bundle, &value); err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	canonical, err = json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, result.Bundle) {
		return providerapi.ExecutorBundleResult{}, errors.New("actor Bundle publication is not canonical")
	}
	if err := value.Validate(); err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	originalReceipt, err := bundle.ExecutorReceipt(request.Reference.Owner, value)
	if err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	if !reflect.DeepEqual(result.Receipt, originalReceipt) {
		return providerapi.ExecutorBundleResult{}, errors.New("actor Bundle independent receipt differs")
	}
	expected := request.Request
	if value.SchemaVersion != bundle.ExecutorSchemaVersion || value.Owner.AttemptID != expected.AttemptID || value.ImageDigest != expected.ImageDigest || value.ChainID != expected.Snapshot.Attributes["parent_chain_id"] || value.RootFS.SnapshotKey != expected.Snapshot.Attributes["snapshot_key"] || value.RootFS.ManagedRoot != storageActorViewParent || value.RootFS.Path != storageActorRootfsTarget || value.RootFS.EvidenceSHA256 != "sha256:"+expected.Overlay.Attributes["overlay_checksum"] || !reflect.DeepEqual(value.Process, expected.Process) || !reflect.DeepEqual(value.Limits, expected.Limits) || !reflect.DeepEqual(value.RootfsView, expected.RootfsView) || !reflect.DeepEqual(value.Workspace, expected.Workspace) || value.CgroupID != expected.Cgroup.LocalID || value.Namespaces != (bundle.NamespaceInputs{SandboxUTS: expected.SandboxNamespaces.UTS.LocalID, SandboxIPC: expected.SandboxNamespaces.IPC.LocalID, SandboxNetwork: expected.SandboxNamespaces.Network.LocalID, AttemptPID: expected.PID.LocalID, AttemptMount: expected.Mount.LocalID}) {
		return providerapi.ExecutorBundleResult{}, errors.New("actor Bundle differs from exact stage inputs")
	}
	if err := validateStorageActorConfiguration(result, request, value); err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	return result.Clone(), nil
}
