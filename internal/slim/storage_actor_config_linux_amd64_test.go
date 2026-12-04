//go:build linux && amd64

package slim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"mydocker/internal/bundle"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

// storageActorConfigurationFixture runs the ordinary real Builder on private
// directories, then makes an explicitly synthetic namespace-path projection for
// wire tests. It does not enter a namespace or claim a real overlay mount.
func storageActorConfigurationFixture(t *testing.T) (providerapi.ExecutorNewbornRequest, providerapi.ExecutorBundleRequest, providerapi.ExecutorBundleResult, bundle.Bundle) {
	t.Helper()
	birth, request, complete := storageActorBundleFixture(t)
	input, err := storageActorBundleInput(birth, request, complete)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	for _, part := range []string{"bundles", "managed", "managed/rootfs"} {
		if err := os.Mkdir(filepath.Join(base, part), 0700); err != nil {
			t.Fatal(err)
		}
	}
	input.RootFS.ManagedRoot, input.RootFS.Path = filepath.Join(base, "managed"), filepath.Join(base, "managed/rootfs")
	builder, err := bundle.NewBuilder(filepath.Join(base, "bundles"))
	if err != nil {
		t.Fatal(err)
	}
	built, err := builder.Build(context.Background(), input)
	closeErr := builder.Close()
	if err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	value := built.Bundle
	value.RootFS.ManagedRoot, value.RootFS.Path = storageActorViewParent, storageActorRootfsTarget
	value.ChecksumSHA256 = ""
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	value.ChecksumSHA256 = "sha256:" + hex.EncodeToString(sum[:])
	if err := value.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	sum = sha256.Sum256(raw)
	receipt, err := bundle.ExecutorReceipt(birth.Owner, value)
	if err != nil {
		t.Fatal(err)
	}
	request.Request.Snapshot.Attributes["parent_chain_id"] = birth.ParentChainID
	request.Request.Overlay.Attributes["overlay_checksum"] = complete.Checksum
	result := providerapi.ExecutorBundleResult{Receipt: receipt, Bundle: raw, BundleSHA256: hex.EncodeToString(sum[:])}
	result.Configuration, result.ConfigurationSHA256, err = storageActorConfiguration("/run/mydocker-actor-runtime", birth, request.Reference, request, result)
	if err != nil {
		t.Fatal(err)
	}
	return birth, request, result, value
}

// TestStorageActorConfigurationUsesActualBuilder verifies exact complete v8
// projection, deterministic actor paths and the client consumer's full joins.
func TestStorageActorConfigurationUsesActualBuilder(t *testing.T) {
	birth, request, result, value := storageActorConfigurationFixture(t)
	if err := validateStorageActorConfiguration(result, request, value); err != nil {
		t.Fatal(err)
	}
	var config shim.RuntimeConfig
	if err := json.Unmarshal(result.Configuration, &config); err != nil {
		t.Fatal(err)
	}
	paths, err := deriveArtifactPaths("/run/mydocker-actor-runtime", birth.Owner)
	if err != nil || config.ControlSocket != paths.ControlSocket || config.TerminalPath != paths.Terminal || config.LogPath != paths.Log {
		t.Fatal("actor did not derive original endpoint paths", err)
	}
	payload, err := json.Marshal(storageActorBundleRPCResponse{Nonce: "nonce", Result: result})
	if err != nil {
		t.Fatal(err)
	}
	frame := storageActorFrame{SchemaVersion: 1, Binding: request.Reference.Incarnation, Action: "bundle-result", Payload: payload}
	if _, err := validateStorageActorBundleResponse(frame, "nonce", request); err != nil {
		t.Fatal(err)
	}
}

// TestStorageActorConfigurationRejectsRechecksummedDrift proves that matching
// transport and RuntimeConfig hashes cannot substitute for full domain joins.
func TestStorageActorConfigurationRejectsRechecksummedDrift(t *testing.T) {
	_, request, original, value := storageActorConfigurationFixture(t)
	for _, scenario := range []string{"owner", "sandbox", "attempt", "container", "process", "executor", "image", "rootfs", "io", "bootstrap", "bytes", "missing"} {
		t.Run(scenario, func(t *testing.T) {
			result := original.Clone()
			var config shim.RuntimeConfig
			if err := json.Unmarshal(result.Configuration, &config); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "owner":
				config.Owner.OperationID = "different-operation"
			case "sandbox":
				config.SandboxID = "different-sandbox"
			case "attempt":
				config.AttemptID = "different-attempt"
			case "container":
				config.ContainerID = "different-container"
			case "process":
				config.Process.Argv = append(config.Process.Argv, "extra")
			case "executor":
				config.Executor.IdentityLeaseID = "different-lease"
			case "image":
				config.RootfsViewImageDigest = "sha256:" + string(make([]byte, 64))
			case "rootfs":
				config.RootfsView = nil
			case "io":
				config.IOPolicySHA256 = "changed"
			case "bootstrap":
				config.BootstrapEvidence = ""
			}
			config.WrapperEvidence = ""
			config.WrapperEvidence, _ = shim.RuntimeConfigEvidence(config)
			result.Configuration, _ = json.Marshal(config)
			if scenario == "bytes" {
				result.Configuration = append(result.Configuration, ' ')
			}
			if scenario == "missing" {
				result.Configuration = nil
			}
			sum := sha256.Sum256(result.Configuration)
			result.ConfigurationSHA256 = hex.EncodeToString(sum[:])
			if err := validateStorageActorConfiguration(result, request, value); err == nil {
				t.Fatal("rechecksummed drift admitted")
			}
		})
	}
}
