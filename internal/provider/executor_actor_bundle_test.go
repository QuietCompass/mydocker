package provider

import (
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/ownership"
)

// executorActorBundleFixture uses typed birth and distinct stage receipts. These
// are wire-validation inputs only, not a substitute for live actor originals.
func executorActorBundleFixture(t *testing.T) (ExecutorNewbornRequest, ExecutorBundleRequest) {
	t.Helper()
	birth := executorNewbornFixture(t)
	digest, err := birth.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	ref := ExecutorActorReference{SchemaVersion: 1, Incarnation: strings.Repeat("a", 64), Owner: birth.Owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, BirthSHA256: digest}
	stage := func(provider ownership.Provider, kind ownership.Kind, profile string) ownership.Receipt {
		return executorActorStageReceipt(t, ref, provider, kind, profile)
	}
	snapshot := stage(ownership.ProviderFilesystem, ownership.KindSnapshot, "namespace-executor-v1")
	snapshot.Attributes["image_digest"] = birth.ImageDigest
	snapshot.Attributes["snapshot_key"] = birth.Owner.Token
	overlay := stage(ownership.ProviderFilesystem, ownership.KindOverlayMount, "namespace-executor-v1")
	overlay.Attributes["snapshot_key"] = birth.Owner.Token
	request := ExecutorBundleRequest{Reference: ref, Pin: stage(ownership.ProviderLinux, ownership.KindMountNamespacePin, "executor-namespace-v1"), ImageDefaults: json.RawMessage(`{}`), Request: BundleRequest{Owner: birth.Owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, ImageDigest: birth.ImageDigest, Snapshot: snapshot, Overlay: overlay, Cgroup: birth.Cgroup.Clone(), PID: stage(ownership.ProviderLinux, ownership.KindPIDNamespace, "executor-namespace-v1"), Mount: stage(ownership.ProviderLinux, ownership.KindMountNamespace, "executor-namespace-v1"), SandboxNamespaces: birth.SandboxNamespaces, Process: birth.Process.Clone(), Limits: birth.Limits.Clone(), RootfsView: birth.RootfsView.Clone()}}
	if err := request.ValidateFor(ref.Incarnation, birth); err != nil {
		t.Fatal(err)
	}
	return birth, request
}

// TestExecutorActorBundleBindsEveryOriginal rejects otherwise plausible changed
// process, resources, namespaces and cross-stage receipts before server effects.
func TestExecutorActorBundleBindsEveryOriginal(t *testing.T) {
	for _, scenario := range []string{"process", "limits", "pin", "snapshot", "overlay", "pid-mount-swap", "sandbox-keeper", "rootfs-view", "defaults-space", "defaults-large", "defaults-invalid"} {
		t.Run(scenario, func(t *testing.T) {
			birth, request := executorActorBundleFixture(t)
			switch scenario {
			case "process":
				request.Request.Process.Argv = append(request.Request.Process.Argv, "unapproved")
			case "limits":
				request.Request.Limits.PidsLimit = 123
			case "pin":
				request.Pin.Attributes["actor_birth_sha256"] = strings.Repeat("f", 64)
			case "snapshot":
				request.Request.Snapshot.Attributes["profile"] = "legacy"
			case "overlay":
				request.Request.Overlay.Attributes["actor_incarnation"] = strings.Repeat("e", 64)
			case "pid-mount-swap":
				request.Request.PID, request.Request.Mount = request.Request.Mount, request.Request.PID
			case "sandbox-keeper":
				request.Request.SandboxNamespaces.IPC = request.Request.SandboxNamespaces.UTS
			case "rootfs-view":
				request.Request.RootfsView = nil
			case "defaults-space":
				request.ImageDefaults = []byte(" {}")
			case "defaults-large":
				request.ImageDefaults = []byte(`{"x":"` + strings.Repeat("x", 256<<10) + `"}`)
			case "defaults-invalid":
				request.ImageDefaults = []byte("{")
			}
			if err := request.ValidateFor(request.Reference.Incarnation, birth); err == nil {
				t.Fatal("changed actor bundle input admitted")
			}
		})
	}
}

// TestExecutorActorBundleResultCloneKeepsPublicationPrivate ensures daemon-side
// mutation of returned bytes/maps cannot alter the actor's immutable replay.
func TestExecutorActorBundleResultCloneKeepsPublicationPrivate(t *testing.T) {
	_, request := executorActorBundleFixture(t)
	original := ExecutorBundleResult{Receipt: request.Pin, Bundle: []byte(`{"kept":true}`), BundleSHA256: strings.Repeat("a", 64)}
	copy := original.Clone()
	copy.Bundle[0] = '!'
	copy.Receipt.Attributes["profile"] = "changed"
	if original.Bundle[0] != '{' || original.Receipt.Attributes["profile"] == "changed" {
		t.Fatal("returned mutable values alias original publication")
	}
}
