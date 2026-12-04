package provider

import (
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/storagepolicy"
)

// executorNewbornFixture uses real typed namespace and create contracts without
// asserting that the synthetic receipts are kernel or durable lease authority.
func executorNewbornFixture(t *testing.T) ExecutorNewbornRequest {
	t.Helper()
	f := newProviderViewFixture(t)
	owner, err := ownership.NewOwnerKey("op-view-provider", operation.Target{Kind: operation.TargetContainer, ID: "container-contract"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.init.Owner = owner
	f.init.Cgroup = testReceipt(t, owner, ownership.KindAttemptCgroup, "attempt-cgroup", false)
	f.init.Gate = testReceipt(t, owner, ownership.KindStartGate, "start-gate", false)
	f.init.Streams = testReceipt(t, owner, ownership.KindStreams, "streams", false)
	f.init.Process.Executor = &domain.ExecutorSpec{ArtifactID: "approved-executor"}
	f.init.Process.WorkingDirectory = "/"
	digest, err := domain.ExecutorProcessDigest(f.init.Process)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(f.init.Process)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := storagepolicy.Resolve(storagepolicy.AttemptUpperWork, storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128})
	if err != nil {
		t.Fatal(err)
	}
	f.bundle.Limits.Storage = storagepolicy.ClonePolicy(&policy)
	request := ExecutorNewbornRequest{SchemaVersion: 1, Owner: f.init.Owner, SandboxID: f.init.SandboxID, AttemptID: f.init.AttemptID, ImageDigest: f.init.ImageDigest, ParentChainID: "sha256:" + strings.Repeat("c", 64), Process: f.init.Process, Limits: f.bundle.Limits, RootfsView: f.init.RootfsView, Cgroup: f.init.Cgroup, Gate: f.init.Gate, Streams: f.init.Streams, SandboxNamespaces: f.init.SandboxNamespaces, Storage: policy,
		CreateBinding: SnapshotCreateBinding{SchemaVersion: 1, ContainerID: domain.ContainerID(f.init.Owner.Target.ID), AttemptID: f.init.AttemptID, CreateOperationID: f.init.Owner.OperationID, RequestFingerprint: fingerprint, SpecIdentitySHA256: strings.Repeat("d", 64)},
		Executor:      domain.ExecutorBinding{Version: 1, ArtifactID: "approved-executor", ImageDigest: f.init.ImageDigest, ExecutablePath: f.init.Process.Argv[0], ExecutableSHA256: strings.Repeat("e", 64), ProcessSHA256: digest, ABI: domain.ExecutorABI, FilterFamily: domain.ExecutorFilterFamily, UID: 65532, GID: 65532, IdentityLeaseID: "sandbox-contract-lease"}}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	return request
}

// TestExecutorActorNewbornRejectsCrossedIntent exercises the actual boundary
// consumed by the actor's sealed bootstrap before any original clone is allowed.
func TestExecutorActorNewbornRejectsCrossedIntent(t *testing.T) {
	good := executorNewbornFixture(t)
	for name, change := range map[string]func(*ExecutorNewbornRequest){
		"version":             func(r *ExecutorNewbornRequest) { r.SchemaVersion++ },
		"create-operation":    func(r *ExecutorNewbornRequest) { r.CreateBinding.CreateOperationID = "different-operation" },
		"create-attempt":      func(r *ExecutorNewbornRequest) { r.CreateBinding.AttemptID = "different-attempt" },
		"create-fingerprint":  func(r *ExecutorNewbornRequest) { r.CreateBinding.RequestFingerprint = operation.RequestFingerprint{} },
		"namespace-owner":     func(r *ExecutorNewbornRequest) { r.SandboxNamespaces.IPC.Owner = r.Owner },
		"gate-owner":          func(r *ExecutorNewbornRequest) { r.Gate.Owner = r.SandboxNamespaces.UTS.Owner },
		"chain-path":          func(r *ExecutorNewbornRequest) { r.ParentChainID = "/trusted/chain" },
		"missing-rootfs-view": func(r *ExecutorNewbornRequest) { r.RootfsView = nil },
		"workspace-scope":     func(r *ExecutorNewbornRequest) { r.Storage.Scope = storagepolicy.WorkspaceData },
		"storage-limit":       func(r *ExecutorNewbornRequest) { r.Storage.AllocatedBytes = 0 },
		"argv-after-catalog":  func(r *ExecutorNewbornRequest) { r.Process.Argv = append(r.Process.Argv, "unapproved") },
		"env-after-catalog": func(r *ExecutorNewbornRequest) {
			r.Process.Environment = append(r.Process.Environment, domain.EnvVar{Name: "LD_PRELOAD", Value: "/bad.so"})
		},
		"missing-lease": func(r *ExecutorNewbornRequest) { r.Executor.IdentityLeaseID = "" },
		"wrong-image":   func(r *ExecutorNewbornRequest) { r.ImageDigest = "sha256:" + strings.Repeat("f", 64) },
		"invalid-dns":   func(r *ExecutorNewbornRequest) { r.DNS = []string{"resolver.example"} },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := good.Clone()
			change(&candidate)
			if _, err := candidate.EvidenceDigest(); err == nil {
				t.Fatal("crossed newborn acquired canonical birth identity")
			}
		})
	}
}

// TestExecutorActorReplayBindsEveryIntent distinguishes a valid changed request
// from replay of the original live object, and rejects a different incarnation.
func TestExecutorActorReplayBindsEveryIntent(t *testing.T) {
	request := executorNewbornFixture(t)
	digest, err := request.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	incarnation := strings.Repeat("1", 64)
	ref := ExecutorActorReference{SchemaVersion: 1, Incarnation: incarnation, Owner: request.Owner, SandboxID: request.SandboxID, AttemptID: request.AttemptID, BirthSHA256: digest}
	if err := ref.ValidateFor(incarnation, request); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ExecutorNewbornRequest){
		"chain":             func(r *ExecutorNewbornRequest) { r.ParentChainID = "sha256:" + strings.Repeat("f", 64) },
		"hard-limit":        func(r *ExecutorNewbornRequest) { r.Storage.Inodes++; r.Limits.Storage.Inodes++ },
		"lease":             func(r *ExecutorNewbornRequest) { r.Executor.IdentityLeaseID = "other-admitted-lease" },
		"namespace-receipt": func(r *ExecutorNewbornRequest) { r.SandboxNamespaces.UTS.EvidenceSHA256 = strings.Repeat("f", 64) },
		"sandbox-dns":       func(r *ExecutorNewbornRequest) { r.DNS = []string{"192.0.2.53"} },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := request.Clone()
			change(&candidate)
			if err := candidate.Validate(); err != nil {
				t.Fatal("negative must remain independently valid", err)
			}
			if err := ref.ValidateFor(incarnation, candidate); err == nil {
				t.Fatal("changed intent replayed original owner")
			}
		})
	}
	if err := ref.ValidateFor(strings.Repeat("2", 64), request); err == nil {
		t.Fatal("new actor reconstructed old live authority")
	}
}

// TestExecutorActorNewbornCloneSeparatesCallerMutation protects nested process,
// optional policies and receipt maps while a request waits for the actor mutex.
func TestExecutorActorNewbornCloneSeparatesCallerMutation(t *testing.T) {
	request := executorNewbornFixture(t)
	request.WorkspaceIntent = &domain.WorkspaceAttachmentSpec{WorkspaceID: "workspace-one", Mode: domain.WorkspaceReadWrite}
	limit := int64(4096)
	request.OutputSpoolLimitBytes = &limit
	request.DNS = []string{"192.0.2.53"}
	clone := request.Clone()
	clone.Process.Argv[0] = "/changed"
	clone.DNS[0] = "192.0.2.54"
	clone.RootfsView.Profile = "changed"
	clone.WorkspaceIntent.WorkspaceID = "changed"
	*clone.OutputSpoolLimitBytes = 8192
	clone.Cgroup.Attributes["new"] = "changed"
	clone.SandboxNamespaces.UTS.Attributes["new"] = "changed"
	if request.DNS[0] == clone.DNS[0] || request.Process.Argv[0] == clone.Process.Argv[0] || request.RootfsView.Profile == clone.RootfsView.Profile || request.WorkspaceIntent.WorkspaceID == clone.WorkspaceIntent.WorkspaceID || *request.OutputSpoolLimitBytes == *clone.OutputSpoolLimitBytes || reflect.DeepEqual(request.Cgroup.Attributes, clone.Cgroup.Attributes) || reflect.DeepEqual(request.SandboxNamespaces.UTS.Attributes, clone.SandboxNamespaces.UTS.Attributes) {
		t.Fatal("clone shares caller-controlled mutation")
	}
}
