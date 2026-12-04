package slim

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/logstore"
	"mydocker/internal/operation"
	"mydocker/internal/outputquota"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
)

// quotaInitCgroupBoundary stops actual EnsureInit after durable intent, before
// any process or namespace operation; embedded dependencies are syscall-free fakes.
type quotaInitCgroupBoundary struct {
	*fakeKeeperCgroupManager
	reads    int
	attaches int
	stop     error
	before   func()
}

// AttemptProcessIDs observes the persisted intent boundary and refuses to let
// this ordinary test reach fork, namespace acquisition or cgroup mutation.
func (boundary *quotaInitCgroupBoundary) AttemptProcessIDs(ctx context.Context, _ domain.SandboxID, _ domain.AttemptID) ([]int, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	boundary.reads++
	if boundary.before != nil {
		boundary.before()
	}
	return nil, boundary.stop
}

// AttachProcess retains fake strong-identity verification while stopping ready
// journal recovery before authenticated control; no process is moved or signaled.
func (boundary *quotaInitCgroupBoundary) AttachProcess(ctx context.Context, _ domain.SandboxID, _ domain.AttemptID, process cgroupv2.ProcessReference) error {
	if _, err := process.VerifiedPID(ctx); err != nil {
		return err
	}
	boundary.attaches++
	return boundary.stop
}

// quotaInitLaunchFixture creates real private gate/stream artifacts and valid
// synthetic namespace references; the launcher has no system syscall adapters.
func quotaInitLaunchFixture(t *testing.T, profile string) (keeperLauncherFixture, InitLaunch, *quotaInitCgroupBoundary) {
	t.Helper()
	f := newKeeperLauncherFixture(t)
	owner := testOwner(t, "op-quota-init", operation.TargetContainer, "container-quota-init")
	paths, err := deriveArtifactPaths(f.launcher.runtimeRoot, owner)
	if err != nil {
		t.Fatal(err)
	}
	artifacts, err := newArtifactStore(f.launcher.runtimeRoot)
	if err != nil {
		t.Fatal(err)
	}
	r := InitLaunch{Owner: owner, SandboxID: f.request.SandboxID, AttemptID: "attempt-quota-init", Paths: paths,
		Process: domain.ProcessSpec{Argv: []string{"/fake/workload", "argument with space"}}}
	r.Cgroup = fakeCgroupReceipt(t, owner, ownership.KindAttemptCgroup, r.SandboxID, r.AttemptID)
	artifactProvider := &IsolationProvider{runtimeRoot: f.launcher.runtimeRoot, artifacts: artifacts}
	r.Gate, err = artifactProvider.EnsureStartGate(context.Background(), provider.AttemptResourceRequest{Owner: owner, AttemptID: r.AttemptID})
	if err != nil {
		t.Fatal(err)
	}
	r.Streams, err = artifactProvider.EnsureStreams(context.Background(), provider.AttemptResourceRequest{Owner: owner, AttemptID: r.AttemptID})
	if err != nil {
		t.Fatal(err)
	}
	for _, slot := range []struct {
		value *ResourceReference
		kind  ownership.Kind
	}{{&r.SandboxNamespaces.UTS, ownership.KindUTSNamespace}, {&r.SandboxNamespaces.IPC, ownership.KindIPCNamespace}, {&r.SandboxNamespaces.Network, ownership.KindNetworkNamespace}} {
		*slot.value = ResourceReference{Owner: f.request.Owner, Kind: slot.kind, LocalID: localIDFor(slot.kind),
			ReceiptEvidenceSHA256: strings.Repeat("a", 64), LauncherEvidenceSHA256: strings.Repeat("b", 64),
			WrapperEvidenceSHA256: strings.Repeat("c", 64), ProcessEvidence: f.evidence, SandboxID: r.SandboxID, Paths: f.request.Paths}
	}
	r.SandboxNamespaces.UTS.Hostname = string(r.SandboxID)
	r.SandboxNamespaces.UTS.ConfigurationSHA256 = strings.Repeat("d", 64)
	r.SandboxNamespaces.Network.NetworkMode = provider.SandboxNetworkLoopback
	r.SandboxNamespaces.Network.ConfigurationSHA256 = strings.Repeat("e", 64)
	if profile != "legacy" {
		n := outputquota.MinSpoolBytes
		r.OutputSpoolLimitBytes = &n
	}
	if profile == "combined" {
		r.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
		r.RootfsView = &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}
		r.ImageDigest = "sha256:" + strings.Repeat("a", 64)
		sourceOwner := testOwner(t, "op-quota-source", operation.TargetWorkspace, "workspace-quota")
		fingerprint, err := operation.CanonicalRequestFingerprint("quota workspace fixture")
		if err != nil {
			t.Fatal(err)
		}
		r.Workspace = &ownership.WorkspaceAttachmentBinding{WorkspaceID: "workspace-quota", WorkspaceGeneration: 1,
			SandboxID: r.SandboxID, ContainerID: domain.ContainerID(owner.Target.ID), AttemptID: r.AttemptID, Owner: owner,
			Fingerprint: fingerprint, Mode: domain.WorkspaceReadWrite, Target: domain.WorkspaceTarget,
			Source: ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: "workspace-quota", Owner: sourceOwner,
				UID: 65532, GID: 65532, FilesystemType: "ext4", FilesystemUUID: strings.Repeat("a", 32),
				StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 11}, Parent: ownership.WorkspaceDirectoryIdentity{Inode: 12}, Data: ownership.WorkspaceDirectoryIdentity{Inode: 13}}}
	}
	boundary := &quotaInitCgroupBoundary{fakeKeeperCgroupManager: f.manager, stop: errors.New("injected post-intent cgroup observation failure")}
	f.launcher.cgroups = boundary
	return f, r, boundary
}

// readQuotaInitIntent independently loads complete persisted config and journal,
// checking their original owner/Attempt binding without constructing replacement intent.
func readQuotaInitIntent(t *testing.T, r InitLaunch) (shim.RuntimeConfig, launchJournal) {
	t.Helper()
	config, err := shim.LoadRuntimeConfig(r.Paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := shim.RuntimeConfigEvidence(config)
	if err != nil || digest != config.WrapperEvidence {
		t.Fatalf("persisted wrapper hash does not bind complete config: %s %v", digest, err)
	}
	store, err := newLaunchStore(r.Paths, r.Owner)
	if err != nil {
		t.Fatal(err)
	}
	journal, found, err := store.Read()
	if err != nil || !found || journal.Phase != launchPhaseIntent || journal.Owner != r.Owner || journal.AttemptID != r.AttemptID || journal.ConfigEvidenceSHA256 != config.WrapperEvidence || journal.ProcessEvidence != nil {
		t.Fatalf("missing exact pre-fork intent: %+v found=%t error=%v", journal, found, err)
	}
	return config, journal
}

// TestEnsureInitOutputQuotaPersistsBeforeHostEffects exercises actual EnsureInit
// for legacy, quota-only and combined policy instead of only calling the config constructor.
func TestEnsureInitOutputQuotaPersistsBeforeHostEffects(t *testing.T) {
	for _, profile := range []string{"legacy", "quota", "combined"} {
		t.Run(profile, func(t *testing.T) {
			f, r, boundary := quotaInitLaunchFixture(t, profile)
			boundary.before = func() {
				config, _ := readQuotaInitIntent(t, r)
				bootstrap, err := initBootstrapEvidence(r)
				if err != nil || config.BootstrapEvidence != bootstrap || config.Owner != r.Owner || config.AttemptID != r.AttemptID || !reflect.DeepEqual(config.Process, r.Process) {
					t.Fatalf("durable config lost original execution input: %+v %v", config, err)
				}
				if profile == "legacy" {
					raw, err := os.ReadFile(r.Paths.Config)
					if err != nil || config.SchemaVersion != shim.SchemaVersion || bytes.Contains(raw, []byte("output_quota")) || bytes.Contains(raw, []byte("output_spool")) {
						t.Fatalf("legacy intent acquired quota vocabulary: %s %v", raw, err)
					}
				} else {
					policy, err := outputquota.Resolve(*r.OutputSpoolLimitBytes)
					if err != nil {
						t.Fatal(err)
					}
					digest, err := policy.EvidenceDigest()
					if err != nil || config.SchemaVersion != shim.OutputQuotaRuntimeConfigVersion || config.OutputSpoolLimitBytes == nil || *config.OutputSpoolLimitBytes != policy.MaxSpoolBytes || config.EffectiveOutputQuota == nil || *config.EffectiveOutputQuota != policy || config.OutputQuotaSHA256 != digest {
						t.Fatalf("durable intent lost full policy/hash: %+v %v", config, err)
					}
					if profile == "combined" && (!reflect.DeepEqual(config.Workspace, r.Workspace) || !reflect.DeepEqual(config.RootfsView, r.RootfsView) || config.EffectiveSecurity == nil || config.EffectiveRootfsView == nil || config.WorkspaceImageDigest != r.ImageDigest || config.RootfsViewImageDigest != r.ImageDigest) {
						t.Fatalf("quota v5 projected away existing policies: %+v", config)
					}
				}
				if _, err := os.Lstat(r.Paths.Log); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("launcher opened the child-owned spool before launch: %v", err)
				}
			}
			result, err := f.launcher.EnsureInit(context.Background(), r)
			if !errors.Is(err, boundary.stop) || !reflect.DeepEqual(result, LaunchedProcess{}) || boundary.reads != 1 || f.factory.starts != 0 || f.runtime.restoreCalls != 0 || f.runtime.captureCalls != 0 {
				t.Fatalf("did not reach exact injected boundary safely: result=%+v error=%v reads=%d starts=%d", result, err, boundary.reads, f.factory.starts)
			}
		})
	}
}

// TestEnsureInitOutputQuotaRetryPreservesDurableBudget verifies a new launcher
// instance recovers the original ready journal and truncated spool, rejecting quota rebinds before host reads.
func TestEnsureInitOutputQuotaRetryPreservesDurableBudget(t *testing.T) {
	f, r, boundary := quotaInitLaunchFixture(t, "quota")
	if _, err := f.launcher.EnsureInit(context.Background(), r); !errors.Is(err, boundary.stop) {
		t.Fatal("quota did not reach durable launch boundary", err)
	}
	config, intent := readQuotaInitIntent(t, r)
	binding, err := shim.RuntimeOutputQuotaBinding(config)
	if err != nil || binding == nil {
		t.Fatal("durable config has no writer authority", err)
	}
	spool, err := logstore.Open(r.Paths.Log, binding.Identity, logstore.WithOutputQuota(*binding))
	if err != nil {
		t.Fatal(err)
	}
	result, consumeErr := spool.Consume(logstore.StreamStdout, bytes.Repeat([]byte{0, 255}, int(outputquota.MinSpoolBytes)))
	closeErr := spool.Close()
	if consumeErr != nil || closeErr != nil || !result.Truncated {
		t.Fatalf("fixture did not retain a real bounded truncated spool: %+v %v %v", result, consumeErr, closeErr)
	}
	// Model a previously committed init using only synthetic pidfd evidence. Its
	// real journal is ready before retry, so the existing spool has recovery scope.
	f.runtime.evidence = fakeProcessEvidence(r.Owner)
	f.runtime.present = true
	store, err := newLaunchStore(r.Paths, r.Owner)
	if err != nil {
		t.Fatal(err)
	}
	authorized, err := intent.withProcess(launchPhaseAuthorized, f.runtime.evidence)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(intent, authorized); err != nil {
		t.Fatal(err)
	}
	ready, err := authorized.withProcess(launchPhaseReady, f.runtime.evidence)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(authorized, ready); err != nil {
		t.Fatal(err)
	}
	before := make(map[string][]byte)
	identities := make(map[string]os.FileInfo)
	for _, path := range []string{r.Paths.Config, r.Paths.LaunchJournal, r.Paths.Log} {
		before[path], err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		identities[path], err = os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := newLinuxShimLauncher(linuxShimLauncherConfig{runtimeRoot: f.launcher.runtimeRoot, executable: f.executable,
		cgroups: boundary, factory: f.factory, processes: f.runtime, namespaces: fakeKeeperNamespaceRuntime{}, control: f.control, host: f.host})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.EnsureInit(context.Background(), r); !errors.Is(err, boundary.stop) || boundary.reads != 1 || boundary.attaches != 1 || f.runtime.restoreCalls != 1 {
		t.Fatalf("exact ready retry changed intent or skipped strong recovery: %v reads=%d attaches=%d restores=%d", err, boundary.reads, boundary.attaches, f.runtime.restoreCalls)
	}
	increased, removed := r, r
	n := *r.OutputSpoolLimitBytes + 1
	increased.OutputSpoolLimitBytes, removed.OutputSpoolLimitBytes = &n, nil
	for _, changed := range []InitLaunch{increased, removed} {
		if _, err := reopened.EnsureInit(context.Background(), changed); err == nil || errors.Is(err, boundary.stop) {
			t.Fatalf("changed quota reached host boundary: %v", err)
		}
	}
	for path, original := range before {
		after, readErr := os.ReadFile(path)
		identity, statErr := os.Lstat(path)
		if readErr != nil || statErr != nil || !bytes.Equal(after, original) || !os.SameFile(identities[path], identity) {
			t.Fatalf("retry/rebind replaced durable artifact %s: %v %v", path, readErr, statErr)
		}
	}
	if boundary.reads != 1 || boundary.attaches != 1 || f.factory.starts != 0 || f.runtime.restoreCalls != 1 || f.runtime.signalCalls != 0 {
		t.Fatal("retry escaped the non-privileged boundary")
	}
}

// TestEnsureInitOutputQuotaAdmissionHasNoIntent rejects cancellation and invalid
// numeric policy before writing a launch config/journal or consulting cgroup state.
func TestEnsureInitOutputQuotaAdmissionHasNoIntent(t *testing.T) {
	for _, scenario := range []string{"canceled", "invalid-limit"} {
		t.Run(scenario, func(t *testing.T) {
			f, r, boundary := quotaInitLaunchFixture(t, "quota")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario == "canceled" {
				cancel()
			} else {
				*r.OutputSpoolLimitBytes = 0
			}
			if _, err := f.launcher.EnsureInit(ctx, r); err == nil || errors.Is(err, boundary.stop) {
				t.Fatalf("invalid admission reached launch boundary: %v", err)
			}
			for _, path := range []string{r.Paths.Config, r.Paths.LaunchJournal, r.Paths.Log} {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("admission failure created %s: %v", path, err)
				}
			}
			if boundary.reads != 0 || f.factory.starts != 0 {
				t.Fatal("invalid admission consulted the host")
			}
		})
	}
}
