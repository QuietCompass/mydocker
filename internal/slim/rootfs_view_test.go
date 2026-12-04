package slim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/rootfsview"
	"mydocker/internal/shim"
)

// slimRootfsViewFixture constructs complete owner-bound references without
// opening namespaces, creating cgroups, or supplying any process launcher.
func slimRootfsViewFixture(t *testing.T) (*LinuxShimLauncher, RootfsLaunch) {
	t.Helper()
	root := privateSlimRoot(t)
	owner := testOwner(t, "op-slim-view", operation.TargetContainer, "container-slim-view")
	artifacts, err := newArtifactStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := artifacts.ensureOwnerDirectory(owner); err != nil {
		t.Fatal(err)
	}
	paths, err := deriveArtifactPaths(root, owner)
	if err != nil {
		t.Fatal(err)
	}
	process := ResourceReference{
		Owner: owner, Kind: ownership.KindInitProcess, LocalID: localIDFor(ownership.KindInitProcess),
		ReceiptEvidenceSHA256: strings.Repeat("1", 64), LauncherEvidenceSHA256: strings.Repeat("2", 64),
		WrapperEvidenceSHA256: strings.Repeat("3", 64), ProcessEvidence: fakeProcessEvidence(owner),
		SandboxID: "sandbox-slim-view", AttemptID: "attempt-slim-view", Paths: paths,
	}
	pid, mount := process, process
	pid.Kind, pid.LocalID = ownership.KindPIDNamespace, localIDFor(ownership.KindPIDNamespace)
	mount.Kind, mount.LocalID = ownership.KindMountNamespace, localIDFor(ownership.KindMountNamespace)
	pid.LauncherEvidenceSHA256, mount.LauncherEvidenceSHA256 = strings.Repeat("4", 64), strings.Repeat("5", 64)
	view := &domain.AttemptRootfsViewSpec{Profile: rootfsview.ProfilePrivateDevptsV1}
	plan, err := rootfsview.Resolve(view.Profile)
	if err != nil {
		t.Fatal(err)
	}
	dns := []string{"192.0.2.53", "192.0.2.54"}
	configuration, err := shim.RootfsConfigurationDigest(dns, &plan)
	if err != nil {
		t.Fatal(err)
	}
	bundle := ownership.Receipt{
		SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderFilesystem, Kind: ownership.KindBundle,
		LocalID: "bundle", Owner: owner, EvidenceSHA256: strings.Repeat("b", 64),
		Attributes: map[string]string{
			"attempt_id": string(process.AttemptID), "rootfs_source_id": "image-source-slim-view",
			"image_digest": "sha256:" + strings.Repeat("a", 64), "rootfs_view_profile": view.Profile,
		},
	}
	if err := bundle.Validate(); err != nil {
		t.Fatal(err)
	}
	request := RootfsLaunch{
		Owner: owner, AttemptID: process.AttemptID, Process: process, PID: pid, Mount: mount,
		SourceID: provider.OpaqueID(bundle.Attributes["rootfs_source_id"]),
		Source:   isolation.RootfsConfig{AllowedRoot: filepath.Join(root, "sources"), Rootfs: filepath.Join(root, "sources", "overlay")},
		DNS:      dns, RootfsView: view, Bundle: &bundle, ConfigurationSHA256: configuration, Paths: paths,
	}
	return &LinuxShimLauncher{runtimeRoot: root}, request
}

// slimRootfsViewConfig creates a fully validated immutable init config using
// the real security/view binders, without applying either policy to this process.
func slimRootfsViewConfig(t *testing.T, request RootfsLaunch, image string, view *domain.AttemptRootfsViewSpec) shim.RuntimeConfig {
	t.Helper()
	config := shim.RuntimeConfig{
		SchemaVersion: shim.SchemaVersion, Mode: shim.ModeInit, Owner: request.Owner,
		SandboxID: request.Process.SandboxID, ContainerID: domain.ContainerID(request.Owner.Target.ID), AttemptID: request.AttemptID,
		ControlSocket: request.Paths.ControlSocket, TerminalPath: request.Paths.Terminal, LogPath: request.Paths.Log,
		BootstrapEvidence: strings.Repeat("6", 64),
		Process: domain.ProcessSpec{Argv: []string{"/bin/sh", "-c", "exit 0"}, WorkingDirectory: "/",
			Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}},
	}
	config, err := shim.BindRuntimeSecurity(config)
	if err != nil {
		t.Fatal(err)
	}
	config, err = shim.BindRuntimeRootfsView(config, view, image)
	if err != nil {
		t.Fatal(err)
	}
	config, err = prepareLauncherConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// slimRootfsViewCommand completes only synthetic namespace evidence after the
// launch validator; the real action obtains these inodes from retained handles.
func slimRootfsViewCommand(t *testing.T, launcher *LinuxShimLauncher, request RootfsLaunch) shim.RootfsRequest {
	t.Helper()
	command, err := launcher.validateRootfsLaunch(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	command.PIDNamespaceInode, command.MountNamespaceInode = 101, 102
	if err := command.Validate(); err != nil {
		t.Fatal(err)
	}
	return command
}

// TestSlimRootfsViewCommandBindsPlanAndBundle verifies the command carries the
// complete fixed plan and exact bundle evidence, with a stable full JSON digest.
func TestSlimRootfsViewCommandBindsPlanAndBundle(t *testing.T) {
	launcher, request := slimRootfsViewFixture(t)
	command := slimRootfsViewCommand(t, launcher, request)
	want, err := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	if err != nil {
		t.Fatal(err)
	}
	planDigest, err := want.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	if command.SchemaVersion != shim.RootfsViewRequestVersion || !reflect.DeepEqual(command.RootfsView, &want) ||
		command.RootfsViewSHA256 != planDigest || command.BundleEvidenceSHA256 != request.Bundle.EvidenceSHA256 ||
		command.Source != request.Source || command.SourceID != string(request.SourceID) || !reflect.DeepEqual(command.DNS, request.DNS) {
		t.Fatalf("command lost its exact launch input: %+v", command)
	}
	payload, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	var rawFields map[string]any
	if err := json.Unmarshal(payload, &rawFields); err != nil {
		t.Fatal(err)
	}
	canonicalPayload, err := json.Marshal(rawFields)
	if err != nil {
		t.Fatal(err)
	}
	rawDigest := sha256.Sum256(canonicalPayload)
	digest, err := ownership.EvidenceDigest(command.Clone())
	if err != nil || digest != hex.EncodeToString(rawDigest[:]) {
		t.Fatalf("command evidence is not the complete canonical JSON hash: %s, %v", digest, err)
	}
	var decoded shim.RootfsRequest
	if err := json.Unmarshal(payload, &decoded); err != nil || !reflect.DeepEqual(decoded, command) {
		t.Fatalf("command wire round trip changed evidence: %+v, %v", decoded, err)
	}
	changed := command.Clone()
	changed.BundleEvidenceSHA256 = strings.Repeat("c", 64)
	if changedDigest := mustDigest(changed); changedDigest == digest {
		t.Fatal("different bundle evidence reused the same control command identity")
	}
	request.DNS[0] = "192.0.2.99"
	request.RootfsView.Profile = "changed"
	if command.DNS[0] != "192.0.2.53" || command.RootfsView.Profile != want.Profile {
		t.Fatal("validated command aliases caller-owned DNS or view")
	}
}

// TestSlimRootfsViewLaunchRejectsAuthoritySubstitution keeps all unrelated
// references valid while independently removing or rebinding each new authority.
func TestSlimRootfsViewLaunchRejectsAuthoritySubstitution(t *testing.T) {
	tests := map[string]func(*RootfsLaunch){
		"bundle-owner": func(r *RootfsLaunch) {
			r.Bundle.Owner = testOwner(t, "op-other", operation.TargetContainer, "container-other")
		},
		"bundle-source":    func(r *RootfsLaunch) { r.Bundle.Attributes["rootfs_source_id"] = "other-source" },
		"bundle-attempt":   func(r *RootfsLaunch) { r.Bundle.Attributes["attempt_id"] = "attempt-other" },
		"adopted-bundle":   func(r *RootfsLaunch) { r.Bundle.Adopted = true },
		"bundle-provider":  func(r *RootfsLaunch) { r.Bundle.Provider = ownership.ProviderLinux },
		"bundle-profile":   func(r *RootfsLaunch) { r.Bundle.Attributes["rootfs_view_profile"] = "other-profile" },
		"missing-profile":  func(r *RootfsLaunch) { delete(r.Bundle.Attributes, "rootfs_view_profile") },
		"mutable-image":    func(r *RootfsLaunch) { r.Bundle.Attributes["image_digest"] = "image:latest" },
		"missing-image":    func(r *RootfsLaunch) { delete(r.Bundle.Attributes, "image_digest") },
		"missing-bundle":   func(r *RootfsLaunch) { r.Bundle = nil },
		"dropped-view":     func(r *RootfsLaunch) { r.RootfsView = nil },
		"unsupported-view": func(r *RootfsLaunch) { r.RootfsView.Profile = "other-profile" },
		"dns-drift":        func(r *RootfsLaunch) { r.DNS[0] = "192.0.2.99" },
		"wrong-pid-owner": func(r *RootfsLaunch) {
			r.PID.Owner = testOwner(t, "op-other", operation.TargetContainer, "container-other")
		},
		"wrong-mount-process": func(r *RootfsLaunch) { r.Mount.ProcessEvidence.StartTime++ },
		"wrong-attempt":       func(r *RootfsLaunch) { r.AttemptID = "attempt-other" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			launcher, request := slimRootfsViewFixture(t)
			mutate(&request)
			if _, err := launcher.validateRootfsLaunch(context.Background(), request); err == nil {
				t.Fatal("substituted launch authority was accepted")
			}
		})
	}
}

// TestSlimLegacyRootfsLaunchPreservesDNSAndWire proves a nil view uses the
// historical DNS-only hash and never emits new version, plan or bundle fields.
func TestSlimLegacyRootfsLaunchPreservesDNSAndWire(t *testing.T) {
	launcher, request := slimRootfsViewFixture(t)
	request.RootfsView, request.Bundle = nil, nil
	request.ConfigurationSHA256 = mustDigest(struct {
		DNS []string `json:"dns"`
	}{DNS: append([]string(nil), request.DNS...)})
	command := slimRootfsViewCommand(t, launcher, request)
	if command.SchemaVersion != 0 || command.RootfsView != nil || command.RootfsViewSHA256 != "" || command.BundleEvidenceSHA256 != "" || command.ConfigurationSHA256 != request.ConfigurationSHA256 {
		t.Fatalf("legacy command was upgraded: %+v", command)
	}
	payload, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"schema_version", "rootfs_view", "rootfs_view_sha256", "bundle_evidence_sha256"} {
		if _, present := fields[name]; present {
			t.Fatalf("legacy command unexpectedly emits %s", name)
		}
	}
	config := slimRootfsViewConfig(t, request, "", nil)
	if err := validateRuntimeRootfsView(request, command, config); err != nil {
		t.Fatalf("legacy restricted config did not retain its nil view: %v", err)
	}
}

// TestSlimRuntimeRootfsViewRejectsIndividuallyValidCrossImageInputs proves
// independent local validity cannot authorize a bundle from another image.
func TestSlimRuntimeRootfsViewRejectsIndividuallyValidCrossImageInputs(t *testing.T) {
	launcher, request := slimRootfsViewFixture(t)
	command := slimRootfsViewCommand(t, launcher, request)
	image := request.Bundle.Attributes["image_digest"]
	config := slimRootfsViewConfig(t, request, image, request.RootfsView)
	if err := validateRuntimeRootfsView(request, command, config); err != nil {
		t.Fatal(err)
	}
	otherImage := "sha256:" + strings.Repeat("d", 64)
	otherConfig := slimRootfsViewConfig(t, request, otherImage, request.RootfsView)
	if err := otherConfig.Validate(); err != nil {
		t.Fatalf("cross-image fixture is not independently valid: %v", err)
	}
	if err := validateRuntimeRootfsView(request, command, otherConfig); err == nil {
		t.Fatal("individually valid config changed the image selected before init")
	}
	request.Bundle.Attributes["image_digest"] = otherImage
	request.Bundle.EvidenceSHA256 = strings.Repeat("c", 64)
	otherCommand := slimRootfsViewCommand(t, launcher, request)
	if err := validateRuntimeRootfsView(request, otherCommand, config); err == nil {
		t.Fatal("individually valid bundle changed the immutable config image")
	}
	if err := validateRuntimeRootfsView(request, otherCommand, otherConfig); err != nil {
		t.Fatalf("matching second image was incorrectly refused: %v", err)
	}
	wrongEvidence := otherCommand.Clone()
	wrongEvidence.BundleEvidenceSHA256 = strings.Repeat("e", 64)
	if err := wrongEvidence.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := validateRuntimeRootfsView(request, wrongEvidence, otherConfig); err == nil {
		t.Fatal("command used another bundle's valid digest")
	}
	request.RootfsView, request.Bundle = nil, nil
	request.ConfigurationSHA256 = mustDigest(struct {
		DNS []string `json:"dns"`
	}{request.DNS})
	legacyCommand := slimRootfsViewCommand(t, launcher, request)
	if err := validateRuntimeRootfsView(request, legacyCommand, config); err == nil {
		t.Fatal("dropping the complete request view bypassed immutable init intent")
	}
}

// TestSlimLaunchStoreRetainsV3ViewAcrossReopen proves immutable config and
// journal replay reject valid replacement images or a valid downgrade to v2.
func TestSlimLaunchStoreRetainsV3ViewAcrossReopen(t *testing.T) {
	_, request := slimRootfsViewFixture(t)
	config := slimRootfsViewConfig(t, request, request.Bundle.Attributes["image_digest"], request.RootfsView)
	store, err := newLaunchStore(request.Paths, request.Owner)
	if err != nil {
		t.Fatal(err)
	}
	prepared, journal, err := store.EnsureIntent(config)
	if err != nil {
		t.Fatal(err)
	}
	authorized, err := journal.withProcess(launchPhaseAuthorized, request.Process.ProcessEvidence)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(journal, authorized); err != nil {
		t.Fatal(err)
	}
	ready, err := authorized.withProcess(launchPhaseReady, request.Process.ProcessEvidence)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(authorized, ready); err != nil {
		t.Fatal(err)
	}
	journal = ready
	configBytes, err := os.ReadFile(request.Paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	journalBytes, err := os.ReadFile(request.Paths.LaunchJournal)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := shim.LoadRuntimeConfig(request.Paths.Config)
	if err != nil || loaded.SchemaVersion != shim.RootfsViewRuntimeConfigVersion || !reflect.DeepEqual(loaded, prepared) {
		t.Fatalf("v3 config did not survive file decode: %+v, %v", loaded, err)
	}
	reopened, err := newLaunchStore(request.Paths, request.Owner)
	if err != nil {
		t.Fatal(err)
	}
	replayed, replayJournal, err := reopened.EnsureIntent(config)
	if err != nil || !reflect.DeepEqual(replayed, prepared) || !reflect.DeepEqual(replayJournal, journal) {
		t.Fatalf("exact v3 replay changed immutable launch: %+v, %v", replayJournal, err)
	}
	for _, replacement := range []shim.RuntimeConfig{
		slimRootfsViewConfig(t, request, "sha256:"+strings.Repeat("d", 64), request.RootfsView),
		slimRootfsViewConfig(t, request, "", nil),
	} {
		if err := replacement.Validate(); err != nil {
			t.Fatalf("replacement must be independently valid: %v", err)
		}
		if _, _, err := reopened.EnsureIntent(replacement); err == nil {
			t.Fatal("same owner replaced the image or erased its durable view")
		}
	}
	afterConfig, configErr := os.ReadFile(request.Paths.Config)
	afterJournal, journalErr := os.ReadFile(request.Paths.LaunchJournal)
	if configErr != nil || journalErr != nil || !bytes.Equal(configBytes, afterConfig) || !bytes.Equal(journalBytes, afterJournal) {
		t.Fatalf("replay or rejected replacement changed durable bytes: %v, %v", configErr, journalErr)
	}
}

// TestSlimInitBootstrapEvidencePreservesLegacyAndBindsView compares against
// the original four-field structure and verifies independent view/image changes.
func TestSlimInitBootstrapEvidencePreservesLegacyAndBindsView(t *testing.T) {
	_, rootfs := slimRootfsViewFixture(t)
	request := InitLaunch{
		Cgroup:            ownership.Receipt{EvidenceSHA256: strings.Repeat("1", 64)},
		Gate:              ownership.Receipt{EvidenceSHA256: strings.Repeat("2", 64)},
		Streams:           ownership.Receipt{EvidenceSHA256: strings.Repeat("3", 64)},
		SandboxNamespaces: SandboxNamespaceReferences{UTS: rootfs.Process, IPC: rootfs.PID, Network: rootfs.Mount},
	}
	wantLegacy := mustDigest(struct {
		CgroupEvidence string                     `json:"cgroup_evidence_sha256"`
		GateEvidence   string                     `json:"gate_evidence_sha256"`
		StreamEvidence string                     `json:"stream_evidence_sha256"`
		Namespaces     SandboxNamespaceReferences `json:"sandbox_namespaces"`
	}{request.Cgroup.EvidenceSHA256, request.Gate.EvidenceSHA256, request.Streams.EvidenceSHA256, request.SandboxNamespaces})
	legacy, err := initBootstrapEvidence(request)
	if err != nil || legacy != wantLegacy {
		t.Fatalf("nil view changed historical bootstrap identity: %s, %v", legacy, err)
	}
	request.RootfsView = rootfs.RootfsView.Clone()
	request.ImageDigest = rootfs.Bundle.Attributes["image_digest"]
	first, err := initBootstrapEvidence(request)
	if err != nil || first == legacy {
		t.Fatalf("view/image did not change bootstrap evidence: %s, %v", first, err)
	}
	request.ImageDigest = "sha256:" + strings.Repeat("d", 64)
	second, err := initBootstrapEvidence(request)
	if err != nil || second == first {
		t.Fatalf("replacement image reused bootstrap evidence: %s, %v", second, err)
	}
	request.RootfsView = nil
	third, err := initBootstrapEvidence(request)
	if err != nil || third == second {
		t.Fatalf("dropping view reused bootstrap evidence: %s, %v", third, err)
	}
}
