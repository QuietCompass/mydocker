//go:build linux && amd64

package slim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

// TestStorageActorFinalizeRejectsChangedPublicationBeforeEffect exercises the
// real public method's fence and original-publication comparison with no kernel
// capabilities. A rechecksummed retry cannot consume metadata or create a child.
func TestStorageActorFinalizeRejectsChangedPublicationBeforeEffect(t *testing.T) {
	birth, stage, result, _ := storageActorConfigurationFixture(t)
	var config shim.RuntimeConfig
	if err := json.Unmarshal(result.Configuration, &config); err != nil {
		t.Fatal(err)
	}
	spool := domain.ExecutorApplicationSpoolPolicy{Profile: domain.ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("c", 64), EncodedBytes: 4096, MaxCommands: 8, MaxActive: 2, MaxMutations: 16}
	birth.Executor.ApplicationSpool = &spool
	config.Executor = birth.Executor.Clone()
	var err error
	stage.Reference.BirthSHA256, err = birth.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	config.ExecutorBindingSHA256, err = config.Executor.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = shim.RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	result.Configuration, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(result.Configuration)
	result.ConfigurationSHA256 = hex.EncodeToString(sum[:])
	request := providerapi.ExecutorFinalizeRequest{Reference: stage.Reference, Bundle: result.Receipt.Clone(), Configuration: result.Configuration, ConfigurationSHA256: result.ConfigurationSHA256}
	actual, err := storageActorFinalConfig(request, stage.Reference, birth)
	if err != nil || actual.WrapperEvidence != config.WrapperEvidence {
		t.Fatal("valid original final config rejected", err)
	}
	command, err := storageActorRootRequest(birth, actual, request.Bundle, 70, 71)
	if err != nil || command.MountNamespaceInode != 71 || command.PIDNamespaceInode != 70 || command.BundleEvidenceSHA256 != request.Bundle.EvidenceSHA256 || command.Source.Rootfs != storageActorRootfsTarget {
		t.Fatal("root preparation lost original bindings", err)
	}
	if _, err := storageActorRootRequest(birth, actual, request.Bundle, 0, 71); err == nil {
		t.Fatal("accepted missing original PID namespace")
	}
	// A sealed I/O wrapper passes its underlying view to the same preparer.
	ioCommand, err := shim.BindRootfsIO(command, strings.Repeat("a", 64))
	if err != nil || !sameActorViewRequest(command, ioCommand) || !sameActorViewRequest(ioCommand, ioCommand) {
		t.Fatal("original I/O view lost its request binding", err)
	}
	replaced := command.Clone()
	replaced.PIDNamespaceInode++
	if sameActorViewRequest(replaced, ioCommand) {
		t.Fatal("I/O wrapper admitted a replacement namespace")
	}
	empty := &storageActorFinalRuntime{request: ioCommand}
	if err := empty.RequireIOEvidence(); err == nil {
		t.Fatal("I/O wrapper accepted a missing DNS owner")
	}
	attempt := &storageActorAttempt{birth: birth, reference: stage.Reference, bundleResult: result}
	changed := request
	changed.Bundle = request.Bundle.Clone()
	changed.Bundle.Attributes["image_digest"] = "other"
	if _, err := attempt.finalize(context.Background(), nil, changed); err == nil || !strings.Contains(err.Error(), "own original publication") {
		t.Fatalf("changed independent receipt: %v", err)
	}
	attempt.cancelFence = &providerapi.ExecutorCancelRequest{}
	if _, err := attempt.finalize(context.Background(), nil, request); err == nil || !strings.Contains(err.Error(), "fenced") {
		t.Fatalf("late finalize after cancellation: %v", err)
	}
	if attempt.rootMetadataStarted || attempt.unknown != nil || attempt.finalReceipt.EvidenceSHA256 != "" {
		t.Fatal("invalid request consumed a finalization effect")
	}
}

// TestStorageActorDNSRowsRequiresOriginalSingleBind checks the fixed flags,
// parent, source device and unchanged preexisting graph without mounting files.
func TestStorageActorDNSRowsRequiresOriginalSingleBind(t *testing.T) {
	baseline := "11 9 0:5 / / rw - overlay overlay rw\n"
	before, err := parseStorageActorPivotRows([]byte(baseline))
	if err != nil {
		t.Fatal(err)
	}
	dir := ownership.IOObjectIdentity{Device: unix.Mkdev(8, 1), Inode: 3, MountID: 20, UniqueMountID: 200, Mode: unix.S_IFDIR | 0700}
	source := dir
	source.Inode = 4
	source.Mode = unix.S_IFREG | 0600
	target := source
	target.MountID = 25
	target.UniqueMountID = 205
	dns := ownership.IODNSOrigin{RuntimeDirectory: dir, Source: source, Target: target, Generation: 1}
	root := quotaPinIdentity{MountID: 11}
	raw := baseline + "25 11 8:1 /owner/file /etc/resolv.conf ro,nosuid,nodev,noexec - ext4 /dev/vda1 rw\n"
	if err := verifyStorageActorDNSRows([]byte(raw), before, root, dns); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []string{strings.Replace(raw, "25 11", "25 9", 1), strings.Replace(raw, "8:1", "8:2", 1), strings.Replace(raw, "noexec", "exec", 1), strings.Replace(raw, "resolv.conf", "hosts", 1), strings.Replace(raw, "/ / rw", "/ / ro", 1), raw + "30 11 0:7 / /extra rw - tmpfs tmpfs rw\n"} {
		if err := verifyStorageActorDNSRows([]byte(changed), before, root, dns); err == nil {
			t.Fatal("accepted changed DNS mount graph", changed)
		}
	}
}

// TestStorageActorCleanupReceiptsBindBuilderAndAdoption checks the
// independent Builder checksum survives adoption, while altered attributes,
// another owner or an acquired-but-unpublished stage grants no inverse.
func TestStorageActorCleanupReceiptsBindBuilderAndAdoption(t *testing.T) {
	birth, stage, published, _ := storageActorConfigurationFixture(t)
	a := storageActorAttempt{birth: birth, reference: stage.Reference, bundleResult: published}
	if err := a.originalCleanupReceipt(published.Receipt); err != nil {
		t.Fatal(err)
	}
	adopted, err := published.Receipt.Adopt()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.originalCleanupReceipt(adopted); err != nil {
		t.Fatal(err)
	}
	for _, claim := range []ownership.Receipt{published.Receipt, adopted} {
		changed := claim.Clone()
		changed.Attributes["chain_id"] = "other"
		if err := a.originalCleanupReceipt(changed); err == nil {
			t.Fatal("accepted replaced Builder attributes")
		}
	}
	if err := a.checkAcquiredReceipt(published.Receipt); err != nil {
		t.Fatal("original Builder was not cancellable", err)
	}
	if err := a.originalCleanupReceipt(ownership.Receipt{Kind: ownership.KindSnapshot}); err == nil {
		t.Fatal("accepted missing original snapshot source")
	}
}

// TestStorageActorWorkspaceRootCommand binds the original lease and Bundle in
// both Workspace-only and Workspace-plus-I/O wrapper commands.
func TestStorageActorWorkspaceRootCommand(t *testing.T) {
	birth, _, result, _ := storageActorConfigurationFixture(t)
	_, launch, _, _ := workspaceSlimFixture(t)
	var config shim.RuntimeConfig
	if err := json.Unmarshal(result.Configuration, &config); err != nil {
		t.Fatal(err)
	}
	lease := launch.Workspace.Clone()
	lease.Owner, lease.AttemptID = birth.Owner, birth.AttemptID
	lease.ContainerID, lease.SandboxID = domain.ContainerID(birth.Owner.Target.ID), birth.SandboxID
	lease.Fingerprint = birth.CreateBinding.RequestFingerprint
	config.Workspace = lease
	digest, err := lease.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	result.Receipt.Attributes["workspace_binding_sha256"] = digest
	base, err := storageActorRootRequest(birth, config, result.Receipt, 70, 71)
	if err != nil || base.SchemaVersion != shim.WorkspaceRootfsRequestVersion || !reflect.DeepEqual(base.Workspace, lease) || base.WorkspaceBindingSHA256 != digest {
		t.Fatal("Workspace root command lost its original binding", base, err)
	}
	config.IOPolicySHA256 = strings.Repeat("4", 64)
	io, err := storageActorRootRequest(birth, config, result.Receipt, 70, 71)
	if err != nil || io.SchemaVersion != shim.IORootfsRequestVersion || !sameActorViewRequest(base, io) {
		t.Fatal("I/O failed to reproduce the bound Workspace base command", err)
	}
	result.Receipt.Attributes["workspace_binding_sha256"] = strings.Repeat("f", 64)
	if _, err := storageActorRootRequest(birth, config, result.Receipt, 70, 71); err == nil {
		t.Fatal("root command used a foreign Bundle Workspace digest")
	}
}
