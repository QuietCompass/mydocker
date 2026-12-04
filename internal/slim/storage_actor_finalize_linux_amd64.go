//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/security"
	"mydocker/internal/shim"
	"mydocker/internal/snapshot"
	"mydocker/internal/strictjson"
)

// storageActorFinalizePlan is sent once through the retained newborn pipe. Its
// fields describe what must match original descriptors and cannot reopen them.
type storageActorFinalizePlan struct {
	Request    providerapi.ExecutorFinalizeRequest `json:"request"`
	Metadata   snapshot.QuotaNamespaceActorRootfs  `json:"metadata"`
	Exposure   snapshot.QuotaNamespaceExposure     `json:"exposure"`
	Completion snapshot.QuotaNamespaceCompletion   `json:"completion"`
	Originals  shim.ExecutorLaunchOriginals        `json:"launch_originals"`
	Artifacts  [2]quotaPinIdentity                 `json:"artifacts"`
}

// storageActorFinalObservation binds a real wrapper preparation to the same
// private pipe and final config. The host validates the complete ACK independently.
type storageActorFinalObservation struct {
	ConfigurationSHA256 string                 `json:"configuration_sha256"`
	Rootfs              shim.RootfsPreparation `json:"rootfs"`
	DNS                 ownership.IODNSOrigin  `json:"dns"`
}

// storageActorFinalConfig checks the canonical bytes and birth-bound domain
// fields before either process can change a filesystem or policy namespace.
func storageActorFinalConfig(request providerapi.ExecutorFinalizeRequest, reference providerapi.ExecutorActorReference, birth providerapi.ExecutorNewbornRequest) (config shim.RuntimeConfig, err error) {
	if request.Reference != reference {
		return config, errors.New("actor finalization reference differs")
	}
	if err = request.ValidateFor(reference.Incarnation, birth); err != nil {
		return config, err
	}
	if err = strictjson.Decode(request.Configuration, &config); err != nil {
		return config, err
	}
	raw, err := json.Marshal(config)
	if err != nil || !bytes.Equal(raw, request.Configuration) {
		return config, errors.Join(errors.New("actor final configuration bytes differ"), err)
	}
	if err = config.Validate(); err != nil {
		return config, err
	}
	digest, err := shim.RuntimeConfigEvidence(config)
	if err != nil || config.WrapperEvidence != digest || config.SchemaVersion != shim.ExecutorRuntimeConfigVersion || config.Mode != shim.ModeInit {
		return config, errors.Join(errors.New("actor final configuration lacks its canonical Executor init binding"), err)
	}
	if config.Owner != birth.Owner || config.SandboxID != birth.SandboxID || config.AttemptID != birth.AttemptID || string(config.ContainerID) != birth.Owner.Target.ID {
		return config, errors.New("actor final configuration differs from original Attempt")
	}
	if !reflect.DeepEqual(config.Process, birth.Process) || !reflect.DeepEqual(config.Executor, &birth.Executor) || config.Executor.ApplicationSpool == nil ||
		!reflect.DeepEqual(config.Storage, &birth.Storage) || !reflect.DeepEqual(config.RootfsView, birth.RootfsView) || config.RootfsViewImageDigest != birth.ImageDigest ||
		config.EffectiveRootfsView == nil || !reflect.DeepEqual(config.OutputSpoolLimitBytes, birth.OutputSpoolLimitBytes) ||
		!reflect.DeepEqual(config.WallTimeLimitMilliseconds, birth.WallTimeLimitMilliseconds) || !reflect.DeepEqual(config.IO, birth.IO) {
		return config, errors.New("actor final configuration differs from original newborn policy")
	}
	if (birth.WorkspaceIntent == nil) != (config.Workspace == nil) {
		return config, errors.New("Workspace finalization differs from birth")
	}
	if config.Workspace != nil {
		b := config.Workspace
		if b.Source.SchemaVersion != 2 || b.WorkspaceID != birth.WorkspaceIntent.WorkspaceID || b.Mode != birth.WorkspaceIntent.Mode || b.Fingerprint != birth.CreateBinding.RequestFingerprint || b.ValidateFor(birth.Owner, birth.SandboxID, birth.AttemptID, birth.ImageDigest, birth.Process) != nil {
			return config, errors.New("Workspace finalization changed the original lease")
		}
		if err := providerapi.ValidateWorkspaceBundleBinding(b, request.Bundle); err != nil {
			return config, err
		}
	}
	return config, nil
}

// storageActorRootRequest derives the wrapper command from original birth DNS,
// actual namespace IDs and the independent Bundle, never from a lookup path.
func storageActorRootRequest(birth providerapi.ExecutorNewbornRequest, config shim.RuntimeConfig, bundle ownership.Receipt, pid, mnt uint64) (shim.RootfsRequest, error) {
	if config.EffectiveRootfsView == nil || bundle.Attributes["rootfs_source_id"] != "m4b-"+birth.Owner.Token || birth.RootfsView == nil || bundle.Attributes["rootfs_view_profile"] != birth.RootfsView.Profile {
		return shim.RootfsRequest{}, errors.New("actor rootfs lacks original Bundle view")
	}
	plan := config.EffectiveRootfsView.Clone()
	if err := providerapi.ValidateWorkspaceBundleBinding(config.Workspace, bundle); err != nil {
		return shim.RootfsRequest{}, err
	}
	digest, err := shim.RootfsConfigurationDigestWithWorkspace(birth.DNS, &plan, config.Workspace)
	if err != nil {
		return shim.RootfsRequest{}, err
	}
	request := shim.RootfsRequest{SchemaVersion: shim.RootfsViewRequestVersion, SourceID: bundle.Attributes["rootfs_source_id"], Source: isolation.RootfsConfig{AllowedRoot: storageActorViewParent, Rootfs: storageActorRootfsTarget}, DNS: append([]string(nil), birth.DNS...), PIDNamespaceInode: pid, MountNamespaceInode: mnt, ConfigurationSHA256: digest, RootfsView: &plan, RootfsViewSHA256: config.RootfsViewSHA256, BundleEvidenceSHA256: bundle.EvidenceSHA256}
	if config.Workspace != nil {
		request.SchemaVersion = shim.WorkspaceRootfsRequestVersion
		request.Workspace = config.Workspace.Clone()
		request.WorkspaceBindingSHA256 = bundle.Attributes["workspace_binding_sha256"]
	}
	return shim.BindRootfsIO(request, config.IOPolicySHA256)
}

// finalize verifies the original publication, vetoes a cancellation fence and
// serializes the real metadata, policy and PID1 preparation. Any failure after
// the before-effect journal is sticky. Exact replay rechecks the published inode
// and bytes before returning the first receipt.
func (attempt *storageActorAttempt) finalize(ctx context.Context, server *storageActorServer, request providerapi.ExecutorFinalizeRequest) (_ ownership.Receipt, resultErr error) {
	if attempt == nil || ctx == nil || ctx.Err() != nil {
		return ownership.Receipt{}, errors.New("actor finalization unavailable")
	}
	attempt.mu.Lock()
	defer attempt.mu.Unlock()
	if attempt.unknown != nil || attempt.cancelFence != nil || attempt.retirement != nil {
		return ownership.Receipt{}, errors.Join(errors.New("actor finalization fenced or unknown"), attempt.unknown)
	}
	config, err := storageActorFinalConfig(request, attempt.reference, attempt.birth)
	if err != nil {
		return ownership.Receipt{}, err
	}
	published := attempt.bundleResult
	if !reflect.DeepEqual(request.Bundle, published.Receipt) || request.ConfigurationSHA256 != published.ConfigurationSHA256 || !bytes.Equal(request.Configuration, published.Configuration) || len(published.Bundle) == 0 {
		return ownership.Receipt{}, errors.New("actor finalization differs from its own original publication")
	}
	if attempt.finalReceipt.EvidenceSHA256 != "" {
		if err := attempt.verifyFinalConfiguration(); err != nil {
			attempt.unknown = err
			return ownership.Receipt{}, err
		}
		return attempt.finalReceipt.Clone(), nil
	}
	if server == nil || server.compiler == nil || server.snapshotter == nil || attempt.child == nil || attempt.apparmor == nil || attempt.journal == nil || attempt.artifacts == nil || attempt.applicationSpool == nil {
		return ownership.Receipt{}, errors.New("actor finalization lacks retained originals")
	}
	if config.Workspace != nil {
		if attempt.workspacePin == nil || attempt.workspaceData == nil || attempt.workspacePin.Plan.Binding != *config.Workspace || attempt.workspacePinReceipt == nil {
			return ownership.Receipt{}, errors.New("Workspace finalization lacks original retained pin or quota holder")
		}
		observed, err := withWorkspaceActorData(ctx, server, attempt, attempt.workspacePin.Plan, func(scoped context.Context) (providerapi.WorkspaceKernelObservation, error) {
			return server.workspaceAttachments.InspectPin(scoped, *attempt.workspacePin)
		})
		if err != nil || observed.Presence != providerapi.PresencePresent || observed.Receipt == nil || !providerapi.SameWorkspaceKernelReceipt(*observed.Receipt, *attempt.workspacePinReceipt) {
			return ownership.Receipt{}, errors.Join(errors.New("Workspace finalization lost original pin"), err)
		}
	}
	store, compiler := server.snapshotter, server.compiler
	if err := attempt.artifacts.verify(); err != nil {
		return ownership.Receipt{}, err
	}
	if err := attempt.verifyGatedNewborn(ctx); err != nil {
		return ownership.Receipt{}, err
	}
	var birthObservation storageActorNewbornObservation
	if err := strictjson.Decode(attempt.child.ready.Payload, &birthObservation); err != nil {
		return ownership.Receipt{}, err
	}
	rootRequest, err := storageActorRootRequest(attempt.birth, config, request.Bundle, birthObservation.Namespaces["pid"], birthObservation.Namespaces["mnt"])
	if err != nil {
		return ownership.Receipt{}, err
	}
	policy, err := security.ResolveExecutorAppArmorExternal(config.WrapperEvidence, config.Executor.UID, config.Executor.GID)
	if err != nil {
		return ownership.Receipt{}, err
	}
	defer func() {
		if resultErr != nil {
			attempt.unknown = errors.Join(attempt.unknown, resultErr)
			attempt.apparmor.Taint(resultErr)
			attempt.applicationSpool.Taint(resultErr)
		}
	}()
	if err := attempt.journal.append(ctx, &attempt.reference, "finalize-before", request); err != nil {
		return ownership.Receipt{}, err
	}
	step := "prepare-rootfs-metadata"
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, attempt.journal.append(context.Background(), &attempt.reference, "finalize-unknown", storageActorStageIncident(step, resultErr)))
		}
	}()
	if err := attempt.prepareRootMetadata(ctx, store); err != nil {
		return ownership.Receipt{}, err
	}
	step = "load-apparmor"
	loaded, err := attempt.apparmor.Load(ctx, compiler, policy)
	if err != nil {
		return ownership.Receipt{}, err
	}
	step = "read-loaded-apparmor"
	compiled, err := attempt.apparmor.CompiledBytes()
	if err != nil {
		return ownership.Receipt{}, err
	}
	originals := shim.ExecutorLaunchOriginals{Version: 1, RuntimeConfigSHA256: config.WrapperEvidence, ExecutorBindingSHA256: config.ExecutorBindingSHA256, AppArmor: loaded, AppArmorCompiled: compiled, StaticShimSHA256: attempt.journal.origin.StaticShimSHA256}
	step = "verify-launch-originals"
	if err := originals.ValidateFor(config); err != nil {
		return ownership.Receipt{}, err
	}
	plan := storageActorFinalizePlan{request, *attempt.rootMetadata, *attempt.rootExposure, attempt.rootCompletion, originals, attempt.artifacts.identities}
	step = "verify-loaded-gated-pid1"
	if err := attempt.verifyGatedNewborn(ctx); err != nil {
		return ownership.Receipt{}, err
	}
	child := attempt.child
	child.mu.Lock()
	defer child.mu.Unlock()
	step = "exchange-finalize"
	frame, err := child.exchangeLocked(ctx, "finalize", "finalized", plan)
	if err != nil {
		return ownership.Receipt{}, err
	}
	step = "decode-finalized"
	var ack storageActorFinalObservation
	if err := strictjson.Decode(frame.Payload, &ack); err != nil {
		return ownership.Receipt{}, err
	}
	step = "authenticate-finalized"
	if err := storageActorReplyMatches(frame, child.binding, 1, "finalized", ack); err != nil {
		return ownership.Receipt{}, err
	}
	step = "verify-finalized-configuration"
	parentID := attempt.artifacts.ownerID
	expectedParent := ownership.IOObjectIdentity{Device: parentID.Device, Inode: parentID.Inode, MountID: parentID.MountID, UniqueMountID: parentID.UniqueMountID, UID: parentID.UID, GID: parentID.GID, Mode: parentID.Mode}
	if ack.ConfigurationSHA256 != request.ConfigurationSHA256 || ack.DNS.Validate() != nil || ack.DNS.RuntimeDirectory != expectedParent {
		return ownership.Receipt{}, errors.New("actor finalization ACK differs from original configuration or DNS owner")
	}
	if config.IO != nil && (ack.Rootfs.IODNS == nil || *ack.Rootfs.IODNS != ack.DNS) {
		return ownership.Receipt{}, errors.New("actor I/O rootfs ACK differs from its original DNS")
	}
	step = "verify-finalized-rootfs"
	if err := ack.Rootfs.ValidateFor(rootRequest); err != nil {
		return ownership.Receipt{}, err
	}
	step = "verify-runtime-inputs"
	if err := attempt.inputs.verify(ctx, child.anchor.Identity().PID); err != nil {
		return ownership.Receipt{}, err
	}
	step = "verify-loaded-namespace"
	if err := attempt.apparmor.Verify(); err != nil {
		return ownership.Receipt{}, err
	}
	step = "observe-finalized-pid1"
	if _, ended, err := child.anchor.ObserveExit(ctx); err != nil || ended {
		return ownership.Receipt{}, errors.Join(errors.New("actor PID1 ended during finalization"), err)
	}
	step = "construct-rootfs-receipt"
	receipt, err := newStorageActorReceipt(attempt.reference, ownership.ProviderLinux, ownership.KindRootfsMount, "namespace-executor-v1", map[string]string{"wrapper_evidence_sha256": config.WrapperEvidence, "rootfs_evidence_sha256": ack.Rootfs.EvidenceSHA256, "bundle_evidence_sha256": request.Bundle.EvidenceSHA256, "rootfs_source_id": rootRequest.SourceID, "configuration_sha256": request.ConfigurationSHA256, "rootfs_view_profile": attempt.birth.RootfsView.Profile}, ack)
	if err != nil {
		return ownership.Receipt{}, err
	}
	step = "publish-owner-configuration"
	if err := attempt.artifacts.publishConfiguration(published.Configuration, receipt.Attributes["configuration_sha256"], attempt.journal.ops); err != nil {
		return ownership.Receipt{}, err
	}
	step = "journal-finalize-ready"
	if err := attempt.journal.append(ctx, &attempt.reference, "finalize-ready", struct {
		Observation storageActorFinalObservation `json:"observation"`
		Receipt     ownership.Receipt            `json:"receipt"`
	}{ack, receipt}); err != nil {
		return ownership.Receipt{}, err
	}
	child.finalized = true
	attempt.finalObservation = ack
	attempt.finalReceipt = receipt
	return receipt.Clone(), nil
}
