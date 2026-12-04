//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/iobinding"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

// admitActorIOLocked binds the server-side transaction to the original claim,
// retaining the quota source owner lock until readback and every close finish.
// The caller holds a.mu through the daemon's durable checkpoint callback.
func (a *storageActorAttempt) admitActorIOLocked(ctx context.Context, s *storageActorServer, q providerapi.IOAdmissionRequest, persist func(ownership.IOIntent) error) (result ownership.Receipt, resultErr error) {
	if err := q.Validate(); err != nil {
		return result, err
	}
	if a == nil || s == nil || s.snapshotter == nil || s.cgroups == nil || q.Executor == nil || q.Executor.Reference != a.reference || !reflect.DeepEqual(q.Executor.Binding, a.birth.Executor) || a.reference.ValidateFor(s.journal.origin.Incarnation, a.birth) != nil || (q.Workspace == nil) != (a.birth.WorkspaceIntent == nil) || a.birth.IO == nil || q.Policy != *a.birth.IO || a.unknown != nil || a.retirement != nil || a.cancelFence != nil || a.child == nil || !a.child.finalized || a.process == nil || a.inputs == nil || a.artifacts == nil || a.applicationSpool == nil || a.source == nil || a.rootMetadata == nil || a.rootExposure == nil || a.finalObservation.Rootfs.IODNS == nil || a.namespaceHandles[ownership.KindMountNamespace] == nil {
		return result, errors.New("actor I/O requires original finalized quota and PID1 owners")
	}
	for _, r := range []ownership.Receipt{q.Executor.Pin, q.Executor.Bundle, q.Init, q.Rootfs, q.MountNamespace, q.Storage.Snapshot, q.Storage.Overlay} {
		if err := a.originalCleanupReceipt(r); err != nil {
			return result, err
		}
	}
	if !reflect.DeepEqual(storageActorOriginalProjection(q.Cgroup), a.birth.Cgroup) || !reflect.DeepEqual(a.ioIntent, q.Existing) || (q.Existing == nil && persist == nil) {
		return result, errors.New("actor I/O pre-effect state or original cgroup differs")
	}
	if q.Existing != nil {
		if err := providerapi.ValidateIOAdmissionReceipt(a.ioReceipt, *q.Existing); err != nil {
			return result, errors.Join(errors.New("actor lost original completed I/O admission or close"), err)
		}
	}
	select {
	case <-a.source.done:
	default:
		return result, errors.New("actor I/O quota creator is not settled")
	}
	if a.source.failure != nil || a.rootMetadata.ValidateFor(*a.rootExposure, a.rootCompletion, a.reservation) != nil {
		return result, errors.New("actor I/O quota completion missing")
	}
	resultErr = s.snapshotter.WithActorIOSources(ctx, a.source.checkpoint, *a.rootMetadata, func(files [3]*os.File) error {
		var err error
		if q.Workspace == nil {
			result, err = a.withActorIODevices(ctx, s, q, files, nil, persist)
			return err
		}
		if s.workspaceSources == nil || s.workspaceAttachments == nil || a.workspaceMount == nil || !reflect.DeepEqual(*q.Workspace, *a.workspaceMount) || a.workspaceData == nil || a.workspacePinAbsent != nil || a.workspaceSeal == nil || a.workspaceMountReceipt == nil || a.workspacePin == nil || a.finalObservation.Rootfs.Workspace == nil {
			return errors.New("I/O Workspace lacks its attached original")
		}
		result, err = withWorkspaceActorData(ctx, s, a, q.Workspace.Pin.Plan, func(scoped context.Context) (ownership.Receipt, error) {
			borrow, err := workspaceActorScope(scoped, q.Workspace.Pin.Plan)
			if err != nil {
				return ownership.Receipt{}, err
			}
			return a.withActorIODevices(scoped, s, q, files, borrow.data, persist)
		})
		return err
	})
	if resultErr != nil {
		return ownership.Receipt{}, resultErr
	}
	if q.Existing == nil {
		if err := a.journal.append(ctx, &a.reference, "io-admission-verified", result); err != nil {
			return ownership.Receipt{}, err
		}
		a.ioReceipt = result.Clone()
	} else if !reflect.DeepEqual(result, a.ioReceipt) {
		return ownership.Receipt{}, errors.New("actor I/O readback differs from original completed admission")
	}
	return result, nil
}

// withActorIODevices pins both projected source FDs, the actual static file's
// same-mount parent and the immutable disk inventory across each effect.
func (a *storageActorAttempt) withActorIODevices(ctx context.Context, s *storageActorServer, q providerapi.IOAdmissionRequest, files [3]*os.File, workspaceData *os.File, persist func(ownership.IOIntent) error) (result ownership.Receipt, resultErr error) {
	path := filepath.Dir(s.config.StaticShimPath)
	parent, err := openQuotaPinRoot(path)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	static, err := readQuotaPinIdentity(s.staticShim)
	if err != nil {
		return result, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(s.staticShim.Fd()), &st); err != nil {
		return result, err
	}
	parentID, err := readQuotaPinIdentity(parent)
	if err != nil || parentID.Device != static.Device || parentID.MountID != static.MountID || parentID.UniqueMountID != static.UniqueMountID || static.Magic != unix.EXT4_SUPER_MAGIC {
		return result, errors.Join(errors.New("static executable requires its actual ext4 directory mount"), err)
	}
	spool := a.applicationSpool
	spool.mu.Lock()
	defer spool.mu.Unlock()
	verifyHost := func(ctx context.Context) error {
		if !spool.borrowed || spool.unknown != nil {
			return errors.New("original PID1 spool unavailable")
		}
		if err := a.namespaceHandles[ownership.KindMountNamespace].Verify(ctx); err != nil {
			return err
		}
		if _, err := a.inspectPin(ctx, false); err != nil {
			return err
		}
		if workspaceData != nil {
			if err := a.verifyWorkspaceProjection(ctx, s); err != nil {
				return err
			}
		}
		return errors.Join(verifyActorIOStatic(s.config.StaticShimPath, parentID, static, st), spool.verifyLocked(), a.verifyActionOriginals(ctx))
	}
	if err := verifyHost(ctx); err != nil {
		return result, err
	}
	sources := []iobinding.Source{{ID: "lower", File: files[0]}, {ID: "upper", File: files[1]}, {ID: "work", File: files[2]}, {ID: "runtime", File: a.artifacts.owner}, {ID: "spool", File: spool.leaf}, {ID: "executor", File: parent}}
	if workspaceData != nil {
		sources = append(sources, iobinding.Source{ID: "workspace", File: workspaceData})
	}
	devices, err := iobinding.Capture(ctx, sources)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, devices.Close()) }()
	evidence, err := a.process.Evidence()
	if err != nil || devices.Inventory().BootID != evidence.BootID || evidence.BootID != s.journal.origin.BootID {
		return result, errors.Join(errors.New("I/O device epoch differs from PID1"), err)
	}
	view, err := a.currentIOView(ctx, s, static)
	if err != nil {
		return result, err
	}
	verifyGraph := func(ctx context.Context) error {
		if err := verifyHost(ctx); err != nil {
			return err
		}
		after, err := a.currentIOView(ctx, s, static)
		if err != nil || after != view {
			return errors.Join(errors.New("original PID1 I/O mount graph changed"), err)
		}
		return devices.Verify(ctx)
	}
	var expected *shim.IOSeal
	if q.Existing != nil {
		seal, err := actorIOSeal(*q.Existing)
		if err != nil {
			return result, err
		}
		expected = &seal
	}
	policyHash, err := q.Policy.EvidenceDigest()
	if err != nil {
		return result, err
	}
	verifyGate := func(ctx context.Context) error {
		obs, err := a.inspectForRetirement(ctx)
		if err != nil {
			return err
		}
		if obs.Rootfs == nil || obs.Rootfs.IODNS == nil || *obs.Rootfs.IODNS != view.DNS || obs.IOPolicySHA256 != policyHash || !reflect.DeepEqual(obs.IOSeal, expected) || (expected == nil && obs.State != shim.StatePrepared) {
			return errors.New("actor original I/O gate or seal differs")
		}
		return a.verifyActionOriginals(ctx)
	}
	var controls *cgroupv2.GatedIO
	if q.Existing == nil {
		controls, err = s.cgroups.OpenGatedIO(ctx, q.SandboxID, q.AttemptID, a.process, verifyGate)
	} else {
		controls, err = s.cgroups.OpenBoundIO(ctx, q.SandboxID, q.AttemptID, a.process, verifyGate)
	}
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, controls.Close()) }()
	group := a.inputs.groupID
	if ioOriginalCgroup(ioOwnershipObject(actorIOObject(group))) != controls.Identity() {
		return result, errors.New("opened I/O controls differ from birth cgroup")
	}
	plan, err := devices.Plan(ctx, ioKernelLimits(q.Policy))
	if err != nil {
		return result, err
	}
	ns := a.rootExposure.Owner.Namespace
	root := actorIOObject(view.Root)
	intent := ioIntentEvidence(q, a.finalObservation.Rootfs, controls.Identity(), ownership.WorkspaceNamespaceIdentity{Device: ns.Device, Inode: ns.Inode}, actorIOObject(storageActorSnapshotIdentity(a.rootMetadata.Root)), root, []byte(view.MountInfo), devices.Inventory())
	intent.SchemaVersion = 3
	binding := ownership.IOActorBinding{Incarnation: a.reference.Incarnation, BirthSHA256: a.reference.BirthSHA256, RootMetadataSHA256: a.rootMetadata.Checksum, RuntimeUUID: view.RuntimeUUID, RuntimeGeneration: view.RuntimeGeneration}
	binding.PinSHA256, _ = ownership.OriginalReceiptDigest(q.Executor.Pin)
	binding.BundleSHA256, _ = ownership.OriginalReceiptDigest(q.Executor.Bundle)
	binding.SnapshotSHA256, _ = ownership.OriginalReceiptDigest(q.Storage.Snapshot)
	binding.OverlaySHA256, _ = ownership.OriginalReceiptDigest(q.Storage.Overlay)
	binding.ProjectionSHA256, err = storageActorRecoveryHash(view)
	if err != nil {
		return result, err
	}
	binding.SourceCheckpointSHA256, err = a.source.checkpoint.EvidenceChecksum()
	if err != nil {
		return result, err
	}
	intent.Actor = &binding
	if err := validateActorIOProposal(q, intent); err != nil {
		return result, err
	}
	seal, err := actorIOSeal(intent)
	if err != nil {
		return result, err
	}
	if err := verifyGraph(ctx); err != nil {
		return result, err
	}
	if q.Existing == nil {
		// Preserve the immutable offer even if the daemon commits and loses its ACK.
		copy := intent.Clone()
		a.ioIntent = &copy
		saved := q
		saved.Existing = &copy
		a.ioRequest = &saved
		if err := persist(copy.Clone()); err != nil {
			return result, err
		}
		if err := a.journal.append(ctx, &a.reference, "io-intent-committed", copy); err != nil {
			return result, err
		}
		if err := verifyGraph(ctx); err != nil {
			return result, err
		}
		if err := controls.ApplyOnce(ctx, plan); err != nil {
			return result, err
		}
		if err := verifyGraph(ctx); err != nil {
			return result, err
		}
		req := shim.ControlRequest{SchemaVersion: shim.IOControlSchemaVersion, Owner: q.Owner, RequestID: "io-" + seal.BindingSHA256, Action: shim.ActionSealIO, IOSeal: &seal}
		frame, err := a.child.exchange(ctx, "control", "controlled", req)
		if err != nil {
			return result, err
		}
		var reply shim.ControlResponse
		if err := decodeStorageActorAction(frame.Payload, &reply); err != nil {
			return result, err
		}
		if err := validateControlResponse(req, reply); err != nil {
			return result, err
		}
		if reply.Error != nil {
			return result, reply.Error
		}
		if reply.SchemaVersion != req.SchemaVersion || reply.IOSeal == nil || *reply.IOSeal != seal {
			return result, errors.New("original PID1 did not seal I/O intent")
		}
		expected = &seal
	} else if !reflect.DeepEqual(intent, *q.Existing) {
		return result, errors.New("original actor I/O readback differs from durable intent")
	}
	if err := controls.Inspect(ctx, plan); err != nil {
		return result, err
	}
	if err := errors.Join(verifyGraph(ctx), verifyGate(ctx)); err != nil {
		return result, err
	}
	return providerapi.NewIOAdmissionReceipt(intent)
}

// actorIOSeal binds the original PID1's single seal to the validated v3 intent.
func actorIOSeal(intent ownership.IOIntent) (shim.IOSeal, error) {
	digest, err := intent.EvidenceDigest()
	if err != nil || intent.Actor == nil {
		return shim.IOSeal{}, errors.Join(errors.New("actor I/O requires complete source originals"), err)
	}
	return shim.IOSeal{SchemaVersion: 1, PolicySHA256: intent.PolicySHA256, RootfsEvidenceSHA256: intent.RootfsPreparationSHA256, BindingSHA256: digest}, nil
}

// verifyActorIOStatic reopens the administrator's trusted directory and its
// selected executable, joining both mount IDs, metadata and change time to the
// retained originals. A replaced directory cannot authorize a device readback.
func verifyActorIOStatic(path string, parentID, static quotaPinIdentity, expected unix.Stat_t) (resultErr error) {
	parent, err := openQuotaPinRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	observed, err := readQuotaPinIdentity(parent)
	if err != nil || observed != parentID {
		return errors.Join(errors.New("I/O static directory changed"), err)
	}
	fd, err := unix.Openat2(int(parent.Fd()), filepath.Base(path), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "actor-io-static")
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	id, err := readQuotaPinIdentity(file)
	if err != nil || id != static || id.Mode&unix.S_IFMT != unix.S_IFREG || id.Mode&0111 == 0 || id.Mode&0022 != 0 {
		return errors.Join(errors.New("I/O executable differs from original"), err)
	}
	var actual unix.Stat_t
	if err := unix.Fstat(fd, &actual); err != nil {
		return err
	}
	if actual.Size != expected.Size || actual.Nlink != expected.Nlink || actual.Ctim != expected.Ctim || actual.Mtim != expected.Mtim {
		return errors.New("I/O executable metadata changed")
	}
	return nil
}

// recoverActorIO compares the immutable Store and actor plans with current
// cgroup rows and PID1's real seal. A completed delete must instead have the
// final observed seal, same-instance retirement and actual cgroup absence.
func (a *storageActorAttempt) recoverActorIO(ctx context.Context, s *storageActorServer, c storageActorRecoveryClaim, wrapper shim.Observation) (providerapi.ResourceObservation, error) {
	var zero providerapi.ResourceObservation
	if a.ioRequest == nil || a.ioIntent == nil || s.cgroups == nil {
		return zero, errors.New("recovery lost original I/O owner")
	}
	seal, err := actorIOSeal(*a.ioIntent)
	if err != nil || seal.BindingSHA256 != c.IOIntentSHA256 || wrapper.IOSeal == nil || *wrapper.IOSeal != seal {
		return zero, errors.Join(errors.New("original PID1 I/O seal differs from Store"), err)
	}
	original, err := providerapi.NewIOAdmissionReceipt(*a.ioIntent)
	if err != nil {
		return zero, err
	}
	adopted, err := original.Adopt()
	if err != nil {
		return zero, err
	}
	digest, err := storageActorRecoveryHash(adopted)
	if err != nil || c.Resources[ownership.KindIOAdmission] != digest {
		return zero, errors.Join(errors.New("actor I/O admission receipt differs from Store"), err)
	}
	present, err := s.cgroups.ObserveOriginalIO(ctx, c.Reference.SandboxID, c.Reference.AttemptID, a.ioIntent.BootID, ioOriginalCgroup(a.ioIntent.Cgroup))
	if err != nil {
		return zero, err
	}
	if c.DeleteID != "" {
		if present || !a.ioCgroupRemoved || a.retirement == nil {
			return zero, errors.New("retired actor I/O cgroup still present or unconfirmed")
		}
		return providerapi.ResourceObservation{Presence: providerapi.PresenceAbsent, Verified: true}, nil
	}
	if !present || a.ioCgroupRemoved {
		return zero, errors.New("original live I/O cgroup absent")
	}
	actual, err := a.admitActorIOLocked(ctx, s, *a.ioRequest, nil)
	if err != nil || !reflect.DeepEqual(original, actual) {
		return zero, errors.Join(errors.New("live actor I/O inventory or kernel rows differ"), err)
	}
	return providerapi.ResourceObservation{Presence: providerapi.PresencePresent, Verified: true, EvidenceSHA256: original.EvidenceSHA256}, nil
}
