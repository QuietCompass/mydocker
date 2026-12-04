//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

// captureProcess retains an observation-only duplicate of the original clone
// pidfd. Sole wait remains in child.anchor; this handle is never reconstructed
// by reopening a persistent PID after actor loss.
func (attempt *storageActorAttempt) captureProcess(ctx context.Context) error {
	if attempt.process != nil {
		return attempt.process.Verify(ctx)
	}
	child := attempt.child
	if child == nil {
		return errors.New("actor namespace requires original child")
	}
	child.mu.Lock()
	defer child.mu.Unlock()
	if child.anchor == nil || child.uncertain != nil || child.closed || child.finalized || child.cancelAttempted || child.sequence != 1 {
		return errors.New("actor namespace birth gate changed")
	}
	identity := child.anchor.Identity()
	if _, ended, err := child.anchor.ObserveExit(ctx); err != nil || ended {
		return errors.Join(errors.New("actor namespace child ended"), err)
	}
	path := fmt.Sprintf("/proc/%d/exe", identity.PID)
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	actual, readErr := readStorageActorFile(file)
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || actual != attempt.journal.origin.StaticShim {
		return errors.Join(errors.New("actor namespace static executable changed"), readErr, closeErr)
	}
	executable, err := os.Readlink(path)
	if err != nil {
		return err
	}
	duplicate, err := unix.FcntlInt(uintptr(child.pidfd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return err
	}
	handle, err := isolation.CaptureProcessHandleFromPIDFDExecutable(ctx, isolation.NewSystemOps(), identity.PID, duplicate, executable)
	if err != nil {
		return err
	} // capture consumes the duplicate, including on error.
	attempt.process = handle
	evidence, err := handle.Evidence()
	if err != nil {
		return err
	}
	if evidence.PID != identity.PID || evidence.StartTime != identity.Start || evidence.BootID != identity.BootID || filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(evidence.CgroupPath, "/")) != child.birth.CgroupPath {
		return errors.New("actor namespace process differs from original clone")
	}
	if err := attempt.inputs.verify(ctx, identity.PID); err != nil {
		return err
	}
	if _, ended, err := child.anchor.ObserveExit(ctx); err != nil || ended {
		return errors.Join(errors.New("actor namespace child changed after capture"), err)
	}
	return nil
}

// ensureNamespace checkpoints exactly one real PID or mount nsfs original.
// The complete original Init receipt is checked before any observation, and
// all post-match uncertainty permanently fences further effects on this owner.
func (attempt *storageActorAttempt) ensureNamespace(ctx context.Context, request providerapi.ExecutorNamespaceRequest) (_ ownership.Receipt, resultErr error) {
	if attempt == nil || ctx == nil {
		return ownership.Receipt{}, errors.New("actor namespace owner unavailable")
	}
	if _, err := attempt.awaitNewborn(ctx); err != nil {
		return ownership.Receipt{}, err
	}
	attempt.mu.Lock()
	defer attempt.mu.Unlock()
	if attempt.cancelFence != nil {
		return ownership.Receipt{}, errors.New("actor acquisition fenced by cancellation")
	}
	if err := request.ValidateFor(attempt.reference.Incarnation, attempt.birth); err != nil {
		return ownership.Receipt{}, err
	}
	if err := requireStorageActorReceipt(request.Process, attempt.init); err != nil {
		return ownership.Receipt{}, err
	}
	if attempt.unknown != nil {
		return ownership.Receipt{}, errors.Join(errors.New("actor namespace original unknown"), attempt.unknown)
	}
	defer func() {
		if resultErr != nil {
			attempt.unknown = errors.Join(attempt.unknown, resultErr)
			if attempt.apparmor != nil {
				attempt.apparmor.Taint(resultErr)
			}
		}
	}()
	if err := attempt.captureProcess(ctx); err != nil {
		return ownership.Receipt{}, err
	}
	kind := ownership.KindPIDNamespace
	if request.Namespace == isolation.NamespaceMount {
		kind = ownership.KindMountNamespace
	}
	if receipt, ok := attempt.namespaces[kind]; ok {
		handle := attempt.namespaceHandles[kind]
		if handle == nil {
			return ownership.Receipt{}, errors.New("actor namespace receipt lost its retained handle")
		}
		if err := handle.Verify(ctx); err != nil {
			return ownership.Receipt{}, err
		}
		return receipt.Clone(), nil
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "namespace-before", request); err != nil {
		return ownership.Receipt{}, err
	}
	handle, err := isolation.OpenNamespaceHandle(ctx, attempt.process, request.Namespace)
	if err != nil {
		return ownership.Receipt{}, err
	}
	if attempt.namespaceHandles == nil {
		attempt.namespaceHandles = map[ownership.Kind]*isolation.NamespaceHandle{}
	}
	attempt.namespaceHandles[kind] = handle
	evidence, err := handle.Evidence()
	if err != nil {
		return ownership.Receipt{}, err
	}
	var original storageActorNewbornObservation
	if err := strictjson.Decode(attempt.child.ready.Payload, &original); err != nil {
		return ownership.Receipt{}, err
	}
	name := "pid"
	if request.Namespace == isolation.NamespaceMount {
		name = "mnt"
	}
	if evidence.Inode != original.Namespaces[name] || evidence.Type != request.Namespace {
		return ownership.Receipt{}, errors.New("actor namespace differs from actual newborn ACK")
	}
	if err := handle.Verify(ctx); err != nil {
		return ownership.Receipt{}, err
	}
	receipt, err := newStorageActorReceipt(attempt.reference, ownership.ProviderLinux, kind, "executor-namespace-v1", nil, evidence)
	if err != nil {
		return ownership.Receipt{}, err
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "namespace-receipt", struct {
		Receipt  ownership.Receipt           `json:"receipt"`
		Original isolation.NamespaceEvidence `json:"original"`
	}{receipt, evidence}); err != nil {
		return ownership.Receipt{}, err
	}
	attempt.namespaces[kind] = receipt
	return receipt.Clone(), nil
}

// ensurePin creates a fresh persistent v3 pin from the actual original clone,
// original mount handle and independent newborn root observation. This phase
// does not reserve quota or create source directories.
func (attempt *storageActorAttempt) ensurePin(ctx context.Context, pinsRoot string, request providerapi.ExecutorPinRequest) (_ ownership.Receipt, resultErr error) {
	if attempt == nil || ctx == nil {
		return ownership.Receipt{}, errors.New("actor pin owner unavailable")
	}
	attempt.mu.Lock()
	defer attempt.mu.Unlock()
	if attempt.cancelFence != nil {
		return ownership.Receipt{}, errors.New("actor acquisition fenced by cancellation")
	}
	if err := request.ValidateFor(attempt.reference.Incarnation, attempt.birth); err != nil {
		return ownership.Receipt{}, err
	}
	for _, pair := range [][2]ownership.Receipt{{request.Process, attempt.init}, {request.PID, attempt.namespaces[ownership.KindPIDNamespace]}, {request.Mount, attempt.namespaces[ownership.KindMountNamespace]}} {
		if err := requireStorageActorReceipt(pair[0], pair[1]); err != nil {
			return ownership.Receipt{}, err
		}
	}
	if attempt.unknown != nil {
		return ownership.Receipt{}, errors.Join(errors.New("actor pin original unknown"), attempt.unknown)
	}
	defer func() {
		if resultErr != nil {
			attempt.unknown = errors.Join(attempt.unknown, resultErr)
			if attempt.apparmor != nil {
				attempt.apparmor.Taint(resultErr)
			}
		}
	}()
	if attempt.pinOwner != nil {
		attempt.pinOwner.mu.Lock()
		defer attempt.pinOwner.mu.Unlock()
		if attempt.pinOwner.uncertain != nil || attempt.pinReceipt.EvidenceSHA256 == "" {
			return ownership.Receipt{}, errors.New("actor pin partial original cannot be retried")
		}
		pin := attempt.pinOwner.pin
		pin.mu.Lock()
		defer pin.mu.Unlock()
		if err := pin.verifyRecords(ctx); err != nil {
			return ownership.Receipt{}, err
		}
		if err := pin.observePin(ctx); err != nil {
			return ownership.Receipt{}, err
		}
		return attempt.pinReceipt.Clone(), nil
	}
	if err := attempt.captureProcess(ctx); err != nil {
		return ownership.Receipt{}, err
	}
	process, err := attempt.process.Evidence()
	if err != nil {
		return ownership.Receipt{}, err
	}
	handle := attempt.namespaceHandles[ownership.KindMountNamespace]
	if handle == nil {
		return ownership.Receipt{}, errors.New("actor mount namespace original unavailable")
	}
	fd, evidence, err := handle.Duplicate(ctx)
	if err != nil {
		return ownership.Receipt{}, err
	}
	file := os.NewFile(uintptr(fd), "actor-pin-original-namespace")
	namespace, readErr := readStorageActorFile(file)
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || namespace.Magic != int64(isolation.NamespaceFSMagic) || namespace.Inode != evidence.Inode {
		return ownership.Receipt{}, errors.Join(errors.New("actor pin namespace duplicate differs"), readErr, closeErr)
	}
	var observed storageActorNewbornObservation
	if err := strictjson.Decode(attempt.child.ready.Payload, &observed); err != nil {
		return ownership.Receipt{}, err
	}
	rootFile, err := os.Open(fmt.Sprintf("/proc/%d/root", process.PID))
	if err != nil {
		return ownership.Receipt{}, err
	}
	rootID, readErr := readQuotaPinIdentity(rootFile)
	closeErr = rootFile.Close()
	root := isolation.MountRootIdentity{Device: rootID.Device, Inode: rootID.Inode, MountID: rootID.MountID}
	if readErr != nil || closeErr != nil || root != observed.Root {
		return ownership.Receipt{}, errors.Join(errors.New("actor independent newborn root changed"), readErr, closeErr)
	}
	birth := attempt.birth
	intent := quotaNamespaceIntent{Version: quotaActorPinIntentVersion, Owner: birth.Owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, Quota: storagequota.AllocationIntent{OperationID: birth.Owner.OperationID, Target: birth.Owner.Target, Generation: uint64(birth.Owner.Generation), OwnerToken: birth.Owner.Token, RequestFingerprint: birth.CreateBinding.RequestFingerprint, SandboxID: string(birth.SandboxID), AttemptID: string(birth.AttemptID), Policy: birth.Storage}, Init: process, Namespace: isolation.MountNamespaceIdentity{Device: namespace.Device, Inode: namespace.Inode}, Cgroup: attempt.inputs.groupID, Root: root, ActorIncarnation: attempt.reference.Incarnation, ActorBirthSHA256: attempt.reference.BirthSHA256}
	if err := intent.validate(); err != nil {
		return ownership.Receipt{}, err
	}
	parent, err := openQuotaPinRoot(pinsRoot)
	if err != nil {
		return ownership.Receipt{}, err
	}
	defer func() {
		if parent != nil {
			file := parent
			parent = nil
			resultErr = errors.Join(resultErr, file.Close())
		}
	}()
	parentID, err := readQuotaPinIdentity(parent)
	if err != nil || !storageActorArtifactDirectory(parentID) || parentID.Magic != unix.EXT4_SUPER_MAGIC || parentID.Device != attempt.journal.identity.Device {
		return ownership.Receipt{}, errors.Join(errors.New("actor pin directory original unsafe"), err)
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "pin-before", intent); err != nil {
		return ownership.Receipt{}, err
	}
	if err := unix.Mkdirat(int(parent.Fd()), birth.Owner.Token, 0700); err != nil {
		return ownership.Receipt{}, err
	}
	if err := parent.Sync(); err != nil {
		return ownership.Receipt{}, err
	}
	attempt.pinMount = &storageActorPinMount{path: filepath.Join(pinsRoot, birth.Owner.Token), Parent: parentID}
	if err := attempt.attachPinMount(ctx, parent); err != nil {
		return ownership.Receipt{}, err
	}
	pin, err := newQuotaNamespacePin(ctx, attempt.pinMount.path, intent, true)
	if err != nil {
		return ownership.Receipt{}, err
	}
	// Retain the actual pin immediately, even if concrete owner adoption fails.
	attempt.rawPin = pin
	if pin.identity != attempt.pinMount.Mounted || pin.reopened {
		return ownership.Receipt{}, errors.New("actor pin controller differs from its fresh mount")
	}
	attempt.pinOwner, err = newStorageActorPinOwner(ctx, attempt.journal, attempt.reference, birth, attempt.child, pin)
	if err != nil {
		return ownership.Receipt{}, err
	}
	if err := parent.Close(); err != nil {
		parent = nil
		return ownership.Receipt{}, err
	}
	parent = nil
	pin.mu.Lock()
	defer pin.mu.Unlock()
	receipt, err := actorNamespacePinReceipt(attempt.reference, intent, pin.records[0], pin.records[1])
	if err != nil {
		return ownership.Receipt{}, err
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "pin-receipt", receipt); err != nil {
		return ownership.Receipt{}, err
	}
	attempt.pinReceipt = receipt
	return receipt.Clone(), nil
}

// actorNamespacePinReceipt binds the actor's v3 acquisition to both original
// records so Workspace inspection can compare the exact evidence issued at birth.
func actorNamespacePinReceipt(ref providerapi.ExecutorActorReference, intent quotaNamespaceIntent, birth, private quotaPinRecord) (ownership.Receipt, error) {
	return newStorageActorReceipt(ref, ownership.ProviderLinux, ownership.KindMountNamespacePin, "executor-namespace-v1", nil, struct {
		Intent  quotaNamespaceIntent `json:"intent"`
		Birth   quotaPinRecord       `json:"birth"`
		Private quotaPinRecord       `json:"private"`
	}{intent, birth, private})
}

// storageActorReferenceRequest binds an exact already-published Init receipt
// to its full original birth for authenticated daemon reconnection.
type storageActorReferenceRequest struct {
	Birth   providerapi.ExecutorNewbornRequest `json:"birth"`
	Receipt ownership.Receipt                  `json:"receipt"`
}

// ReferenceForNewborn asks the original live actor to compare its own retained
// Init receipt; locally consistent receipt attributes alone do not grant it.
func (client *StorageActorClient) ReferenceForNewborn(ctx context.Context, birth providerapi.ExecutorNewbornRequest, receipt ownership.Receipt) (providerapi.ExecutorActorReference, error) {
	if client == nil {
		return providerapi.ExecutorActorReference{}, errors.New("actor client unavailable")
	}
	digest, err := birth.EvidenceDigest()
	if err != nil {
		return providerapi.ExecutorActorReference{}, err
	}
	reference := providerapi.ExecutorActorReference{SchemaVersion: 1, Incarnation: client.origin.Incarnation, Owner: birth.Owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, BirthSHA256: digest}
	actual, err := client.callReceipt(ctx, "reference", storageActorReferenceRequest{birth.Clone(), receipt.Clone()}, storageActorReceiptExpectation{reference, ownership.ProviderLinux, ownership.KindInitProcess, "executor-newborn-v1"})
	if err != nil {
		return providerapi.ExecutorActorReference{}, err
	}
	if err := requireStorageActorReceipt(actual, receipt); err != nil {
		return providerapi.ExecutorActorReference{}, err
	}
	return reference, nil
}
