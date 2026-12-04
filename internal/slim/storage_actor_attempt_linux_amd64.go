//go:build linux && amd64

package slim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync"

	"mydocker/internal/cgroupv2"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/security"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
	"mydocker/internal/workspace"
)

// storageActorAttempt is the live registry object allocated before its first
// effect. A failed producer retains this same object, all partial originals and
// its immutable reference; there is deliberately no journal restore constructor.
type storageActorAttempt struct {
	cancelFence            *providerapi.ExecutorCancelRequest
	cancelResult           providerapi.ExecutorAcquisitionClosedObservation
	mu                     sync.Mutex
	reference              providerapi.ExecutorActorReference
	birth                  providerapi.ExecutorNewbornRequest
	journal                *storageActorJournal
	runtimeRoot            string
	artifacts              *storageActorArtifacts
	applicationSpool       *storageActorApplicationSpool
	inputs                 *storageActorKernelInputs
	apparmor               *security.ExecutorAppArmorNamespaceOwner
	child                  *storageActorChild
	process                *isolation.ProcessHandle
	init                   ownership.Receipt
	namespaces             map[ownership.Kind]ownership.Receipt
	namespaceHandles       map[ownership.Kind]*isolation.NamespaceHandle
	pinMount               *storageActorPinMount
	rawPin                 *quotaNamespacePin
	pinOwner               *storageActorPinOwner
	pinReceipt             ownership.Receipt
	source                 *storageActorSourceContinuation
	snapshotRequestSHA256  string
	allocatorOriginal      storagequota.ManagerOriginal
	reservation            storagequota.Reservation
	bundleResult           providerapi.ExecutorBundleResult
	bundleRequestSHA256    string
	rootMetadataStarted    bool
	rootMetadata           *snapshot.QuotaNamespaceActorRootfs
	rootExposure           *snapshot.QuotaNamespaceExposure
	rootCompletion         snapshot.QuotaNamespaceCompletion
	finalReceipt           ownership.Receipt
	finalObservation       storageActorFinalObservation
	workspaceSeal          *storageActorWorkspaceSeal
	workspaceMountReceipt  *ownership.Receipt
	workspaceMount         *providerapi.WorkspaceMountObservationRequest
	workspaceData          *workspace.QuotaWorkspaceData
	workspacePinReceipt    *ownership.Receipt
	workspacePin           *providerapi.WorkspacePinRequest
	workspacePinAbsent     *ownership.WorkspacePinAbsenceProof
	ioIntent               *ownership.IOIntent
	ioRequest              *providerapi.IOAdmissionRequest
	ioReceipt              ownership.Receipt
	ioCgroupRemovalStarted bool
	ioCgroupRemoved        bool
	retirement             *storageActorRetirement
	unknown                error
	born                   chan struct{}
}

// birthOriginals performs the real Sandbox/cgroup and AppArmor acquisition,
// clone, same-PID1 namespace ACK and all temporary closes before publication.
// The registry must already retain attempt before calling this method; a lost
// response cannot trigger another birth or silently discard partial originals.
func (attempt *storageActorAttempt) birthOriginals(ctx context.Context, cgroups *cgroupv2.Manager, aaParent, staticShim *os.File) {
	attempt.mu.Lock()
	defer attempt.mu.Unlock()
	defer close(attempt.born)
	if attempt.child != nil || attempt.inputs != nil || attempt.artifacts != nil || attempt.apparmor != nil || attempt.unknown != nil || attempt.journal == nil {
		attempt.unknown = errors.Join(attempt.unknown, errors.New("actor birth already attempted or unavailable"))
		return
	}
	err := attempt.createOriginals(ctx, cgroups, aaParent, staticShim)
	if err != nil {
		attempt.unknown = errors.Join(attempt.unknown, err)
		if attempt.applicationSpool != nil {
			attempt.applicationSpool.Taint(err)
		}
		if attempt.apparmor != nil {
			attempt.apparmor.Taint(err)
		}
		if attempt.child != nil {
			attempt.child.mu.Lock()
			attempt.child.uncertain = errors.Join(attempt.child.uncertain, err)
			attempt.child.mu.Unlock()
		}
		// A failed append does not erase the earlier before-effect intent or make
		// the in-memory partial originals available for retry.
		attempt.unknown = errors.Join(attempt.unknown, attempt.journal.append(context.Background(), &attempt.reference, "newborn-unknown", struct {
			Error string `json:"error"`
		}{err.Error()}))
	}
}

// createOriginals records the exact pre-effect inputs and one AA namespace
// name, then uses only those live objects for the newborn's fixed descriptor set.
func (attempt *storageActorAttempt) createOriginals(ctx context.Context, cgroups *cgroupv2.Manager, aaParent, staticShim *os.File) (resultErr error) {
	if ctx == nil || ctx.Err() != nil || aaParent == nil || staticShim == nil || attempt.reference.ValidateFor(attempt.journal.origin.Incarnation, attempt.birth) != nil {
		return errors.New("actor newborn originals incomplete")
	}
	static, err := readStorageActorFile(staticShim)
	if err != nil || static != attempt.journal.origin.StaticShim {
		return errors.Join(errors.New("actor newborn static original differs"), err)
	}
	attempt.artifacts, err = openStorageActorArtifacts(attempt.runtimeRoot, attempt.birth)
	if err != nil {
		return err
	}
	attempt.inputs, err = openStorageActorKernelInputs(ctx, cgroups, attempt.birth)
	if err != nil {
		return err
	}
	inputs := attempt.inputs
	// These references are temporary even when later creation fails. The cgroup
	// original and AA partial owner remain with attempt for precise diagnosis.
	defer func() { resultErr = errors.Join(resultErr, inputs.closeTemporary()) }()
	raw, err := inputs.evidenceJSON()
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(attempt.reference.Incarnation + "\x00" + attempt.reference.BirthSHA256))
	aaName := "mydocker-" + hex.EncodeToString(digest[:])
	if err := attempt.journal.append(ctx, &attempt.reference, "newborn-inputs", struct {
		Inputs            json.RawMessage     `json:"inputs"`
		AppArmorNamespace string              `json:"apparmor_namespace"`
		Paths             ArtifactPaths       `json:"paths"`
		ArtifactDirectory quotaPinIdentity    `json:"artifact_directory"`
		ArtifactFiles     [2]quotaPinIdentity `json:"artifact_files"`
		ArtifactRecords   [2]artifactRecord   `json:"artifact_records"`
	}{raw, aaName, attempt.artifacts.paths, attempt.artifacts.ownerID, attempt.artifacts.identities, attempt.artifacts.records}); err != nil {
		return err
	}
	attempt.apparmor, err = security.NewExecutorAppArmorNamespaceOwner(aaParent, aaName)
	if err != nil {
		return errors.Join(errors.New("initialize original AppArmor child namespace"), err)
	}
	parent, child, err := attempt.apparmor.BirthFiles()
	closeAA := func() error {
		var result error
		for _, slot := range []**os.File{&child, &parent} {
			file := *slot
			*slot = nil
			if file != nil {
				result = errors.Join(result, file.Close())
			}
		}
		return result
	}
	defer func() { resultErr = errors.Join(resultErr, closeAA()) }()
	if err != nil {
		return err
	}
	parentID, err := readStorageActorFile(parent)
	if err != nil {
		return err
	}
	childID, err := readStorageActorFile(child)
	if err != nil {
		return err
	}
	namespaces, err := storageActorNamespaceIDs()
	if err != nil {
		return err
	}
	original := storageActorBirthInput{SchemaVersion: 1, Incarnation: attempt.reference.Incarnation, BootID: attempt.journal.origin.BootID, Request: attempt.birth.Clone(), RequestSHA256: attempt.reference.BirthSHA256, CgroupPath: inputs.groupPath, Cgroup: inputs.groupID, Namespaces: append([]isolation.NamespaceEvidence(nil), inputs.evidence[:]...), ParentNamespaces: namespaces, AAParent: parentID, AAChild: childID, StaticShim: static, StaticShimSHA256: attempt.journal.origin.StaticShimSHA256}
	if err := inputs.verify(ctx, 0); err != nil {
		return err
	}
	if err := attempt.artifacts.verify(); err != nil {
		return err
	}
	inherited := storageActorInherited{Sandbox: inputs.files, AAParent: parent, AAChild: child, StaticShim: staticShim, Cgroup: inputs.group}
	if attempt.birth.Executor.ApplicationSpool != nil {
		attempt.applicationSpool, err = newStorageActorApplicationSpool(ctx, attempt.journal, attempt.reference, attempt.birth, attempt.artifacts)
		if err != nil {
			return err
		}
		var record storageActorApplicationSpoolRecord
		inherited.ApplicationSpool, record, err = attempt.applicationSpool.BirthFile()
		if err != nil {
			if inherited.ApplicationSpool != nil {
				err = errors.Join(err, inherited.ApplicationSpool.Close())
			}
			return err
		}
		original.SchemaVersion = 2
		original.ApplicationSpool = &record
	}
	attempt.child, err = startStorageActorChild(ctx, attempt.journal, attempt.reference, original, inherited, attempt.apparmor)
	if inherited.ApplicationSpool != nil {
		err = errors.Join(err, inherited.ApplicationSpool.Close())
		if err == nil {
			err = attempt.applicationSpool.bindNewborn(attempt.child)
		}
		attempt.applicationSpool.Taint(err)
	}
	if err != nil {
		return err
	}
	if err := inputs.verify(ctx, attempt.child.anchor.Identity().PID); err != nil {
		return err
	}
	if err := attempt.apparmor.VerifyNewborn(); err != nil {
		return err
	}
	// All borrowed namespace/AA duplicate close results must be known before
	// the successful receipt is persisted, including the temporary keeper pidfd.
	if err := errors.Join(inputs.closeTemporary(), closeAA()); err != nil {
		return err
	}
	if err := attempt.artifacts.verify(); err != nil {
		return err
	}
	record := attempt.child.record()
	receipt, err := newStorageActorReceipt(attempt.reference, ownership.ProviderLinux, ownership.KindInitProcess, "executor-newborn-v1", nil, record)
	if err != nil {
		return err
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "newborn-receipt", struct {
		Receipt  ownership.Receipt       `json:"receipt"`
		Original storageActorChildRecord `json:"original"`
	}{receipt, record}); err != nil {
		return err
	}
	attempt.init = receipt
	return nil
}

// awaitNewborn returns only the published original receipt; a transport timeout
// ends this wait without cancelling or re-running the actor's original birth.
func (attempt *storageActorAttempt) awaitNewborn(ctx context.Context) (ownership.Receipt, error) {
	return attempt.readNewborn(ctx, false)
}

// readNewborn allows a fenced create's original reference to be checked for
// rollback while acquisition RPCs remain closed. It cannot start a birth.
func (attempt *storageActorAttempt) readNewborn(ctx context.Context, rollbackRead bool) (ownership.Receipt, error) {
	if attempt == nil || ctx == nil {
		return ownership.Receipt{}, errors.New("actor newborn wait unavailable")
	}
	select {
	case <-attempt.born:
	case <-ctx.Done():
		return ownership.Receipt{}, ctx.Err()
	}
	attempt.mu.Lock()
	defer attempt.mu.Unlock()
	if (attempt.cancelFence != nil && !rollbackRead) || attempt.unknown != nil || attempt.init.EvidenceSHA256 == "" {
		return ownership.Receipt{}, errors.Join(errors.New("actor newborn is unknown"), attempt.unknown)
	}
	return attempt.init.Clone(), nil
}
