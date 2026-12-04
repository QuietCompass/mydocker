//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"

	"mydocker/internal/isolation"
	"mydocker/internal/mount"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
)

// storageActorPinOwner is a concrete same-instance principal, independent of
// both childless and fixed-command qualifications. The original actor keeps it
// with its child, global journal and creator; there is no restore constructor.
type storageActorPinOwner struct {
	mu            sync.Mutex
	reference     providerapi.ExecutorActorReference
	birth         providerapi.ExecutorNewbornRequest
	child         *storageActorChild
	pin           *quotaNamespacePin
	journal       *storageActorJournal
	sourceStarted bool
	uncertain     error
}

// newStorageActorPinOwner adopts only a fresh v3 pin and the original gated
// newborn, after its actual namespace observation joined the original init.
// It writes actor ownership before allowing a source; failures retain the pin.
func newStorageActorPinOwner(ctx context.Context, journal *storageActorJournal, reference providerapi.ExecutorActorReference, birth providerapi.ExecutorNewbornRequest, child *storageActorChild, pin *quotaNamespacePin) (_ *storageActorPinOwner, resultErr error) {
	if journal == nil || pin == nil || child == nil || reference.ValidateFor(journal.origin.Incarnation, birth) != nil {
		return nil, errors.New("actor pin requires complete original ownership")
	}
	pin.mu.Lock()
	defer pin.mu.Unlock()
	child.mu.Lock()
	defer child.mu.Unlock()
	if pin.intent.Version != quotaActorPinIntentVersion || pin.intent.ActorIncarnation != reference.Incarnation || pin.intent.ActorBirthSHA256 != reference.BirthSHA256 || pin.intent.Owner != birth.Owner || pin.intent.SandboxID != birth.SandboxID || pin.intent.AttemptID != birth.AttemptID || pin.actor != nil || pin.fixed != nil || pin.childless != nil || pin.reopened || pin.frozen || pin.tainted || len(pin.records) != 2 || pin.records[0].Phase != "birth" || pin.records[1].Phase != "private" {
		return nil, errors.New("actor pin is not fresh original v3")
	}
	defer func() {
		if resultErr != nil {
			pin.tainted = true
			child.uncertain = errors.Join(child.uncertain, resultErr)
		}
	}()
	if child.anchor == nil || child.closed || child.finalized || child.cancelAttempted || child.uncertain != nil || child.ready.Action != "newborn" || child.sequence != 1 {
		return nil, errors.New("actor pin lacks original gated newborn")
	}
	if child.birth.validate() != nil || child.birth.RequestSHA256 != reference.BirthSHA256 || pin.intent.Quota.RequestFingerprint != birth.CreateBinding.RequestFingerprint || pin.intent.Quota.Policy != birth.Storage || pin.intent.Cgroup != child.birth.Cgroup || filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(pin.intent.Init.CgroupPath, "/")) != child.birth.CgroupPath {
		return nil, errors.New("actor pin differs from sealed allocation/cgroup intent")
	}
	identity := child.anchor.Identity()
	if identity.PID != pin.intent.Init.PID || identity.Start != pin.intent.Init.StartTime || identity.BootID != pin.intent.Init.BootID || identity.ParentPID != journal.origin.PID || identity.ParentStart != journal.origin.StartTicks {
		return nil, errors.New("actor pin init differs from its retained clone")
	}
	_, ended, err := child.anchor.ObserveExit(ctx)
	if err != nil || ended {
		return nil, errors.Join(errors.New("actor newborn is not live"), err)
	}
	var observed storageActorNewbornObservation
	if err := json.Unmarshal(child.ready.Payload, &observed); err != nil {
		return nil, err
	}
	if observed.Namespaces["mnt"] != pin.intent.Namespace.Inode || observed.Root != pin.intent.Root || observed.BootID != identity.BootID {
		return nil, errors.New("actor pin differs from original newborn private checkpoint")
	}
	if err := pin.observePin(ctx); err != nil {
		return nil, err
	}
	if err := pin.verifyRecords(ctx); err != nil {
		return nil, err
	}
	owner := &storageActorPinOwner{reference: reference, birth: birth.Clone(), child: child, pin: pin, journal: journal}
	if err := journal.append(ctx, &reference, "pin-owner", struct {
		Child          isolation.CommandAnchorIdentity `json:"child"`
		Birth, Private quotaPinRecord
	}{identity, pin.records[0], pin.records[1]}); err != nil {
		return nil, err
	}
	pin.actor = owner
	return owner, nil
}

// mountSource consumes exactly one fresh creator capability inside its original
// callback and this actor's own pin borrow. The source's real default mount
// consumer is fixed here, so no external callback or boolean grants authority.
func (owner *storageActorPinOwner) mountSource(ctx context.Context, source *snapshot.QuotaNamespaceSource, target string) (resultErr error) {
	if owner == nil || source == nil {
		return errors.New("actor source owner missing")
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if resultErr != nil {
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
		}
	}()
	if owner.uncertain != nil || !owner.sourceStarted || owner.child == nil || owner.pin == nil || target != storageActorRootfsTarget {
		return errors.New("actor source continuation is not admitted")
	}
	owner.child.mu.Lock()
	live := owner.child.anchor != nil && !owner.child.finalized && !owner.child.cancelAttempted && !owner.child.closed && owner.child.uncertain == nil && owner.child.sequence == 1
	var ended bool
	var err error
	if live {
		_, ended, err = owner.child.anchor.ObserveExit(ctx)
	}
	owner.child.mu.Unlock()
	if !live || ended || err != nil {
		return errors.Join(errors.New("actor source lost original gated newborn"), err)
	}
	if err := owner.journal.verify(ctx); err != nil {
		return err
	}
	pin := owner.pin
	return pin.borrowPrincipal(ctx, nil, nil, owner, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
		if len(pin.records) < 3 || pin.records[len(pin.records)-1].Phase != "borrow-open" {
			return errors.New("actor source borrow lacks durable gate")
		}
		birth, err := json.Marshal(pin.records[0])
		if err != nil {
			return err
		}
		private, err := json.Marshal(pin.records[1])
		if err != nil {
			return err
		}
		original := snapshot.QuotaNamespaceOwnerOriginal{BootID: pin.host.Boot, Init: pin.intent.Init, Namespace: pin.intent.Namespace, Root: pin.intent.Root, Allocation: pin.intent.Quota, PinBirth: birth, PrivateCheckpoint: private}
		return mount.MountQuotaNamespace(ctx, session, source, original, target)
	})
}
