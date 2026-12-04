//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

const (
	originalCgroupBefore = "cgroup-remove-before"
	originalCgroupClosed = "cgroup-remove-closed"
)

// authorizeOriginalCgroup joins the daemon's cleanup operation to the cgroup
// this actor retained at birth. Each private inverse and the original PID1
// wait must already have completed. The caller holds the Attempt lock.
func (a *storageActorAttempt) authorizeOriginalCgroup(req providerapi.ExecutorCleanupRequest) error {
	if err := req.Validate(); err != nil {
		return err
	}
	r, in := a.retirement, a.inputs
	if a.unknown != nil || a.reference != req.Reference || a.ioIntent != nil || a.ioRequest != nil ||
		req.Resource.Receipt.Kind != ownership.KindAttemptCgroup || !reflect.DeepEqual(storageActorOriginalProjection(req.Resource.Receipt), a.birth.Cgroup) {
		return errors.New("original cgroup cleanup receipt, actor or I/O owner differs")
	}
	if in == nil || in.cgroups == nil || in.group != nil || in.closeErr != nil || in.groupID.Magic != unix.CGROUP2_SUPER_MAGIC || in.groupParentID.Magic != unix.CGROUP2_SUPER_MAGIC ||
		in.request.Owner != a.birth.Owner || !reflect.DeepEqual(in.request.Cgroup, a.birth.Cgroup) || a.journal == nil || in.evidence[0].Owner.BootID != a.journal.origin.BootID {
		return errors.New("original cgroup cleanup lacks the closed birth descriptors")
	}
	if r == nil || r.cleanup.OperationID != req.Operation.ID || r.cleanup.Type != req.Operation.Type || r.cleanup.Fingerprint != req.Operation.Fingerprint ||
		a.child == nil || !a.child.closed || a.child.uncertain != nil || a.child.anchor == nil || !a.child.anchor.Released() || a.workspaceData != nil && a.workspacePinAbsent == nil {
		return errors.New("original cgroup cleanup lacks completed original retirement")
	}
	if req.Operation.Type == operation.TypeCreate {
		if a.cancelFence == nil || !reflect.DeepEqual(a.cancelFence.CreateOperation, req.Operation) || a.cancelResult.Phase != "acquisition-closed" {
			return errors.New("original cgroup rollback differs from its acquisition fence")
		}
		if r.preQuotaClosed || r.beforeFinalize {
			if !r.removed[ownership.KindStartGate] || !r.removed[ownership.KindStreams] || r.beforeFinalize && r.gatedStep != len(storageActorCleanupOrder) {
				return errors.New("original cgroup rollback precedes private resource closure")
			}
			foundCgroup := false
			for _, receipt := range a.cancelFence.Receipts {
				if receipt.Kind == ownership.KindAttemptCgroup {
					if foundCgroup || !reflect.DeepEqual(receipt, req.Resource.Receipt) {
						return errors.New("cgroup rollback differs from its original checkpoint")
					}
					foundCgroup = true
					continue
				}
				if !r.removed[receipt.Kind] {
					return errors.New("original cgroup rollback has a held receipt")
				}
			}
			if !foundCgroup {
				return errors.New("original cgroup missing from rollback checkpoints")
			}
			return nil
		}
	} else if a.cancelFence != nil || a.birth.IO != nil {
		return errors.New("original cgroup delete conflicts with the acquisition or I/O policy")
	}
	if !a.child.finalized || !r.pivot.Closed {
		return errors.New("original cgroup cleanup precedes finalized PID1 closure")
	}
	for _, kind := range storageActorCleanupOrder {
		if !r.removed[kind] {
			return errors.New("original cgroup cleanup has a held private resource")
		}
	}
	return nil
}

// removeOriginalCgroup serves the daemon's final common-resource inverse. The
// cgroup manager operates through its original parent and leaf identities. A
// repeated call only observes the recorded removal under the same boot.
func (a *storageActorAttempt) removeOriginalCgroup(ctx context.Context, s *storageActorServer, req providerapi.ExecutorCleanupRequest) (_ providerapi.CleanupObservation, resultErr error) {
	var zero providerapi.CleanupObservation
	if ctx == nil || ctx.Err() != nil || a == nil || s == nil {
		return zero, errors.New("original cgroup cleanup unavailable")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.authorizeOriginalCgroup(req); err != nil {
		return zero, err
	}
	in := a.inputs
	if s.cgroups != in.cgroups || s.journal != a.journal {
		return zero, errors.New("original cgroup manager or journal changed")
	}
	boot := a.journal.origin.BootID
	parent, leaf := cgroupv2.IOControlIdentity(actorIOObject(in.groupParentID)), cgroupv2.IOControlIdentity(actorIOObject(in.groupID))
	if a.retirement.cgroupRemoved {
		present, err := in.cgroups.ObserveOriginalAttempt(ctx, a.birth.SandboxID, a.birth.AttemptID, boot, parent, leaf)
		if err != nil || present {
			return zero, errors.Join(errors.New("original cgroup removal replay lacks confirmed absence"), err)
		}
		return providerapi.CleanupObservation{Disposition: providerapi.CleanupAlreadyAbsent, After: absentObservation()}, nil
	}
	present, err := a.inspectCgroup(ctx)
	if err != nil || !present {
		return zero, errors.Join(errors.New("original cgroup missing or changed before removal"), err)
	}
	defer func() { a.unknown = errors.Join(a.unknown, resultErr) }()
	if err := a.journal.append(ctx, &a.reference, originalCgroupBefore, req); err != nil {
		return zero, err
	}
	removed, err := in.cgroups.RemoveOriginalAttempt(ctx, a.birth.SandboxID, a.birth.AttemptID, boot, parent, leaf)
	if err != nil || !removed {
		return zero, errors.Join(errors.New("original cgroup removal unconfirmed"), err)
	}
	if err := a.journal.append(ctx, &a.reference, originalCgroupClosed, req); err != nil {
		return zero, err
	}
	a.retirement.cgroupRemoved = true
	return providerapi.CleanupObservation{Disposition: providerapi.CleanupRemoved, After: absentObservation()}, nil
}
