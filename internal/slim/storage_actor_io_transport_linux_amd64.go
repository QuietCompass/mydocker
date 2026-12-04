//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"reflect"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

type storageActorIOCheckpoint struct {
	Nonce  string             `json:"nonce"`
	Intent ownership.IOIntent `json:"intent"`
}
type storageActorIOAck struct {
	Nonce  string `json:"nonce"`
	Digest string `json:"intent_sha256"`
}

// storageActorIOCommit blocks the still-guarded original actor before the first
// cgroup write. Only an exact digest on this connection acknowledges durability.
func storageActorIOCommit(conn io.ReadWriter, binding, nonce string, intent ownership.IOIntent) error {
	digest, err := intent.EvidenceDigest()
	if err != nil {
		return err
	}
	body, err := json.Marshal(storageActorIOCheckpoint{nonce, intent})
	if err != nil {
		return err
	}
	if err := writeStorageActorFrame(conn, storageActorFrame{SchemaVersion: 1, Binding: binding, Action: "admit-io-checkpoint", Payload: body}); err != nil {
		return err
	}
	return readActorIOCommit(conn, binding, nonce, digest)
}

// readActorIOCommit accepts only the exact durable intent acknowledgement for
// this request and this original actor. EOF forbids the first cgroup effect.
func readActorIOCommit(conn io.Reader, binding, nonce, digest string) error {
	ack, err := readStorageActorFrame(conn)
	if err != nil {
		return err
	}
	return storageActorReplyMatches(ack, binding, 1, "admit-io-committed", storageActorIOAck{nonce, digest})
}

// validateActorIOProposal joins the receiving daemon's request to every
// original acquisition digest before allowing a Store write or final success.
func validateActorIOProposal(q providerapi.IOAdmissionRequest, intent ownership.IOIntent) error {
	if err := intent.Validate(); err != nil {
		return err
	}
	if q.Executor == nil || intent.Actor == nil || intent.Actor.Incarnation != q.Executor.Reference.Incarnation || intent.Actor.BirthSHA256 != q.Executor.Reference.BirthSHA256 || intent.Owner != q.Owner || intent.SandboxID != q.SandboxID || intent.AttemptID != q.AttemptID || intent.Policy != q.Policy || intent.RootfsPreparationSHA256 != q.Rootfs.Attributes["rootfs_evidence_sha256"] {
		return errors.New("actor proposed another I/O binding")
	}
	var workspace *ownership.WorkspaceAttachmentBinding
	if q.Workspace != nil {
		workspace = &q.Workspace.Pin.Plan.Binding
	}
	if err := intent.ValidateActorWorkspaceBinding(workspace); err != nil {
		return err
	}
	for _, r := range []struct {
		actual ownership.Receipt
		digest string
	}{{q.Init, intent.InitReceiptSHA256}, {q.Cgroup, intent.CgroupReceiptSHA256}, {q.Rootfs, intent.RootfsReceiptSHA256}, {q.Executor.Pin, intent.Actor.PinSHA256}, {q.Executor.Bundle, intent.Actor.BundleSHA256}, {q.Storage.Snapshot, intent.Actor.SnapshotSHA256}, {q.Storage.Overlay, intent.Actor.OverlaySHA256}} {
		digest, err := ownership.OriginalReceiptDigest(r.actual)
		if err != nil || digest != r.digest {
			return errors.Join(errors.New("actor I/O proposal changed original receipt"), err)
		}
	}
	return nil
}

// AdmitIO persists the actual plan on the daemon before acknowledging any
// kernel effect. A replay of an existing intent can only read back its seal.
func (client *StorageActorClient) AdmitIO(ctx context.Context, q providerapi.IOAdmissionRequest, persist func(ownership.IOIntent) error) (ownership.Receipt, error) {
	return client.exchangeActorIO(ctx, "admit-io", q, persist)
}

// VerifyIO independently checks kernel settings and the original PID1 seal.
func (client *StorageActorClient) VerifyIO(ctx context.Context, q providerapi.IOAdmissionRequest) error {
	_, err := client.exchangeActorIO(ctx, "verify-io", q, nil)
	return err
}

// exchangeActorIO binds the same strongly authenticated actor connection to a
// single durable callback and rejects final success without the required plan.
func (client *StorageActorClient) exchangeActorIO(ctx context.Context, action string, q providerapi.IOAdmissionRequest, persist func(ownership.IOIntent) error) (ownership.Receipt, error) {
	var zero ownership.Receipt
	if err := q.Validate(); err != nil {
		return zero, err
	}
	if client == nil || q.Executor == nil || q.Executor.Reference.Incarnation != client.origin.Incarnation || (q.Existing == nil && (persist == nil || action != "admit-io")) {
		return zero, errors.New("actor I/O requires original supported request")
	}
	expected := q.Existing
	if expected != nil {
		if err := validateActorIOProposal(q, *expected); err != nil {
			return zero, err
		}
	}
	var checkpoint func(storageActorFrame, string) (storageActorFrame, error)
	if expected == nil {
		checkpoint = func(frame storageActorFrame, nonce string) (storageActorFrame, error) {
			var offer storageActorIOCheckpoint
			if err := decodeStorageActorAction(frame.Payload, &offer); err != nil {
				return storageActorFrame{}, err
			}
			if offer.Nonce != nonce {
				return storageActorFrame{}, errors.New("actor I/O checkpoint nonce differs")
			}
			if err := storageActorReplyMatches(frame, client.origin.Incarnation, 0, "admit-io-checkpoint", offer); err != nil {
				return storageActorFrame{}, err
			}
			if err := validateActorIOProposal(q, offer.Intent); err != nil {
				return storageActorFrame{}, err
			}
			digest, err := offer.Intent.EvidenceDigest()
			if err != nil {
				return storageActorFrame{}, err
			}
			if err := persist(offer.Intent.Clone()); err != nil {
				return storageActorFrame{}, err
			}
			expected = &offer.Intent
			body, err := json.Marshal(storageActorIOAck{nonce, digest})
			if err != nil {
				return storageActorFrame{}, err
			}
			return storageActorFrame{SchemaVersion: 1, Sequence: 1, Binding: client.origin.Incarnation, Action: "admit-io-committed", Payload: body}, nil
		}
	}
	frame, nonce, err := client.callActorCheckpoint(ctx, action, q, checkpoint)
	if err != nil {
		return zero, err
	}
	var reply storageActorRPCResponse
	if err := decodeStorageActorAction(frame.Payload, &reply); err != nil {
		return zero, err
	}
	if err := storageActorReplyMatches(frame, client.origin.Incarnation, 0, action+"-result", reply); err != nil {
		return zero, err
	}
	if expected == nil || reply.Nonce != nonce {
		return zero, errors.New("missing durable actor I/O checkpoint")
	}
	if err := providerapi.ValidateIOAdmissionReceipt(reply.Receipt, *expected); err != nil {
		return zero, err
	}
	if reply.Receipt.Adopted {
		return zero, errors.New("actor returned pre-adopted I/O receipt")
	}
	return reply.Receipt, nil
}

// dispatchActorIO requires the same live actor instance and holds its Attempt
// lock through the daemon's acknowledgement, controller mutation and readback.
func (s *storageActorServer) dispatchActorIO(action string, raw json.RawMessage, nonce string, persist func(ownership.IOIntent) error) (any, error) {
	var q providerapi.IOAdmissionRequest
	if err := decodeStorageActorAction(raw, &q); err != nil {
		return nil, err
	}
	if q.Executor == nil || (action == "verify-io" && q.Existing == nil) {
		return nil, errors.New("actor I/O request lacks original plan or binding")
	}
	a, err := s.lookupReference(q.Executor.Reference)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	r, err := a.admitActorIOLocked(s.ctx, s, q, persist)
	if err != nil {
		return nil, err
	}
	return storageActorRPCResponse{nonce, r}, nil
}

type storageActorIOCgroupResult struct {
	Nonce       string                           `json:"nonce"`
	Digest      string                           `json:"request_sha256"`
	Observation *providerapi.ResourceObservation `json:"observation,omitempty"`
	Cleanup     *providerapi.CleanupObservation  `json:"cleanup,omitempty"`
}

// ObserveIOCgroup checks the actual original cgroup lifetime after the process
// or filesystem may have been retired; it does not claim live enforcement.
func (client *StorageActorClient) ObserveIOCgroup(ctx context.Context, q providerapi.IOCgroupRequest) (providerapi.ResourceObservation, error) {
	r, err := client.callIOCgroup(ctx, "observe-io-cgroup", q)
	if err != nil {
		return providerapi.ResourceObservation{}, err
	}
	if r.Observation == nil || r.Observation.Validate() != nil || (r.Observation.Presence == providerapi.PresencePresent && r.Observation.EvidenceSHA256 != q.Cgroup.EvidenceSHA256) || r.Cleanup != nil {
		return providerapi.ResourceObservation{}, errors.New("invalid actor I/O directory observation")
	}
	return *r.Observation, nil
}

// RemoveIOCgroup removes only the original empty cgroup after PID1's confirmed
// normal closure. An uncertain removal cannot change a replacement's controls.
func (client *StorageActorClient) RemoveIOCgroup(ctx context.Context, q providerapi.IOCgroupRequest) (providerapi.CleanupObservation, error) {
	r, err := client.callIOCgroup(ctx, "remove-io-cgroup", q)
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if r.Cleanup == nil || r.Cleanup.Validate() != nil || r.Observation != nil || !r.Cleanup.After.Verified || r.Cleanup.After.Presence != providerapi.PresenceAbsent {
		return providerapi.CleanupObservation{}, errors.New("actor I/O directory lacks proved removal")
	}
	return *r.Cleanup, nil
}

// callIOCgroup verifies the original actor, nonce and whole request digest
// before returning an independent original-directory observation.
func (client *StorageActorClient) callIOCgroup(ctx context.Context, action string, q providerapi.IOCgroupRequest) (r storageActorIOCgroupResult, err error) {
	if err = q.Validate(); err != nil {
		return r, err
	}
	if client == nil || q.Intent.Actor == nil || q.Intent.Actor.Incarnation != client.origin.Incarnation {
		return r, errors.New("actor I/O cgroup epoch differs")
	}
	frame, nonce, err := client.callActorFrame(ctx, action, q)
	if err != nil {
		return r, err
	}
	if err = decodeStorageActorAction(frame.Payload, &r); err != nil {
		return r, err
	}
	if err = storageActorReplyMatches(frame, client.origin.Incarnation, 0, action+"-result", r); err != nil {
		return r, err
	}
	digest, err := storageActorRecoveryHash(q)
	if err != nil || r.Nonce != nonce || r.Digest != digest {
		return r, errors.Join(errors.New("actor I/O cgroup reply differs"), err)
	}
	return r, nil
}

// dispatchIOCgroup joins the exact pre-effect intent with the memory-owned
// birth cgroup before invoking the descriptor-checked manager cleanup path.
func (s *storageActorServer) dispatchIOCgroup(action string, raw json.RawMessage, nonce string) (any, error) {
	var q providerapi.IOCgroupRequest
	if err := decodeStorageActorAction(raw, &q); err != nil {
		return nil, err
	}
	if err := q.Validate(); err != nil {
		return nil, err
	}
	b := q.Intent.Actor
	if b == nil || s.cgroups == nil {
		return nil, errors.New("actor I/O original cgroup unavailable")
	}
	ref := providerapi.ExecutorActorReference{SchemaVersion: 1, Incarnation: b.Incarnation, BirthSHA256: b.BirthSHA256, Owner: q.Intent.Owner, SandboxID: q.Intent.SandboxID, AttemptID: q.Intent.AttemptID}
	a, err := s.lookupReference(ref)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !reflect.DeepEqual(&q.Intent, a.ioIntent) || !reflect.DeepEqual(storageActorOriginalProjection(q.Cgroup), a.birth.Cgroup) || a.unknown != nil || a.inputs == nil || ioOriginalCgroup(ioOwnershipObject(actorIOObject(a.inputs.groupID))) != ioOriginalCgroup(q.Intent.Cgroup) {
		return nil, errors.New("actor I/O cgroup original differs")
	}
	if action == actorWorkspaceIOMounts {
		return a.observeWorkspaceIOMounts(s, q, nonce)
	}
	ioOwner := IOProvider{manager: s.cgroups}
	digest, err := storageActorRecoveryHash(q)
	if err != nil {
		return nil, err
	}
	r := storageActorIOCgroupResult{Nonce: nonce, Digest: digest}
	if action == "observe-io-cgroup" {
		observed, err := ioOwner.ObserveIOCgroup(s.ctx, q)
		if err != nil {
			return nil, err
		}
		r.Observation = &observed
		return r, nil
	}
	if a.child == nil || a.child.anchor == nil || !a.child.closed || !a.child.anchor.Released() || a.retirement == nil || !a.retirement.pivot.Closed || len(a.retirement.removed) != len(storageActorCleanupOrder) {
		return nil, errors.New("actor I/O removal lacks original PID1 retirement")
	}
	if a.ioCgroupRemovalStarted {
		after, err := ioOwner.ObserveIOCgroup(s.ctx, q)
		if err != nil || !after.Verified || after.Presence != providerapi.PresenceAbsent {
			return nil, errors.Join(errors.New("original attempted I/O cgroup removal lacks confirmed absence"), err)
		}
		a.ioCgroupRemoved = true
		r.Cleanup = &providerapi.CleanupObservation{Disposition: providerapi.CleanupAlreadyAbsent, After: after}
		return r, nil
	}
	a.ioCgroupRemovalStarted = true
	cleanup, err := ioOwner.RemoveIOCgroup(s.ctx, q)
	if err != nil {
		return nil, err
	}
	a.ioCgroupRemoved = true
	r.Cleanup = &cleanup
	return r, nil
}

var _ providerapi.IOAdmission = (*StorageActorClient)(nil)
var _ providerapi.IOCgroupOwner = (*StorageActorClient)(nil)

// acknowledgeActorCheckpoint persists the daemon's original proposal first,
// then reauthenticates the same live peer before sending write authority.
// A failed Store or peer check sends no bytes to the actor.
func acknowledgeActorCheckpoint(conn io.Writer, offer storageActorFrame, nonce string, persist func(storageActorFrame, string) (storageActorFrame, error), verify func() error) error {
	ack, err := persist(offer, nonce)
	if err != nil {
		return err
	}
	if err := verify(); err != nil {
		return err
	}
	return writeStorageActorFrame(conn, ack)
}
