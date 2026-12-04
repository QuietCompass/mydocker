//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

// storageActorInspectReply correlates private read-only evidence with the complete
// requested receipt, including its adoption state, and this connection's nonce.
type storageActorInspectReply struct {
	Nonce         string                              `json:"nonce"`
	RequestSHA256 string                              `json:"request_sha256"`
	Reference     *providerapi.ExecutorActorReference `json:"reference,omitempty"`
	Observation   providerapi.ResourceObservation     `json:"observation"`
}

// inspectRequestDigest validates the closed actor vocabulary before selecting a
// retained owner. IO admission has its own manager and inspection protocol.
func inspectRequestDigest(r providerapi.OwnedReceiptRequest) (string, error) {
	if err := r.ValidateFor(r.Receipt.Provider, ownership.KindStartGate, ownership.KindStreams, ownership.KindAttemptCgroup, ownership.KindInitProcess, ownership.KindMountNamespace, ownership.KindPIDNamespace, ownership.KindMountNamespacePin, ownership.KindBundle, ownership.KindSnapshot, ownership.KindOverlayMount, ownership.KindRootfsMount); err != nil {
		return "", err
	}
	return ownership.EvidenceDigest(r)
}

// InspectResource asks only the authenticated live actor to resolve the original
// owner and inspect the underlying resource. Shared pre-birth receipts carry no
// actor reference of their own and cannot authorize reconstructing an Attempt.
func (client *StorageActorClient) InspectResource(ctx context.Context, r providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, error) {
	digest, err := inspectRequestDigest(r)
	if err != nil {
		return providerapi.ResourceObservation{}, err
	}
	frame, nonce, err := client.callActorFrame(ctx, "inspect-resource", r)
	if err != nil {
		return providerapi.ResourceObservation{}, err
	}
	return validateStorageActorInspectReply(frame, nonce, digest, client.origin.Incarnation, r)
}

// validateStorageActorInspectReply rejects foreign births, changed requests and
// a positive observation with a different evidence digest.
func validateStorageActorInspectReply(frame storageActorFrame, nonce, digest, incarnation string, r providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, error) {
	var zero providerapi.ResourceObservation
	var reply storageActorInspectReply
	if err := strictjson.Decode(frame.Payload, &reply); err != nil {
		return zero, err
	}
	canonical, err := json.Marshal(reply)
	if err != nil || !bytes.Equal(canonical, frame.Payload) || frame.SchemaVersion != 1 || frame.Action != "inspect-resource-result" || frame.Binding != incarnation || frame.Sequence != 0 || frame.Failure != "" || reply.Nonce != nonce || reply.RequestSHA256 != digest {
		return zero, errors.New("actor inspection reply changed connection or receipt")
	}
	o, ref := reply.Observation, reply.Reference
	if err := o.Validate(); err != nil {
		return zero, err
	}
	if ref == nil {
		if o.Presence != providerapi.PresenceUnknown {
			return zero, errors.New("actor inspection lacks original owner")
		}
		return o, nil
	}
	if ref.SchemaVersion != 1 || ref.Incarnation != incarnation || ref.Owner != r.Owner || !validDigest(ref.BirthSHA256) || ref.SandboxID.Validate() != nil || ref.AttemptID.Validate() != nil {
		return zero, errors.New("actor inspection returned another original")
	}
	for name, value := range map[string]string{"actor_incarnation": incarnation, "actor_birth_sha256": ref.BirthSHA256, "sandbox_id": string(ref.SandboxID), "attempt_id": string(ref.AttemptID)} {
		if expected, set := r.Receipt.Attributes[name]; set && expected != value {
			return zero, errors.New("actor inspection scope differs from original receipt")
		}
	}
	if o.Presence == providerapi.PresencePresent && o.EvidenceSHA256 != r.Receipt.EvidenceSHA256 {
		return zero, errors.New("actor inspected a different resource")
	}
	return o, nil
}

// inspectResourceResponse uses the complete original OwnerKey in the bounded
// in-memory registry. Missing history or an unavailable owner proves no absence.
func (server *storageActorServer) inspectResourceResponse(raw json.RawMessage, nonce string) (any, error) {
	var r providerapi.OwnedReceiptRequest
	if err := strictjson.Decode(raw, &r); err != nil {
		return nil, err
	}
	digest, err := inspectRequestDigest(r)
	if err != nil {
		return nil, err
	}
	if err := server.verifyOriginalHistory(); err != nil {
		return nil, err
	}
	server.mu.Lock()
	attempt := server.attempts[r.Owner.Token]
	server.mu.Unlock()
	reply := storageActorInspectReply{Nonce: nonce, RequestSHA256: digest}
	if attempt == nil {
		reply.Observation = providerapi.ResourceObservation{Presence: providerapi.PresenceUnknown, Reason: "original actor attempt unavailable"}
		return reply, nil
	}
	ref := attempt.reference
	if ref.Owner != r.Owner || ref.ValidateFor(server.journal.origin.Incarnation, attempt.birth) != nil {
		return nil, errors.New("actor inspection original birth changed")
	}
	reply.Reference = &ref
	reply.Observation, err = attempt.inspectOriginalResource(server.ctx, server, r.Receipt)
	if err != nil {
		return nil, err
	}
	return reply, server.verifyOriginalHistory()
}

// inspectOriginalResource serializes discovery with effect publication and
// teardown. Uncertain reads never return a verified observation.
func (a *storageActorAttempt) inspectOriginalResource(ctx context.Context, server *storageActorServer, receipt ownership.Receipt) (providerapi.ResourceObservation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.inspectOriginalResourceLocked(ctx, server, receipt)
}

// inspectOriginalResourceLocked checks the exact adoption and live observation
// while its caller holds the original attempt lock across the request.
func (a *storageActorAttempt) inspectOriginalResourceLocked(ctx context.Context, server *storageActorServer, receipt ownership.Receipt) (providerapi.ResourceObservation, error) {
	if a == nil || server == nil || ctx == nil || ctx.Err() != nil || receipt.Owner != a.birth.Owner || receipt.Validate() != nil {
		return providerapi.ResourceObservation{}, errors.New("original resource inspection request unavailable")
	}
	if a.unknown != nil {
		return providerapi.ResourceObservation{Presence: providerapi.PresenceUnknown, Reason: "original actor attempt is uncertain"}, nil
	}
	if receipt.Adopted && a.cancelFence != nil {
		return providerapi.ResourceObservation{}, errors.New("adopted receipt conflicts with fenced actor acquisition")
	}
	if receipt.Kind == ownership.KindAttemptCgroup {
		original := a.birth.Cgroup.Clone()
		if receipt.Adopted {
			var err error
			original, err = original.Adopt()
			if err != nil {
				return providerapi.ResourceObservation{}, err
			}
		}
		if !reflect.DeepEqual(original, receipt) {
			return providerapi.ResourceObservation{}, errors.New("actor inspection changed original cgroup receipt")
		}
	} else if err := a.originalCleanupReceipt(receipt); err != nil {
		return providerapi.ResourceObservation{}, err
	}
	present, err := a.readResourcePresence(ctx, server, receipt.Kind)
	if err != nil {
		return providerapi.ResourceObservation{Presence: providerapi.PresenceUnknown, Reason: "original resource readback: " + err.Error()}, nil
	}
	if !present {
		return providerapi.ResourceObservation{Presence: providerapi.PresenceAbsent, Verified: true}, nil
	}
	return providerapi.ResourceObservation{Presence: providerapi.PresencePresent, Verified: true, EvidenceSHA256: receipt.EvidenceSHA256}, nil
}
