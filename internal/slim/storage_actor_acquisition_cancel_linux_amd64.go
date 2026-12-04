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

type storageActorCancelResponse struct {
	Nonce       string                                           `json:"nonce"`
	Observation providerapi.ExecutorAcquisitionClosedObservation `json:"observation"`
}

// CancelPendingCreate requests durable closure of this exact rollback's
// acquisition. The authenticated reply cannot substitute for resource cleanup.
func (client *StorageActorClient) CancelPendingCreate(ctx context.Context, request providerapi.ExecutorCancelRequest) (providerapi.ExecutorAcquisitionClosedObservation, error) {
	var zero providerapi.ExecutorAcquisitionClosedObservation
	if client == nil {
		return zero, errors.New("missing storage actor client")
	}
	if err := request.Validate(); err != nil {
		return zero, err
	}
	birth := request.Birth
	digest, err := birth.EvidenceDigest()
	if err != nil {
		return zero, err
	}
	ref := providerapi.ExecutorActorReference{SchemaVersion: 1, Incarnation: client.origin.Incarnation, Owner: birth.Owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, BirthSHA256: digest}
	if request.Reference != nil && *request.Reference != ref {
		return zero, errors.New("cancellation belongs to another actor")
	}
	frame, nonce, err := client.callOriginalFrame(ctx, "cancel-acquisition", request, ref)
	if err != nil {
		return zero, err
	}
	var reply storageActorCancelResponse
	if err := strictjson.Decode(frame.Payload, &reply); err != nil {
		return zero, err
	}
	canonical, err := json.Marshal(reply)
	if err != nil || !bytes.Equal(canonical, frame.Payload) || reply.Nonce != nonce || frame.SchemaVersion != 1 || frame.Sequence != 0 || frame.Binding != ref.Incarnation || frame.Action != "cancel-acquisition-result" || frame.Failure != "" {
		return zero, errors.New("actor cancellation reply changed")
	}
	if err := reply.Observation.ValidateFor(request, ref.Incarnation); err != nil {
		return zero, err
	}
	return reply.Observation, nil
}

// cancelAcquisition serializes the original birth against a pre-birth cancel,
// then joins the existing creator and durably fences future acquisition RPCs.
func (server *storageActorServer) cancelAcquisition(request providerapi.ExecutorCancelRequest) (providerapi.ExecutorAcquisitionClosedObservation, error) {
	var zero providerapi.ExecutorAcquisitionClosedObservation
	digest, err := request.EvidenceDigest()
	if err != nil {
		return zero, err
	}
	var attempt *storageActorAttempt
	if request.Reference != nil {
		attempt, err = server.lookupReference(*request.Reference)
	} else {
		attempt, err = server.registerAttempt(request.Birth, false)
	}
	if err != nil {
		return zero, err
	}
	select {
	case <-server.ctx.Done():
		return zero, server.ctx.Err()
	case <-attempt.born:
	}
	attempt.mu.Lock()
	defer attempt.mu.Unlock()
	if err := attempt.reference.ValidateFor(server.journal.origin.Incarnation, request.Birth); err != nil {
		return zero, err
	}
	if attempt.unknown != nil {
		return zero, attempt.unknown
	}
	if attempt.cancelFence != nil {
		if err := request.ValidateReplay(*attempt.cancelFence); err != nil {
			return zero, err
		}
		result := attempt.cancelResult
		result.RequestSHA256 = digest
		if err := result.ValidateFor(request, attempt.reference.Incarnation); err != nil {
			return zero, err
		}
		return result, nil
	}
	for _, claimed := range request.Receipts[3:] {
		if err := attempt.checkAcquiredReceipt(claimed); err != nil {
			return zero, err
		}
	}
	original := request.Clone()
	attempt.cancelFence = &original
	if err := server.journal.append(server.ctx, &attempt.reference, "acquisition-stop", original); err != nil {
		attempt.unknown = err
		return zero, err
	}
	if attempt.source != nil {
		if err := attempt.source.settle(server.ctx); err != nil {
			attempt.unknown = err
			return zero, err
		}
	}
	// A newborn response may have been lost before Init was checkpointed.
	// When the actor has never acquired a namespace or pin, the original gated
	// PID1 can be synchronously cancelled while its bare scratch is still valid.
	if len(request.Receipts) == 3 && attempt.child != nil && len(attempt.namespaces) == 0 && attempt.rawPin == nil && attempt.source == nil {
		if err := attempt.child.cancelNewborn(server.ctx); err != nil {
			attempt.unknown = err
			return zero, err
		}
	}
	journal := server.journal
	journal.mu.Lock()
	defer journal.mu.Unlock()
	if err := journal.appendLocked(server.ctx, &attempt.reference, "acquisition-closed", digest); err != nil {
		attempt.unknown = err
		return zero, err
	}
	record := journal.records[len(journal.records)-1]
	result := providerapi.ExecutorAcquisitionClosedObservation{SchemaVersion: 1, Reference: attempt.reference, RequestSHA256: digest, JournalIndex: uint64(record.Index), JournalSHA256: record.Checksum, Phase: record.Phase}
	if err := result.ValidateFor(request, attempt.reference.Incarnation); err != nil {
		attempt.unknown = err
		return zero, err
	}
	attempt.cancelResult = result
	return result, nil
}

// checkAcquiredReceipt compares claimed stages with the live producer's actual
// publications. The caller holds the attempt lock throughout cancellation.
func (attempt *storageActorAttempt) checkAcquiredReceipt(claimed ownership.Receipt) error {
	var original ownership.Receipt
	switch claimed.Kind {
	case ownership.KindInitProcess:
		original = attempt.init
	case ownership.KindPIDNamespace, ownership.KindMountNamespace:
		original = attempt.namespaces[claimed.Kind]
	case ownership.KindMountNamespacePin:
		original = attempt.pinReceipt
	case ownership.KindSnapshot, ownership.KindOverlayMount:
		if attempt.source == nil {
			return errors.New("actor source missing for cancellation")
		}
		attempt.source.mu.Lock()
		if claimed.Kind == ownership.KindSnapshot {
			original = attempt.source.snapshotReceipt
		} else {
			original = attempt.source.overlayReceipt
		}
		attempt.source.mu.Unlock()
	case ownership.KindRootfsMount:
		original = attempt.finalReceipt
	case ownership.KindBundle:
		original = attempt.bundleResult.Receipt
	default:
		return errors.New("actor has no retained producer for claimed cancellation receipt")
	}
	if claimed.Kind == ownership.KindBundle {
		if !reflect.DeepEqual(claimed, original) {
			return errors.New("actor cancellation Bundle differs from original Builder publication")
		}
		return nil
	}
	return requireStorageActorReceipt(claimed, original)
}
