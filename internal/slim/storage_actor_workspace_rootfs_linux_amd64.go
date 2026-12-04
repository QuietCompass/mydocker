//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

const storageActorObserveWorkspaceRoot = "observe-workspace-rootfs"

type storageActorWorkspaceRootReply struct {
	Nonce         string                                 `json:"nonce"`
	RequestSHA256 string                                 `json:"request_sha256"`
	Observation   providerapi.WorkspaceRootfsObservation `json:"observation"`
}

// ObserveWorkspaceRootfs obtains the original wrapper's preparation over the
// authenticated actor connection. A former incarnation or different birth
// cannot certify the mount target or supply a substitute rootfs checkpoint.
func (client *StorageActorClient) ObserveWorkspaceRootfs(ctx context.Context, q providerapi.WorkspaceRootfsObservationRequest) (providerapi.WorkspaceRootfsObservation, error) {
	var zero providerapi.WorkspaceRootfsObservation
	if err := q.Validate(); err != nil {
		return zero, err
	}
	if client == nil {
		return zero, errors.New("Workspace rootfs actor unavailable")
	}
	if _, err := storageActorReferenceFromInit(client.origin.Incarnation, q.Preparation.Process); err != nil {
		return zero, err
	}
	digest, err := storageActorRecoveryHash(q)
	if err != nil {
		return zero, err
	}
	frame, nonce, err := client.callActorFrame(ctx, storageActorObserveWorkspaceRoot, q)
	if err != nil {
		return zero, err
	}
	var r storageActorWorkspaceRootReply
	if err := decodeStorageActorAction(frame.Payload, &r); err != nil {
		return zero, err
	}
	if err := storageActorReplyMatches(frame, client.origin.Incarnation, 0, storageActorObserveWorkspaceRoot+"-result", r); err != nil {
		return zero, err
	}
	if r.Nonce != nonce || r.RequestSHA256 != digest {
		return zero, errors.New("Workspace rootfs reply belongs to another request")
	}
	if err := r.Observation.ValidateFor(q); err != nil {
		return zero, err
	}
	return r.Observation.Clone(), nil
}

// observeWorkspaceRootfs authenticates the pending original receipts and their
// held owner before querying PID1. The reply preserves the preparation-time
// empty target inventory; mount existence has a separate live inspection.
func (s *storageActorServer) observeWorkspaceRootfs(raw json.RawMessage, nonce string) (any, error) {
	var q providerapi.WorkspaceRootfsObservationRequest
	if err := decodeStorageActorAction(raw, &q); err != nil {
		return nil, err
	}
	if err := q.Validate(); err != nil {
		return nil, err
	}
	p := q.Preparation
	ref, err := storageActorReferenceFromInit(s.journal.origin.Incarnation, p.Process)
	if err != nil {
		return nil, err
	}
	a, err := s.lookupReference(ref)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.unknown != nil || a.retirement != nil || a.cancelFence != nil || a.child == nil || a.process == nil || a.inputs == nil || a.artifacts == nil || a.finalObservation.Rootfs.Workspace == nil || a.birth.WorkspaceIntent == nil || p.Bundle == nil {
		return nil, errors.New("original Workspace rootfs owner unavailable")
	}
	for _, r := range []ownership.Receipt{p.Process, p.PID, p.Mount, *p.Bundle, q.Receipt} {
		if r.Adopted {
			return nil, errors.New("Workspace rootfs preparation requires pending receipts")
		}
		if err := a.originalCleanupReceipt(r); err != nil {
			return nil, err
		}
	}
	var cfg shim.RuntimeConfig
	if err := decodeStorageActorAction(a.bundleResult.Configuration, &cfg); err != nil {
		return nil, err
	}
	if cfg.Validate() != nil || cfg.WrapperEvidence != a.finalReceipt.Attributes["wrapper_evidence_sha256"] || !reflect.DeepEqual(cfg.Workspace, p.Workspace) || p.AttemptID != a.birth.AttemptID || !reflect.DeepEqual(a.birth.DNS, p.DNS) || !reflect.DeepEqual(a.birth.RootfsView, p.RootfsView) {
		return nil, errors.New("original Workspace config differs from request")
	}
	if err := a.verifyActionOriginals(s.ctx); err != nil {
		return nil, err
	}
	observation, err := a.inspectForRetirement(s.ctx)
	if err != nil {
		return nil, err
	}
	if observation.State != shim.StatePrepared || observation.Rootfs == nil || observation.Rootfs.Workspace == nil {
		return nil, errors.New("Workspace rootfs readback requires the prepared original wrapper")
	}
	if err := a.inspectFinalView(s.ctx); err != nil {
		return nil, err
	}
	root, err := ownership.EvidenceDigest(q.Receipt)
	if err != nil {
		return nil, err
	}
	actual := providerapi.WorkspaceRootfsObservation{RootfsReceiptSHA256: root, RootfsPreparationSHA256: observation.Rootfs.EvidenceSHA256, Actual: observation.Rootfs.Workspace.Clone()}
	if err := actual.ValidateFor(q); err != nil {
		return nil, err
	}
	digest, err := storageActorRecoveryHash(q)
	if err != nil {
		return nil, err
	}
	if err := a.verifyActionOriginals(s.ctx); err != nil {
		return nil, err
	}
	return storageActorWorkspaceRootReply{Nonce: nonce, RequestSHA256: digest, Observation: actual}, nil
}

var _ providerapi.WorkspaceRootfsObserver = (*StorageActorClient)(nil)
