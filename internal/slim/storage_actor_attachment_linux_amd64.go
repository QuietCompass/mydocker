//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

// storageActorAttachmentRequest adds a live-incarnation route to the original
// domain receipt pair. It grants no permission to migrate a process.
type storageActorAttachmentRequest struct {
	Reference providerapi.ExecutorActorReference `json:"reference"`
	Request   providerapi.AttachProcessRequest   `json:"request"`
}

// storageActorAttachmentResponse carries the existing typed membership result
// only after an actual original clone/cgroup readback and connection binding.
type storageActorAttachmentResponse struct {
	Nonce       string                            `json:"nonce"`
	Observation providerapi.AttachmentObservation `json:"observation"`
}

// storageActorReferenceFromInit derives routing data, not authority, from an
// immutable newborn receipt. The server must still match its retained original.
func storageActorReferenceFromInit(incarnation string, receipt ownership.Receipt) (providerapi.ExecutorActorReference, error) {
	reference := providerapi.ExecutorActorReference{SchemaVersion: 1, Incarnation: incarnation, Owner: receipt.Owner, SandboxID: domain.SandboxID(receipt.Attributes["sandbox_id"]), AttemptID: domain.AttemptID(receipt.Attributes["attempt_id"]), BirthSHA256: receipt.Attributes["actor_birth_sha256"]}
	if receipt.Validate() != nil || receipt.Provider != ownership.ProviderLinux || receipt.Kind != ownership.KindInitProcess || receipt.Adopted || receipt.Attributes["profile"] != "executor-newborn-v1" || receipt.Attributes["actor_incarnation"] != incarnation || !validDigest(incarnation) || !validDigest(reference.BirthSHA256) || reference.SandboxID.Validate() != nil || reference.AttemptID.Validate() != nil {
		return providerapi.ExecutorActorReference{}, errors.New("actor original Init routing differs")
	}
	if err := requireStorageActorReceipt(receipt, receipt); err != nil {
		return providerapi.ExecutorActorReference{}, err
	}
	return reference, nil
}

// ConfirmCgroup verifies the already cgroup-at-fork child through its original
// actor. It never invokes AttachProcess or writes a numeric PID to cgroup.procs.
func (client *StorageActorClient) ConfirmCgroup(ctx context.Context, request providerapi.AttachProcessRequest) (providerapi.AttachmentObservation, error) {
	if client == nil {
		return providerapi.AttachmentObservation{}, errors.New("actor client unavailable")
	}
	if err := request.Validate(); err != nil {
		return providerapi.AttachmentObservation{}, err
	}
	reference, err := storageActorReferenceFromInit(client.origin.Incarnation, storageActorOriginalProjection(request.Process))
	if err != nil {
		return providerapi.AttachmentObservation{}, err
	}
	response, nonce, err := client.callOriginalFrame(ctx, "confirm-cgroup", storageActorAttachmentRequest{reference, request}, reference)
	if err != nil {
		return providerapi.AttachmentObservation{}, err
	}
	return validateStorageActorAttachmentResponse(response, nonce, reference, request)
}

// validateStorageActorAttachmentResponse rejects crossed or rechecksummed
// receipt pairs after peer authentication and all temporary transport closes.
func validateStorageActorAttachmentResponse(frame storageActorFrame, nonce string, reference providerapi.ExecutorActorReference, request providerapi.AttachProcessRequest) (providerapi.AttachmentObservation, error) {
	var response storageActorAttachmentResponse
	if err := strictjson.Decode(frame.Payload, &response); err != nil {
		return providerapi.AttachmentObservation{}, err
	}
	canonical, err := json.Marshal(response)
	if err != nil || !bytes.Equal(canonical, frame.Payload) || response.Nonce != nonce || frame.SchemaVersion != 1 || frame.Binding != reference.Incarnation || frame.Sequence != 0 || frame.Action != "confirm-cgroup-result" || frame.Failure != "" {
		return providerapi.AttachmentObservation{}, errors.New("actor attachment response binding differs")
	}
	if err := response.Observation.ValidateFor(request); err != nil {
		return providerapi.AttachmentObservation{}, err
	}
	return response.Observation, nil
}

// confirmCgroup reads the held cgroup and original clone on both sides of the
// membership check. Finalized Attempts admit the exact original Create or
// adopted inventory while workloads may occupy the same cgroup.
func (attempt *storageActorAttempt) confirmCgroup(ctx context.Context, request storageActorAttachmentRequest) (_ providerapi.AttachmentObservation, resultErr error) {
	if attempt == nil || ctx == nil {
		return providerapi.AttachmentObservation{}, errors.New("actor attachment owner unavailable")
	}
	attempt.mu.Lock()
	defer attempt.mu.Unlock()
	if attempt.cancelFence != nil || attempt.retirement != nil {
		return providerapi.AttachmentObservation{}, errors.New("actor acquisition fenced by cancellation")
	}
	if err := request.Reference.ValidateFor(attempt.reference.Incarnation, attempt.birth); err != nil {
		return providerapi.AttachmentObservation{}, err
	}
	if err := request.Request.Validate(); err != nil {
		return providerapi.AttachmentObservation{}, err
	}
	if request.Request.Process.Adopted != request.Request.Cgroup.Adopted {
		return providerapi.AttachmentObservation{}, errors.New("actor attachment crosses lifecycle phases")
	}
	if err := requireStorageActorReceipt(storageActorOriginalProjection(request.Request.Process), attempt.init); err != nil {
		return providerapi.AttachmentObservation{}, err
	}
	if request.Request.Owner != attempt.birth.Owner || !reflect.DeepEqual(storageActorOriginalProjection(request.Request.Cgroup), attempt.birth.Cgroup) {
		return providerapi.AttachmentObservation{}, errors.New("actor attachment changed original cgroup receipt")
	}
	if attempt.unknown != nil {
		return providerapi.AttachmentObservation{}, errors.Join(errors.New("actor attachment unknown"), attempt.unknown)
	}
	if !request.Request.Process.Adopted && attempt.artifacts != nil && attempt.artifacts.records[0].State != artifactStateClosed {
		return providerapi.AttachmentObservation{}, errors.New("unadopted cgroup observation follows Create")
	}
	if request.Request.Process.Adopted && attempt.finalReceipt.EvidenceSHA256 == "" {
		return providerapi.AttachmentObservation{}, errors.New("actor adopted cgroup attachment precedes Finalize")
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
		return providerapi.AttachmentObservation{}, err
	}
	child := attempt.child
	child.mu.Lock()
	defer child.mu.Unlock()
	if child.finalized {
		if child.closed || child.cancelAttempted || child.uncertain != nil || child.anchor == nil || attempt.finalReceipt.EvidenceSHA256 == "" || attempt.artifacts == nil {
			return providerapi.AttachmentObservation{}, errors.New("actor finalized attachment unavailable or past Create")
		}
		if _, err := attempt.controlConfiguration(); err != nil {
			return providerapi.AttachmentObservation{}, err
		}
		if err := attempt.verifyActionOriginals(ctx); err != nil {
			return providerapi.AttachmentObservation{}, err
		}
		return providerapi.NewAttachmentObservation(request.Request)
	}
	if child.anchor == nil || child.uncertain != nil || child.closed || child.finalized || child.cancelAttempted || child.sequence != 1 {
		return providerapi.AttachmentObservation{}, errors.New("actor attachment newborn gate changed")
	}
	if _, ended, err := child.anchor.ObserveExit(ctx); err != nil || ended {
		return providerapi.AttachmentObservation{}, errors.Join(errors.New("actor original init ended"), err)
	}
	if err := attempt.inputs.verify(ctx, child.anchor.Identity().PID); err != nil {
		return providerapi.AttachmentObservation{}, err
	}
	if _, ended, err := child.anchor.ObserveExit(ctx); err != nil || ended {
		return providerapi.AttachmentObservation{}, errors.Join(errors.New("actor original init changed during readback"), err)
	}
	return providerapi.NewAttachmentObservation(request.Request)
}
