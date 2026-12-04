//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

const actorRemoveOriginalCgroup = "remove-original-cgroup"

// storageActorCleanupAction distinguishes daemon cgroup ownership from the
// private resources released in the actor's reverse acquisition sequence.
func storageActorCleanupAction(kind ownership.Kind) string {
	if kind == ownership.KindAttemptCgroup {
		return actorRemoveOriginalCgroup
	}
	return "remove-resource"
}

// storageActorCleanupResponse correlates verified absence with the actual
// operation, create receipt and connection nonce across transport retries.
type storageActorCleanupResponse struct {
	Nonce         string                         `json:"nonce"`
	RequestSHA256 string                         `json:"request_sha256"`
	Observation   providerapi.CleanupObservation `json:"observation"`
}

// RemoveResource requests one original actor's idempotent removal under the
// exact delete or rollback intent. An uncorrelated reply never proves absence.
func (client *StorageActorClient) RemoveResource(ctx context.Context, request providerapi.ExecutorCleanupRequest) (providerapi.CleanupObservation, error) {
	var zero providerapi.CleanupObservation
	digest, err := request.EvidenceDigest()
	if err != nil {
		return zero, err
	}
	action := storageActorCleanupAction(request.Resource.Receipt.Kind)
	frame, nonce, err := client.callOriginalFrame(ctx, action, request, request.Reference)
	if err != nil {
		return zero, err
	}
	var reply storageActorCleanupResponse
	if err := strictjson.Decode(frame.Payload, &reply); err != nil {
		return zero, err
	}
	canonical, err := json.Marshal(reply)
	if err != nil || !bytes.Equal(frame.Payload, canonical) || frame.SchemaVersion != 1 || frame.Action != action+"-result" || frame.Binding != request.Reference.Incarnation || frame.Sequence != 0 || frame.Failure != "" || reply.RequestSHA256 != digest || reply.Nonce != nonce {
		return zero, errors.New("Executor removal reply lost its original operation or receipt")
	}
	if err := reply.Observation.Validate(); err != nil {
		return zero, err
	}
	return reply.Observation, nil
}
