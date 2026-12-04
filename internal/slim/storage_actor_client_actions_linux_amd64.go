//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/strictjson"
)

const (
	actorObserve = "observe-attempt"
	actorRelease = "release-start-gate"
	actorSignal  = "signal-verified"
)

// storageActorAction carries exactly one original public request to its live actor.
type storageActorAction struct {
	Reference providerapi.ExecutorActorReference `json:"reference"`
	Observe   *providerapi.OwnedReceiptRequest   `json:"observe,omitempty"`
	Release   *providerapi.ReleaseGateRequest    `json:"release,omitempty"`
	Signal    *providerapi.SignalRequest         `json:"signal,omitempty"`
}

// storageActorActionResult keeps the wrapper's actual response, including
// typed failures. A signal delivery also identifies the observed original child.
type storageActorActionResult struct {
	Nonce         string                `json:"nonce"`
	RequestSHA256 string                `json:"request_sha256"`
	Final         ownership.Receipt     `json:"final"`
	Control       *shim.ControlResponse `json:"control,omitempty"`
	Retired       *shim.Observation     `json:"retired_observation,omitempty"`
	Subject       *shim.Observation     `json:"subject,omitempty"`
	GateReleased  bool                  `json:"gate_released,omitempty"`
}

// control constructs the exact wrapper mutation key on both peers. Inspect
// stays read-only, Release is unique per Gate, and Kill reuses the durable step.
func (call storageActorAction) control(action, nonce string) (shim.ControlRequest, ownership.Receipt, error) {
	var req shim.ControlRequest
	var process ownership.Receipt
	req.SchemaVersion = shim.SchemaVersion
	var err error
	switch {
	case action == actorObserve && call.Observe != nil && call.Release == nil && call.Signal == nil:
		process = call.Observe.Receipt
		err = call.Observe.ValidateFor(ownership.ProviderLinux, ownership.KindInitProcess)
		req.Action, req.RequestID = shim.ActionInspect, "inspect-"+nonce
	case action == actorRelease && call.Release != nil && call.Observe == nil && call.Signal == nil:
		process = call.Release.Process
		err = call.Release.Validate()
		if !process.Adopted || !call.Release.Gate.Adopted || !call.Release.Rootfs.Adopted || !call.Release.Cgroup.Adopted {
			return req, process, errors.New("actor Release requires the adopted Attempt inventory")
		}
		req.Action, req.RequestID = shim.ActionRelease, "release-"+call.Release.Gate.EvidenceSHA256
	case action == actorSignal && call.Signal != nil && call.Release == nil && call.Observe == nil:
		process = call.Signal.Process
		err = call.Signal.Validate()
		if !process.Adopted {
			return req, process, errors.New("actor Signal requires the adopted init receipt")
		}
		if err == nil {
			req.RequestID, err = deterministicSignalRequestID(*call.Signal)
		}
		req.Action, req.Signal = shim.ActionSignal, shim.Signal(call.Signal.Signal)
	default:
		return req, process, errors.New("actor control action and request differ")
	}
	req.Owner = process.Owner
	return req, process, errors.Join(err, req.Validate())
}

// ObserveAttempt returns an actual fresh wrapper observation after the actor
// has verified its original child, cgroup and finalized config.
func (client *StorageActorClient) ObserveAttempt(ctx context.Context, request providerapi.OwnedReceiptRequest) (shim.Observation, error) {
	result, err := client.callAction(ctx, actorObserve, storageActorAction{Observe: &request}, request.Receipt)
	if err != nil {
		return shim.Observation{}, err
	}
	if result.Retired != nil {
		return result.Retired.Clone(), nil
	}
	return result.Control.Observation.Clone(), nil
}

// ReleaseStartGate accepts the real wrapper response only after the actor
// has synchronized the original gate's released state.
func (client *StorageActorClient) ReleaseStartGate(ctx context.Context, request providerapi.ReleaseGateRequest) (providerapi.ResourceObservation, error) {
	_, err := client.callAction(ctx, actorRelease, storageActorAction{Release: &request}, request.Process)
	if err != nil {
		return providerapi.ResourceObservation{}, err
	}
	return presentObservation(request.Gate), nil
}

// SignalVerified preserves the shim's first verified delivery time across
// retries of the same operation and signal step, even after workload exit.
func (client *StorageActorClient) SignalVerified(ctx context.Context, request providerapi.SignalRequest) (providerapi.SignalObservation, error) {
	result, err := client.callAction(ctx, actorSignal, storageActorAction{Signal: &request}, request.Process)
	if err != nil {
		return providerapi.SignalObservation{}, err
	}
	d := result.Control.Delivery
	observed := providerapi.SignalObservation{Signal: request.Signal, Delivered: d.Delivered, DeliveredAt: d.DeliveredAt, IdentityEvidenceSHA256: d.EvidenceSHA256}
	return observed, observed.Validate()
}

// callAction authenticates the same actor before and after transport and
// validates the entire request/response binding without retrying an effect.
func (client *StorageActorClient) callAction(ctx context.Context, action string, call storageActorAction, process ownership.Receipt) (storageActorActionResult, error) {
	var result storageActorActionResult
	if client == nil {
		return result, errors.New("missing original actor client")
	}
	ref, err := storageActorReferenceFromInit(client.origin.Incarnation, storageActorOriginalProjection(process))
	if err != nil {
		return result, err
	}
	call.Reference = ref
	if _, _, err := call.control(action, ref.Incarnation); err != nil {
		return result, err
	}
	frame, nonce, err := client.callOriginalFrame(ctx, action, call, ref)
	if err != nil {
		return result, err
	}
	if err := decodeStorageActorAction(frame.Payload, &result); err != nil {
		return storageActorActionResult{}, err
	}
	if err := result.validate(call, action, nonce); err != nil {
		return storageActorActionResult{}, err
	}
	if result.Control != nil && result.Control.Error != nil {
		failure := result.Control.Error
		switch {
		case failure.Code == shim.CodeUnavailable:
			return storageActorActionResult{}, providerapi.MarkObservationUnavailable(failure)
		case failure.Code == shim.CodeNotRunning && action == actorSignal && result.Control.RequestID != "inspect-"+nonce:
			return storageActorActionResult{}, fmt.Errorf("%w: %w", providerapi.ErrProcessNotRunning, failure)
		}
		return storageActorActionResult{}, failure
	}
	return result, nil
}

// decodeStorageActorAction checks strict canonical JSON so additional or
// omitted scope fields cannot disappear across the two control boundaries.
func decodeStorageActorAction(raw json.RawMessage, value any) error {
	if err := strictjson.Decode(raw, value); err != nil {
		return err
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errors.Join(errors.New("actor control payload is not canonical"), err)
	}
	return nil
}

// validate joins the transport nonce, original request and actual finalized
// wrapper receipt before interpreting any observation or signal acknowledgement.
func (result storageActorActionResult) validate(call storageActorAction, action, nonce string) error {
	req, process, err := call.control(action, nonce)
	if err != nil {
		return err
	}
	ref, err := storageActorReferenceFromInit(call.Reference.Incarnation, storageActorOriginalProjection(process))
	if err != nil || ref != call.Reference {
		return errors.Join(errors.New("actor control reference differs"), err)
	}
	digest, err := ownership.EvidenceDigest(call)
	if err != nil || !validDigest(nonce) || result.Nonce != nonce || result.RequestSHA256 != digest {
		return errors.Join(errors.New("actor control response request differs"), err)
	}
	final := result.Final
	attrs := final.Attributes
	if err := requireStorageActorReceipt(final, final); err != nil {
		return err
	}
	if final.Adopted || final.Owner != ref.Owner || final.Provider != ownership.ProviderLinux || final.Kind != ownership.KindRootfsMount || attrs["profile"] != "namespace-executor-v1" || attrs["actor_incarnation"] != ref.Incarnation || attrs["actor_birth_sha256"] != ref.BirthSHA256 || attrs["sandbox_id"] != string(ref.SandboxID) || attrs["attempt_id"] != string(ref.AttemptID) || !validDigest(attrs["component_sha256"]) || !validDigest(attrs["wrapper_evidence_sha256"]) || !validDigest(attrs["rootfs_evidence_sha256"]) || (call.Release != nil && !reflect.DeepEqual(final, storageActorOriginalProjection(call.Release.Rootfs))) {
		return errors.New("actor control finalized receipt differs")
	}
	if result.Retired != nil {
		if action != actorObserve || result.Control != nil || result.Subject != nil || result.GateReleased || (result.Retired.State != shim.StatePrepared && result.Retired.State != shim.StateTerminal) {
			return errors.New("retired actor result must contain only the original final observation")
		}
		return validateStorageActorScope(*result.Retired, ref, final)
	}
	response := result.Control
	if response == nil {
		return errors.New("actor lacks original control response")
	}
	if err := response.Validate(); err != nil {
		return err
	}
	inspectID := "inspect-" + nonce
	if response.SchemaVersion != shim.SchemaVersion || (response.RequestID != req.RequestID && response.RequestID != inspectID) {
		return errors.New("actor wrapper reply correlation differs")
	}
	if response.Error != nil {
		if result.GateReleased || result.Subject != nil {
			return errors.New("actor wrapper failure carries success evidence")
		}
		return nil
	}
	if result.GateReleased != (action == actorRelease) {
		return errors.New("actor gate durability differs from action")
	}
	if action == actorSignal {
		if response.RequestID != req.RequestID || response.Delivery == nil || response.Delivery.Signal != req.Signal || result.Subject == nil {
			return errors.New("actor delivery changed its request or lacks observed child")
		}
		if err := validateStorageActorScope(*result.Subject, ref, final); err != nil {
			return err
		}
		var child *shim.ChildIdentity
		if result.Subject.State == shim.StateRunning {
			child = result.Subject.Child
		} else if result.Subject.Terminal != nil && result.Subject.Terminal.ChildExit != nil {
			child = &result.Subject.Terminal.ChildExit.Identity
		}
		if child == nil || *child != response.Delivery.Identity {
			return errors.New("actor delivery changed the observed workload child")
		}
		return nil
	}
	if result.Subject != nil || response.Observation == nil || (action == actorRelease && response.Observation.State == shim.StatePrepared) {
		return errors.New("actor returned an invalid observation for the requested action")
	}
	return validateStorageActorScope(*response.Observation, ref, final)
}

// validateStorageActorScope compares the wrapper's real rootfs and immutable
// config with its finalized receipt; valid hashes for another scope are rejected.
func validateStorageActorScope(obs shim.Observation, ref providerapi.ExecutorActorReference, final ownership.Receipt) error {
	if err := obs.Validate(); err != nil {
		return err
	}
	if obs.Mode != shim.ModeInit || obs.Owner != ref.Owner || obs.SandboxID != ref.SandboxID || obs.ContainerID != domain.ContainerID(ref.Owner.Target.ID) || obs.AttemptID != ref.AttemptID || obs.WrapperEvidence != final.Attributes["wrapper_evidence_sha256"] || obs.Rootfs == nil || obs.Rootfs.EvidenceSHA256 != final.Attributes["rootfs_evidence_sha256"] {
		return errors.New("actor wrapper observation changed finalized scope")
	}
	return nil
}

// storageActorOriginalProjection removes only lifecycle's adoption flag from a
// value copy. Callers validate the actual request phase and retain its unmodified
// receipts for attachment, request hashing and transport correlation.
func storageActorOriginalProjection(receipt ownership.Receipt) ownership.Receipt {
	receipt.Adopted = false
	return receipt
}
