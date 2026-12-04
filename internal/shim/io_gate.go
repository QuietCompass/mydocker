package shim

import (
	"encoding/json"
	"errors"
	"mydocker/internal/strictjson"
)

const (
	// IOControlSchemaVersion admits only the new owner-authenticated seal action;
	// existing inspect/release/signal/rootfs requests preserve schema 1.
	IOControlSchemaVersion uint32 = 2
	// IOObservationSchemaVersion exposes immutable I/O intent even while its
	// gate remains unsealed, optionally alongside prior wall-time observations.
	IOObservationSchemaVersion uint32 = 3
)

// IOSeal is the final admission ACK binding copied policy, actual rootfs ACK and
// the provider's full durable source/cgroup effect. The shim does not infer or
// discover that effect; only its authenticated owner may submit this binding.
type IOSeal struct {
	SchemaVersion        uint32 `json:"schema_version"`
	PolicySHA256         string `json:"policy_sha256"`
	RootfsEvidenceSHA256 string `json:"rootfs_evidence_sha256"`
	BindingSHA256        string `json:"binding_sha256"`
}

// Validate requires the complete fixed admission vocabulary; digest-shaped
// values remain bindings, not independent proof that a kernel effect occurred.
func (seal IOSeal) Validate() error {
	if seal.SchemaVersion != 1 || !validDigest(seal.PolicySHA256) || !validDigest(seal.RootfsEvidenceSHA256) || !validDigest(seal.BindingSHA256) {
		return errors.New("I/O seal requires version 1 and complete canonical digests")
	}
	return nil
}

// Clone returns a detached value with no mutable references to wrapper state.
func (seal IOSeal) Clone() IOSeal { return seal }

// UnmarshalJSON rejects aliases, duplicates, nulls and missing proof fields
// before an I/O seal can enter an observation or a mutation request.
func (seal *IOSeal) UnmarshalJSON(raw []byte) error {
	type plain IOSeal
	var value plain
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	got := IOSeal(value)
	if err := got.Validate(); err != nil {
		return err
	}
	*seal = got
	return nil
}

// SealIO accepts a single rootfs-bound admission while holding the same mutex
// as Release. Exact retries return the original ACK; they never reconfigure I/O,
// unseal a gate, change owner scope or authorize a replacement process.
func (wrapper *Wrapper) SealIO(seal IOSeal) (IOSeal, error) {
	if err := seal.Validate(); err != nil {
		return IOSeal{}, newError(CodeInvalidArgument, "invalid I/O seal", err)
	}
	wrapper.mu.Lock()
	defer wrapper.mu.Unlock()
	if wrapper.runtimeClosed {
		return IOSeal{}, newError(CodeUnavailable, "init runtime closed", nil)
	}
	if wrapper.mode != ModeInit || wrapper.ioPolicy == nil || seal.PolicySHA256 != wrapper.ioPolicySHA256 {
		return IOSeal{}, newError(CodeInvalidArgument, "I/O seal differs from immutable init policy", nil)
	}
	if wrapper.rootfs == nil || wrapper.rootfsErr != nil || wrapper.rootfs.SchemaVersion != IORootfsRequestVersion || wrapper.rootfs.IODNS == nil || wrapper.rootfs.Validate() != nil || wrapper.rootfs.EvidenceSHA256 != seal.RootfsEvidenceSHA256 {
		return IOSeal{}, newError(CodeRootfsFailed, "I/O seal requires original complete rootfs ACK", nil)
	}
	if wrapper.ioSeal != nil {
		if *wrapper.ioSeal != seal {
			return IOSeal{}, newError(CodeDuplicateRequest, "I/O admission is already bound to a different effect", nil)
		}
		return wrapper.ioSeal.Clone(), nil
	}
	if wrapper.gateConsumed || wrapper.starting || wrapper.child != nil || wrapper.terminal != nil || wrapper.finalizing || wrapper.persistenceErr != nil || wrapper.quiescenceErr != nil {
		return IOSeal{}, newError(CodeAlreadyReleased, "I/O admission requires the original unused prepared gate", nil)
	}
	copy := seal.Clone()
	wrapper.ioSeal = &copy
	return copy, nil
}

// validateIOObservationScope prevents a new running state from losing its seal,
// while historical terminal restore never manufactures a live admission ACK.
func validateIOObservationScope(observation Observation) error {
	if observation.IOPolicySHA256 == "" {
		if observation.IOSeal != nil {
			return errors.New("I/O seal lacks immutable policy binding")
		}
		return nil
	}
	if observation.Mode != ModeInit || !validDigest(observation.IOPolicySHA256) {
		return errors.New("I/O observation requires init and canonical policy binding")
	}
	if observation.IOSeal == nil {
		if observation.State == StateStarting || observation.State == StateRunning {
			return errors.New("active I/O observation lacks final admission seal")
		}
		return nil
	}
	if err := observation.IOSeal.Validate(); err != nil {
		return err
	}
	if observation.IOSeal.PolicySHA256 != observation.IOPolicySHA256 || observation.Rootfs == nil || observation.Rootfs.SchemaVersion != IORootfsRequestVersion || observation.Rootfs.IODNS == nil || observation.IOSeal.RootfsEvidenceSHA256 != observation.Rootfs.EvidenceSHA256 {
		return errors.New("I/O seal differs from original policy or rootfs ACK")
	}
	return nil
}

// UnmarshalJSON preserves the old private action vocabulary even for explicit
// null and requires schema 2 only for the complete new seal request.
func (request *ControlRequest) UnmarshalJSON(raw []byte) error {
	type plain ControlRequest
	var value plain
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if _, exists := fields["io_seal"]; exists && value.SchemaVersion != IOControlSchemaVersion {
		return errors.New("legacy control request forbids I/O seal vocabulary")
	}
	got := ControlRequest(value)
	if got.SchemaVersion == IOControlSchemaVersion || got.Action == ActionSealIO {
		if err := got.Validate(); err != nil {
			return err
		}
	}
	*request = got
	return nil
}

// UnmarshalJSON keeps old response bytes readable but rejects new seal fields
// in schema 1 and unsupported result alternatives in the schema 2 envelope.
func (response *ControlResponse) UnmarshalJSON(raw []byte) error {
	type plain ControlResponse
	var value plain
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if _, exists := fields["io_seal"]; exists && value.SchemaVersion != IOControlSchemaVersion {
		return errors.New("legacy control response forbids I/O seal vocabulary")
	}
	got := ControlResponse(value)
	if got.SchemaVersion == IOControlSchemaVersion {
		if err := got.Validate(); err != nil {
			return err
		}
	}
	*response = got
	return nil
}
