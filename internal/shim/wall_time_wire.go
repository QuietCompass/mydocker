package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/strictjson"
)

const (
	// WallTimeTerminalVersion adds actual supervision evidence without changing
	// either legacy child-exit or uncertain-start artifact bytes.
	WallTimeTerminalVersion uint32 = 3
	// WallTimeObservationVersion is selected only by a configured timed init;
	// keepers and untimed init preserve the exact v1 private protocol bytes.
	WallTimeObservationVersion uint32 = 2
)

// requireCompleteEvidenceJSON rejects missing zero/false fields and explicit
// nulls by comparing strict typed encoding with the exact decoded JSON shape.
func requireCompleteEvidenceJSON(payload []byte, value any) error {
	canonical, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var actual, expected any
	for _, item := range []struct {
		raw    []byte
		target *any
	}{{payload, &actual}, {canonical, &expected}} {
		decoder := json.NewDecoder(bytes.NewReader(item.raw))
		decoder.UseNumber()
		if err := decoder.Decode(item.target); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		return errors.New("execution evidence requires complete non-null canonical fields")
	}
	return nil
}

// UnmarshalJSON strictly checks nested execution proof, including mandatory
// false/zero fields, rather than letting omitted evidence acquire Go defaults.
func (e *WallTimeEvidence) UnmarshalJSON(payload []byte) error {
	type plain WallTimeEvidence
	var value plain
	if err := strictjson.Decode(payload, &value); err != nil {
		return err
	}
	decoded := WallTimeEvidence(value)
	if err := decoded.Validate(); err != nil {
		return err
	}
	if err := requireCompleteEvidenceJSON(payload, decoded); err != nil {
		return err
	}
	*e = decoded
	return nil
}

// UnmarshalJSON enforces all observation fields before an active clock fact
// can participate in a private protocol evidence digest.
func (o *WallTimeObservation) UnmarshalJSON(payload []byte) error {
	type plain WallTimeObservation
	var value plain
	if err := strictjson.Decode(payload, &value); err != nil {
		return err
	}
	decoded := WallTimeObservation(value)
	if err := decoded.Validate(); err != nil {
		return err
	}
	if err := requireCompleteEvidenceJSON(payload, decoded); err != nil {
		return err
	}
	*o = decoded
	return nil
}

// UnmarshalJSON keeps the historical terminal vocabulary closed even when a
// new optional field is explicitly null, including the nested public outcome.
func (record *TerminalRecord) UnmarshalJSON(payload []byte) error {
	type plain TerminalRecord
	var value plain
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(payload, &value); err != nil {
		return err
	}
	if err := strictjson.Decode(payload, &fields); err != nil || fields == nil {
		return errors.Join(errors.New("terminal must be an object"), err)
	}
	_, has := fields["wall_time"]
	if value.SchemaVersion != WallTimeTerminalVersion {
		var outcome map[string]json.RawMessage
		if err := strictjson.Decode(fields["outcome"], &outcome); err != nil {
			return err
		}
		if _, nested := outcome["wall_time"]; has || nested {
			return errors.New("legacy terminal rejects wall-time vocabulary")
		}
	} else if !has || value.WallTime == nil {
		return errors.New("timed terminal requires full execution evidence")
	}
	var childFields map[string]json.RawMessage
	if value.ChildExit != nil {
		if err := strictjson.Decode(fields["child_exit"], &childFields); err != nil {
			return err
		}
	}
	_, hasOOM := childFields["external_oom"]
	if value.SchemaVersion == ExternalOOMTerminalVersion {
		if !hasOOM || value.ChildExit == nil || value.ChildExit.ExternalOOM == nil {
			return errors.New("external OOM terminal requires original private evidence")
		}
		if err := requireCompleteEvidenceJSON(childFields["external_oom"], value.ChildExit.ExternalOOM); err != nil {
			return err
		}
	} else if hasOOM {
		return errors.New("historical terminal rejects external OOM vocabulary")
	}
	*record = TerminalRecord(value)
	return nil
}

// UnmarshalJSON preserves historical observation vocabularies and requires
// explicit clock facts for v2 or I/O intent for v3, including optional clock facts.
func (observation *Observation) UnmarshalJSON(payload []byte) error {
	type plain Observation
	var value plain
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(payload, &value); err != nil {
		return err
	}
	if err := strictjson.Decode(payload, &fields); err != nil || fields == nil {
		return errors.Join(errors.New("observation must be an object"), err)
	}
	_, has := fields["wall_time"]
	if value.SchemaVersion == SchemaVersion && has {
		return errors.New("legacy observation rejects wall-time vocabulary")
	}
	if value.SchemaVersion == WallTimeObservationVersion && (!has || value.WallTime == nil) {
		return errors.New("timed observation requires complete controller facts")
	}
	for _, name := range []string{"io_policy_sha256", "io_seal"} {
		if raw, exists := fields[name]; exists {
			if value.SchemaVersion != IOObservationSchemaVersion || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				return errors.New("observation rejects wrong-version or null I/O vocabulary")
			}
		}
	}
	if value.SchemaVersion == IOObservationSchemaVersion && !validDigest(value.IOPolicySHA256) {
		return errors.New("I/O observation requires policy binding")
	}
	if value.SchemaVersion == IOObservationSchemaVersion && has && value.WallTime == nil {
		return errors.New("I/O observation forbids null wall time")
	}
	*observation = Observation(value)
	return nil
}

// validateWallTimeObservationScope cross-binds live/terminal controller facts
// to the wrapper and prevents either policy-only terminal results or old data
// from being silently upgraded into an armed timer.
func validateWallTimeObservationScope(o Observation) error {
	if o.WallTime == nil {
		if o.Terminal != nil && o.Terminal.WallTime != nil {
			return errors.New("timed terminal lacks matching controller observation")
		}
		return nil
	}
	if o.Mode != ModeInit {
		return errors.New("keeper cannot supervise Attempt wall-time")
	}
	if err := o.WallTime.Validate(); err != nil {
		return err
	}
	b := o.WallTime.Binding
	if b.Owner != o.Owner || b.SandboxID != o.SandboxID || b.ContainerID != o.ContainerID || b.AttemptID != o.AttemptID || b.WrapperEvidenceSHA256 != o.WrapperEvidence {
		return errors.New("clock observation changed wrapper identity")
	}
	if o.State == StatePrepared && o.WallTime.State != "unarmed" {
		return errors.New("consumed clock cannot reopen a prepared gate")
	}
	if o.State == StateStarting && o.WallTime.State == "unarmed" {
		return errors.New("starting timed init lacks consumed clock authority")
	}
	if o.State == StateRunning && o.WallTime.State == "unarmed" {
		return errors.New("running timed init lacks original anchor")
	}
	if o.State == StateTerminal {
		if o.Terminal == nil || o.Terminal.WallTime == nil || o.WallTime.State != "finished" || !reflect.DeepEqual(o.Terminal.WallTime, o.WallTime.Evidence) {
			return errors.New("terminal clock observation differs from original execution evidence")
		}
	}
	return nil
}
