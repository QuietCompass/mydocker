package shim

import (
	"errors"
	"reflect"
	"time"

	"mydocker/internal/domain"
)

// validateWallTimeTerminal requires the public result to be a unique
// projection of the exact terminal's complete supervision authority.
func validateWallTimeTerminal(record TerminalRecord) error {
	if record.WallTime == nil {
		if record.Outcome.WallTime != nil {
			return errors.New("legacy terminal cannot contain a wall-time result")
		}
		return nil
	}
	result, err := record.WallTime.Result()
	if err != nil {
		return err
	}
	b := record.WallTime.Binding
	if b.Owner != record.Owner || b.ContainerID != record.ContainerID || b.AttemptID != record.AttemptID || b.WrapperEvidenceSHA256 != record.WrapperEvidence {
		return errors.New("wall-time terminal authority differs")
	}
	if record.Outcome.WallTime == nil || !reflect.DeepEqual(result, *record.Outcome.WallTime) {
		return errors.New("wall-time result is not the execution evidence projection")
	}
	return nil
}

// NewWallTimeTerminalRecord adds real supervision to an otherwise unchanged
// child result. It never substitutes a timeout exit code or an OOM inference.
func NewWallTimeTerminalRecord(spec InitSpec, reason TerminalReason, outcome domain.Outcome, childExit *ChildExitEvidence, diagnostic string, recordedAt time.Time, evidence WallTimeEvidence) (TerminalRecord, error) {
	if err := evidence.Validate(); err != nil {
		return TerminalRecord{}, err
	}
	b := evidence.Binding
	if spec.WallTime == nil || !reflect.DeepEqual(*spec.WallTime, b.Policy) || b.Owner != spec.Owner || b.SandboxID != spec.SandboxID || b.ContainerID != spec.ContainerID || b.AttemptID != spec.AttemptID || b.WrapperEvidenceSHA256 != spec.WrapperEvidence {
		return TerminalRecord{}, errors.New("timed terminal differs from original init policy")
	}
	legacy := spec
	legacy.WallTime = nil
	record, err := NewTerminalRecord(legacy, reason, outcome, childExit, diagnostic, recordedAt)
	if err != nil {
		return TerminalRecord{}, err
	}
	record.SchemaVersion = WallTimeTerminalVersion
	copy := evidence.Clone()
	record.WallTime = &copy
	result, err := copy.Result()
	if err != nil {
		return TerminalRecord{}, err
	}
	record.Outcome.WallTime = &result
	record.ChecksumSHA256, err = terminalChecksum(record)
	if err != nil {
		return TerminalRecord{}, err
	}
	return record, record.Validate()
}

// newTerminalRecord consumes the already-frozen ECHILD boundary from the
// actual session; untimed wrappers use their byte-identical legacy constructor.
func (wrapper *Wrapper) newTerminalRecord(reason TerminalReason, outcome domain.Outcome, exit *ChildExitEvidence, diagnostic string) (TerminalRecord, error) {
	if wrapper.wallTime == nil {
		return NewTerminalRecord(wrapper.initSpec(), reason, outcome, exit, diagnostic, wrapper.clock.Now())
	}
	evidence, err := wrapper.wallTimeSession.Evidence()
	if err != nil {
		return TerminalRecord{}, err
	}
	return NewWallTimeTerminalRecord(wrapper.initSpec(), reason, outcome, exit, diagnostic, wrapper.clock.Now(), evidence)
}
