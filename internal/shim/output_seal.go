package shim

import (
	"errors"
	"fmt"
	"io"

	"mydocker/internal/logstore"
)

// OutputSealer appends one durable completion record to the same Attempt log
// that received both output streams. The Store owns all counts and digests;
// callers can only supply the immutable terminal and runtime identity binding.
type OutputSealer interface {
	Seal(logstore.SealRequest) (logstore.SealRecord, error)
}

// OutputFinalizer keeps bounded final records separate from legacy completion footers.
// The optional interface preserves existing injected OutputSealer implementations.
type OutputFinalizer interface {
	FinalizeOutput(logstore.SealRequest) (logstore.OutputFinalization, error)
}

// NewInitWithRootfsAndOutput wires a production rootfs preparer and explicit
// output completion boundary without changing legacy constructors or artifacts.
func NewInitWithRootfsAndOutput(spec InitSpec, runner ChildRunner, stdout, stderr io.Writer, terminal TerminalStore, rootfs RootfsPreparer, sealer OutputSealer) (*Wrapper, error) {
	if rootfs == nil || sealer == nil {
		return nil, errors.New("production output completion requires rootfs preparation and a sealer")
	}
	return NewInit(spec, InitDependencies{
		Runner: runner, Stdout: stdout, Stderr: stderr, Terminal: terminal,
		Clock: wallClock{}, Rootfs: rootfs, OutputSealer: sealer,
	})
}

// NewInitWithRootfsOutputAndWallTime wires the same durable output store with
// an explicit supervision controller; the legacy constructor remains unchanged.
func NewInitWithRootfsOutputAndWallTime(spec InitSpec, runner ChildRunner, stdout, stderr io.Writer, terminal TerminalStore, rootfs RootfsPreparer, sealer OutputSealer, controller *WallTimeController) (*Wrapper, error) {
	if rootfs == nil || sealer == nil {
		return nil, errors.New("production init requires rootfs and output boundaries")
	}
	return NewInit(spec, InitDependencies{Runner: runner, Stdout: stdout, Stderr: stderr, Terminal: terminal, Clock: wallClock{}, Rootfs: rootfs, OutputSealer: sealer, WallTime: controller})
}

// NewLoggedInit binds both stream writers and terminal finalization to one
// Attempt log before either init entry point can publish its control socket.
func NewLoggedInit(spec InitSpec, runner ChildRunner, terminal TerminalStore, rootfs RootfsPreparer, logs *logstore.Store, controller *WallTimeController) (*Wrapper, error) {
	if logs == nil || logs.Identity() != (logstore.Identity{ContainerID: spec.ContainerID, AttemptID: spec.AttemptID}) {
		return nil, errors.New("init output store must belong to the exact Container Attempt")
	}
	stdout, err := NewLogWriter(logs, logstore.StreamStdout)
	if err != nil {
		return nil, err
	}
	stderr, err := NewLogWriter(logs, logstore.StreamStderr)
	if err != nil {
		return nil, err
	}
	return NewInitWithRootfsOutputAndWallTime(spec, runner, stdout, stderr, terminal, rootfs, logs, controller)
}

// OutputSealError returns the retained diagnostic from the single seal attempt.
// It does not replace the separately durable child outcome or imply completion.
func (wrapper *Wrapper) OutputSealError() error {
	wrapper.mu.Lock()
	defer wrapper.mu.Unlock()
	return wrapper.outputSealErr
}

// commitTerminalWithOutput retains one immutable terminal fact and fresh wait
// eligibility before I/O, preventing inspection or signals during finalization.
func (wrapper *Wrapper) commitTerminalWithOutput(record TerminalRecord, eligible bool) error {
	wrapper.mu.Lock()
	wrapper.starting = false
	wrapper.child = nil
	clone := record.Clone()
	wrapper.terminal = &clone
	wrapper.finalizing = true
	wrapper.outputSealEligible = eligible && record.Reason == TerminalChildExit
	wrapper.mu.Unlock()
	return wrapper.finishTerminalFinalization(record)
}

// retryTerminalFinalization claims at most one persistence retry for Inspect.
// Restored terminal records have neither a failed commit nor fresh eligibility,
// and concurrent Inspect calls cannot duplicate persistence or sealing work.
func (wrapper *Wrapper) retryTerminalFinalization() {
	wrapper.mu.Lock()
	if wrapper.finalizing || wrapper.persistenceErr == nil || wrapper.terminal == nil || wrapper.quiescenceErr != nil {
		wrapper.mu.Unlock()
		return
	}
	record := wrapper.terminal.Clone()
	wrapper.finalizing = true
	wrapper.mu.Unlock()
	_ = wrapper.finishTerminalFinalization(record)
}

// finishTerminalFinalization persists the retained record before one optional
// seal attempt, then publishes the original terminal even if sealing fails.
// The caller owns finalizing; blocking I/O never holds the observation mutex.
func (wrapper *Wrapper) finishTerminalFinalization(record TerminalRecord) error {
	err := wrapper.persistTerminal(record)
	if err == nil {
		wrapper.mu.Lock()
		sealer := wrapper.outputSealer
		seal := sealer != nil && wrapper.outputSealEligible && !wrapper.outputSealAttempted
		if seal {
			wrapper.outputSealAttempted = true
		}
		wrapper.mu.Unlock()
		if seal {
			request := logstore.SealRequest{
				Owner: record.Owner, Identity: logstore.Identity{ContainerID: record.ContainerID, AttemptID: record.AttemptID},
				WrapperEvidenceSHA256: record.WrapperEvidence, TerminalSHA256: record.ChecksumSHA256,
			}
			var sealErr error
			if finalizer, ok := sealer.(OutputFinalizer); ok {
				var finalized logstore.OutputFinalization
				finalized, sealErr = finalizer.FinalizeOutput(request)
				if sealErr == nil {
					sealErr = finalized.ValidateFor(request)
				}
			} else {
				var sealed logstore.SealRecord
				sealed, sealErr = sealer.Seal(request)
				if sealErr == nil {
					sealErr = sealed.ValidateFor(request)
				}
			}
			if sealErr != nil {
				sealErr = fmt.Errorf("output finalization failed: %w", sealErr)
			}
			wrapper.mu.Lock()
			wrapper.outputSealErr = sealErr
			wrapper.mu.Unlock()
		}
	}
	wrapper.mu.Lock()
	wrapper.persistenceErr = err
	wrapper.finalizing = false
	wrapper.mu.Unlock()
	return err
}
