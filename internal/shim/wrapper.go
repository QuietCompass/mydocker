package shim

import (
	"errors"
	"fmt"
	"io"
	"reflect"
	"sync"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/walltime"
)

var errDescendantCleanupUnconfirmed = errors.New("workload descendant cleanup is not confirmed")

// Clock supplies wall-clock terminal metadata and deterministic test timestamps.
type Clock interface {
	// Now returns the current wall time; elapsed child duration comes from Child wait evidence instead.
	Now() time.Time
}

// wallClock is the production clock used only for diagnostic record timestamps.
type wallClock struct{}

// Now returns the current process wall clock.
func (wallClock) Now() time.Time {
	return time.Now()
}

// InitDependencies are explicit process, output, persistence, and clock boundaries for one init wrapper.
type InitDependencies struct {
	Runner       ChildRunner
	Stdout       io.Writer
	Stderr       io.Writer
	Terminal     TerminalStore
	Clock        Clock
	Rootfs       RootfsPreparer
	OutputSealer OutputSealer
	WallTime     *WallTimeController
}

// Validate rejects incomplete wiring before the one-shot gate can be exposed.
func (dependencies InitDependencies) Validate() error {
	if dependencies.Runner == nil || dependencies.Stdout == nil || dependencies.Stderr == nil || dependencies.Terminal == nil {
		return errors.New("init wrapper requires runner, stdout, stderr, and terminal store")
	}
	if dependencies.Clock == nil {
		return errors.New("init wrapper requires a clock")
	}
	return nil
}

// Wrapper is a long-lived keeper or init supervisor whose executable is never replaced by workload exec.
type Wrapper struct {
	ioPolicy        *domain.IOPolicy
	ioPolicySHA256  string
	ioSeal          *IOSeal
	executorSpec    *InitSpec
	mode            Mode
	owner           ownership.OwnerKey
	sandboxID       domain.SandboxID
	containerID     domain.ContainerID
	attemptID       domain.AttemptID
	wrapperEvidence string
	process         domain.ProcessSpec
	runner          ChildRunner
	stdout          io.Writer
	stderr          io.Writer
	terminalStore   TerminalStore
	clock           Clock
	outputSealer    OutputSealer
	wallTime        *WallTimeController
	wallTimeSession *WallTimeSession

	mu                  sync.Mutex
	runtimeClosed       bool
	gateConsumed        bool
	starting            bool
	child               Child
	childIdentity       ChildIdentity
	childStartedAt      time.Time
	terminal            *TerminalRecord
	persistenceErr      error
	finalizing          bool
	outputSealEligible  bool
	outputSealAttempted bool
	outputSealErr       error
	quiescenceErr       error
	rootfsPreparer      RootfsPreparer
	rootfsStarted       bool
	rootfsRequest       RootfsRequest
	rootfs              *RootfsPreparation
	rootfsErr           error
	controlMu           sync.Mutex
	controlEntries      map[string]*controlEntry
}

// NewKeeper creates a prepared, workload-free wrapper for provider-arranged Sandbox namespaces.
func NewKeeper(spec KeeperSpec) (*Wrapper, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return &Wrapper{
		mode: ModeKeeper, owner: spec.Owner, sandboxID: spec.SandboxID,
		wrapperEvidence: spec.WrapperEvidence, controlEntries: make(map[string]*controlEntry),
	}, nil
}

// NewInit creates a closed-gate wrapper or restores an exact previously committed terminal result.
func NewInit(spec InitSpec, dependencies InitDependencies) (*Wrapper, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if err := dependencies.Validate(); err != nil {
		return nil, err
	}
	if spec.Executor != nil {
		authority, ok := dependencies.Runner.(interface{ verifyExecutorInit(InitSpec) error })
		if !ok {
			return nil, errors.New("Executor init requires original external runner")
		}
		if err := authority.verifyExecutorInit(spec); err != nil {
			return nil, err
		}
	}
	spec.Process = spec.Process.Clone()
	spec.IO = spec.IO.Clone()
	spec.Executor = spec.Executor.Clone()
	spec.Storage = storagepolicy.ClonePolicy(spec.Storage)
	if spec.IO != nil && dependencies.Rootfs == nil {
		return nil, errors.New("I/O init requires actual rootfs preparation")
	}
	if spec.WallTime != nil {
		if err := dependencies.WallTime.ValidateFor(spec); err != nil {
			return nil, err
		}
		if _, ok := dependencies.Runner.(WallTimeChildRunner); !ok {
			return nil, errors.New("timed init requires cancellation-aware restricted runner")
		}
	} else if dependencies.WallTime != nil {
		return nil, errors.New("untimed init cannot adopt a time controller")
	}
	wrapper := &Wrapper{
		executorSpec: &spec,
		ioPolicy:     spec.IO.Clone(), ioPolicySHA256: spec.IOPolicySHA256,
		mode: ModeInit, owner: spec.Owner, sandboxID: spec.SandboxID,
		containerID: spec.ContainerID, attemptID: spec.AttemptID,
		wrapperEvidence: spec.WrapperEvidence, process: spec.Process.Clone(),
		runner: dependencies.Runner, stdout: dependencies.Stdout, stderr: dependencies.Stderr,
		terminalStore: dependencies.Terminal, clock: dependencies.Clock, outputSealer: dependencies.OutputSealer,
		rootfsPreparer: dependencies.Rootfs, wallTime: dependencies.WallTime,
		controlEntries: make(map[string]*controlEntry),
	}
	record, found, err := dependencies.Terminal.Load()
	if err != nil {
		return nil, fmt.Errorf("load init terminal state: %w", err)
	}
	if wrapper.wallTime != nil {
		anchor, loadErr := wrapper.wallTime.Load()
		if loadErr != nil {
			return nil, loadErr
		}
		if anchor != nil && !found {
			return nil, errors.New("original wall-time anchor consumed gate without a terminal; refusing execution restart")
		}
		if found && (record.WallTime == nil || !reflect.DeepEqual(record.WallTime.Anchor, anchor)) {
			return nil, errors.New("timed terminal and original anchor differ")
		}
	}
	if found {
		if err := wrapper.validateTerminalScope(record); err != nil {
			return nil, err
		}
		clone := record.Clone()
		wrapper.terminal = &clone
		wrapper.gateConsumed = true
	}
	return wrapper, nil
}

// NewInitWithDefaults creates a production init wrapper using the wall clock and explicit side-effect dependencies.
func NewInitWithDefaults(spec InitSpec, runner ChildRunner, stdout, stderr io.Writer, terminal TerminalStore) (*Wrapper, error) {
	return NewInit(spec, InitDependencies{Runner: runner, Stdout: stdout, Stderr: stderr, Terminal: terminal, Clock: wallClock{}})
}

// NewInitWithRootfs creates the production closed-gate wrapper whose Release
// remains unavailable until its injected PID1 preparer returns a durable ACK.
func NewInitWithRootfs(spec InitSpec, runner ChildRunner, stdout, stderr io.Writer, terminal TerminalStore, rootfs RootfsPreparer) (*Wrapper, error) {
	if rootfs == nil {
		return nil, errors.New("production init wrapper requires a rootfs preparer")
	}
	return NewInit(spec, InitDependencies{
		Runner: runner, Stdout: stdout, Stderr: stderr, Terminal: terminal,
		Clock: wallClock{}, Rootfs: rootfs,
	})
}

// Mode returns the immutable keeper or init role selected at construction.
func (wrapper *Wrapper) Mode() Mode {
	return wrapper.mode
}

// Owner returns the immutable persisted ownership key required by every control request.
func (wrapper *Wrapper) Owner() ownership.OwnerKey {
	return wrapper.owner
}

// Inspect returns one coherent observation, retrying an exact failed terminal
// commit at most once before an eligible output seal and terminal publication.
func (wrapper *Wrapper) Inspect() (Observation, error) {
	wrapper.retryTerminalFinalization()
	wrapper.mu.Lock()
	defer wrapper.mu.Unlock()
	return wrapper.inspectLocked()
}

// inspectLocked builds one coherent observation without performing I/O; a
// terminal finalization in flight cannot be observed as Running or Terminal.
func (wrapper *Wrapper) inspectLocked() (Observation, error) {
	if wrapper.runtimeClosed {
		return Observation{}, newError(CodeUnavailable, "init runtime closed", nil)
	}
	if wrapper.finalizing {
		return Observation{}, newError(CodeUnavailable, "workload terminal finalization is in progress", nil)
	}
	if wrapper.quiescenceErr != nil {
		return Observation{}, newError(CodeUnavailable, "workload process tree is not verified quiescent", wrapper.quiescenceErr)
	}
	if wrapper.persistenceErr != nil {
		return Observation{}, newError(CodePersistenceFailed, "terminal result is not durably committed", wrapper.persistenceErr)
	}
	observation := Observation{
		SchemaVersion: SchemaVersion, Mode: wrapper.mode, Owner: wrapper.owner,
		SandboxID: wrapper.sandboxID, ContainerID: wrapper.containerID, AttemptID: wrapper.attemptID,
		WrapperEvidence: wrapper.wrapperEvidence,
	}
	if wrapper.rootfs != nil {
		rootfs := wrapper.rootfs.Clone()
		observation.Rootfs = &rootfs
	}
	switch {
	case wrapper.mode == ModeKeeper:
		observation.State = StatePrepared
	case wrapper.terminal != nil:
		observation.State = StateTerminal
		terminal := wrapper.terminal.Clone()
		observation.Terminal = &terminal
	case wrapper.child != nil:
		observation.State = StateRunning
		identity := wrapper.childIdentity
		observation.Child = &identity
	case wrapper.starting:
		observation.State = StateStarting
	default:
		observation.State = StatePrepared
	}
	if wrapper.wallTime != nil {
		value := wrapper.wallTime.Observation()
		if wrapper.terminal != nil && wrapper.terminal.WallTime != nil {
			e := wrapper.terminal.WallTime.Clone()
			value = WallTimeObservation{SchemaVersion: 1, Binding: e.Binding.Clone(), State: "finished", Anchor: e.Anchor, Evidence: &e}
		}
		observation.SchemaVersion = WallTimeObservationVersion
		observation.WallTime = &value
	}
	if wrapper.ioPolicy != nil {
		observation.SchemaVersion = IOObservationSchemaVersion
		observation.IOPolicySHA256 = wrapper.ioPolicySHA256
		if wrapper.ioSeal != nil {
			value := wrapper.ioSeal.Clone()
			observation.IOSeal = &value
		}
	}
	digest, err := observationDigest(observation)
	if err != nil {
		return Observation{}, err
	}
	observation.EvidenceSHA256 = digest
	if err := observation.Validate(); err != nil {
		return Observation{}, err
	}
	return observation.Clone(), nil
}

// Release consumes the start gate once and publishes Running only after the
// runner confirms final exec and strong identity. Ambiguous exec can become
// unknown terminal state only after independently verified whole-tree cleanup.
func (wrapper *Wrapper) Release() (Observation, error) {
	wrapper.mu.Lock()
	if wrapper.mode != ModeInit {
		wrapper.mu.Unlock()
		return Observation{}, newError(CodeWrongMode, "keeper has no workload start gate", nil)
	}
	if wrapper.runtimeClosed {
		wrapper.mu.Unlock()
		return Observation{}, newError(CodeUnavailable, "init runtime closed", nil)
	}
	if wrapper.gateConsumed {
		wrapper.mu.Unlock()
		return Observation{}, newError(CodeAlreadyReleased, "start gate has already been consumed", nil)
	}
	if wrapper.rootfsPreparer != nil && (wrapper.rootfs == nil || wrapper.rootfsErr != nil) {
		wrapper.mu.Unlock()
		return Observation{}, newError(CodeRootfsFailed, "rootfs preparation is not confirmed", wrapper.rootfsErr)
	}
	if wrapper.ioPolicy != nil && wrapper.ioSeal == nil {
		wrapper.mu.Unlock()
		return Observation{}, newError(CodeUnavailable, "I/O admission is not sealed", nil)
	}
	if wrapper.executorSpec != nil && wrapper.executorSpec.Executor != nil {
		authority, ok := wrapper.runner.(interface{ verifyExecutorInit(InitSpec) error })
		if !ok {
			wrapper.mu.Unlock()
			return Observation{}, errors.New("Executor release lacks original runner")
		}
		if err := authority.verifyExecutorInit(*wrapper.executorSpec); err != nil {
			wrapper.mu.Unlock()
			return Observation{}, err
		}
	}
	wrapper.gateConsumed = true
	wrapper.starting = true
	wrapper.childStartedAt = wrapper.clock.Now()
	process := wrapper.process.Clone()
	runner := wrapper.runner
	stdout := wrapper.stdout
	stderr := wrapper.stderr
	wrapper.mu.Unlock()

	var child Child
	var startErr error
	if wrapper.wallTime != nil {
		session, beginErr := wrapper.wallTime.Begin()
		wrapper.mu.Lock()
		wrapper.wallTimeSession = session
		wrapper.mu.Unlock()
		if beginErr != nil {
			startErr = NewPreExecChildStartError(beginErr)
		} else {
			child, startErr = runner.(WallTimeChildRunner).StartWithWallTime(process, stdout, stderr, session)
		}
	} else {
		child, startErr = runner.Start(process, stdout, stderr)
	}
	if startErr != nil {
		var uncertainFailure *UncertainChildStartError
		if errors.As(startErr, &uncertainFailure) {
			if !uncertainFailure.ProcessTreeQuiescent() {
				wrapper.mu.Lock()
				wrapper.starting = false
				wrapper.quiescenceErr = errors.Join(errDescendantCleanupUnconfirmed, startErr)
				wrapper.mu.Unlock()
				return Observation{}, newError(CodeUnavailable, "uncertain workload start cleanup is not confirmed", startErr)
			}
			if persistErr := wrapper.recordUncertainStart(startErr); persistErr != nil {
				return Observation{}, newError(CodePersistenceFailed, "uncertain launch result was not durable", errors.Join(startErr, persistErr))
			}
			return Observation{}, newError(CodeStartFailed, "workload final exec is unknown after verified abort", startErr)
		}
		var executedFailure *ExecutedChildStartError
		if errors.As(startErr, &executedFailure) {
			if !executedFailure.ProcessTreeQuiescent() {
				wrapper.mu.Lock()
				wrapper.starting = false
				wrapper.quiescenceErr = errors.Join(errDescendantCleanupUnconfirmed, startErr)
				wrapper.mu.Unlock()
				return Observation{}, newError(CodeUnavailable, "executed workload cleanup is not confirmed", startErr)
			}
			persistErr := wrapper.recordLaunchAborted(startErr)
			if persistErr != nil {
				return Observation{}, newError(CodePersistenceFailed, "aborted launch result was not durable", errors.Join(startErr, persistErr))
			}
			return Observation{}, newError(CodeStartFailed, "workload executed but its strong handle could not be published", startErr)
		}
		var preExecFailure *PreExecChildStartError
		if !errors.As(startErr, &preExecFailure) {
			wrapper.mu.Lock()
			wrapper.starting = false
			wrapper.quiescenceErr = errors.Join(errDescendantCleanupUnconfirmed, errors.New("child start side effects were not classified"), startErr)
			wrapper.mu.Unlock()
			return Observation{}, newError(CodeUnavailable, "workload start side effects are unknown", startErr)
		}
		if wrapper.wallTime != nil {
			if wrapper.wallTimeSession == nil {
				return Observation{}, newError(CodeUnavailable, "timed gate has no execution authority", startErr)
			}
			if err := wrapper.wallTimeSession.FinishPreExec(); err != nil {
				wrapper.mu.Lock()
				wrapper.starting = false
				wrapper.quiescenceErr = err
				wrapper.mu.Unlock()
				return Observation{}, newError(CodeUnavailable, "pre-exec namespace cleanup unconfirmed", err)
			}
		}
		persistErr := wrapper.recordStartFailure(startErr)
		if persistErr != nil {
			return Observation{}, newError(CodePersistenceFailed, "child start failed and terminal result was not durable", errors.Join(startErr, persistErr))
		}
		return Observation{}, newError(CodeStartFailed, "workload child could not be started", startErr)
	}
	if child == nil {
		startErr = errors.New("child runner returned neither a child nor classified failure")
		wrapper.mu.Lock()
		wrapper.starting = false
		wrapper.quiescenceErr = errors.Join(errDescendantCleanupUnconfirmed, startErr)
		wrapper.mu.Unlock()
		return Observation{}, newError(CodeUnavailable, "workload start side effects are unknown", startErr)
	}
	identity := child.Identity()
	if err := identity.Validate(); err != nil {
		// The process object is retained and reaped, but no observation or signal is authorized by invalid identity.
		wrapper.mu.Lock()
		wrapper.starting = false
		wrapper.child = child
		wrapper.childIdentity = identity
		wrapper.mu.Unlock()
		go wrapper.reap(child)
		return Observation{}, newError(CodeStartFailed, "child runner returned unsafe identity", err)
	}
	if wrapper.wallTimeSession != nil {
		// Match Inspect's wrapper-before-session order; the callback only changes memory.
		wrapper.mu.Lock()
		publishErr := wrapper.wallTimeSession.Publish(func() error {
			wrapper.starting = false
			wrapper.child = child
			wrapper.childIdentity = identity
			return nil
		})
		wrapper.mu.Unlock()
		if publishErr != nil {
			wrapper.mu.Lock()
			wrapper.starting = false
			wrapper.child = child
			wrapper.childIdentity = identity
			wrapper.mu.Unlock()
		}
		if publishErr == nil {
			publishErr = wrapper.wallTimeSession.Check()
		}
		wrapper.mu.Lock()
		observation, inspectErr := wrapper.inspectLocked()
		wrapper.mu.Unlock()
		if observation.WallTime != nil && (observation.WallTime.State == "expired" || observation.WallTime.State == "unknown") {
			publishErr = errors.Join(publishErr, errors.New("wall-time supervision cancelled publication"))
		}
		go wrapper.reap(child)
		if publishErr != nil {
			return Observation{}, newError(CodeUnavailable, "wall-time cancelled workload publication", publishErr)
		}
		return observation, inspectErr
	}
	wrapper.mu.Lock()
	wrapper.starting = false
	wrapper.child = child
	wrapper.childIdentity = identity
	observation, inspectErr := wrapper.inspectLocked()
	wrapper.mu.Unlock()
	go wrapper.reap(child)
	return observation, inspectErr
}

// PrepareRootfs executes the injected PID1 preparation at most once, exactly
// replays the same semantic command after response loss, and seals every partial failure.
func (wrapper *Wrapper) PrepareRootfs(request RootfsRequest) (RootfsPreparation, error) {
	if err := request.Validate(); err != nil {
		return RootfsPreparation{}, newError(CodeInvalidArgument, "invalid rootfs preparation request", err)
	}
	requestDigest, err := ownership.EvidenceDigest(request.Clone())
	if err != nil {
		return RootfsPreparation{}, newError(CodeInvalidArgument, "hash rootfs preparation request", err)
	}
	wrapper.mu.Lock()
	if wrapper.runtimeClosed {
		wrapper.mu.Unlock()
		return RootfsPreparation{}, newError(CodeUnavailable, "init runtime closed", nil)
	}
	if wrapper.mode != ModeInit || wrapper.rootfsPreparer == nil {
		wrapper.mu.Unlock()
		return RootfsPreparation{}, newError(CodeWrongMode, "wrapper has no PID1 rootfs preparer", nil)
	}
	if request.IOPolicySHA256 != wrapper.ioPolicySHA256 || (wrapper.ioPolicy != nil) != (request.SchemaVersion == IORootfsRequestVersion) {
		wrapper.mu.Unlock()
		return RootfsPreparation{}, newError(CodeInvalidArgument, "rootfs I/O intent differs from immutable wrapper policy", nil)
	}
	if request.Workspace != nil && (request.Workspace.Owner != wrapper.owner || request.Workspace.SandboxID != wrapper.sandboxID || request.Workspace.ContainerID != wrapper.containerID || request.Workspace.AttemptID != wrapper.attemptID || wrapper.process.Security == nil || request.Workspace.Source.UID != wrapper.process.Security.UID || request.Workspace.Source.GID != wrapper.process.Security.GID) {
		wrapper.mu.Unlock()
		return RootfsPreparation{}, newError(CodeInvalidArgument, "Workspace rootfs request differs from gated init identity", nil)
	}
	if wrapper.rootfs != nil {
		preparation := wrapper.rootfs.Clone()
		wrapper.mu.Unlock()
		if preparation.RequestSHA256 != requestDigest {
			return RootfsPreparation{}, newError(CodeDuplicateRequest, "rootfs was prepared from different immutable input", nil)
		}
		return preparation, nil
	}
	if wrapper.rootfsStarted {
		rootfsErr := wrapper.rootfsErr
		wrapper.mu.Unlock()
		return RootfsPreparation{}, newError(CodeRootfsFailed, "rootfs preparation was already attempted", rootfsErr)
	}
	wrapper.rootfsStarted = true
	wrapper.rootfsRequest = request.Clone()
	preparer := wrapper.rootfsPreparer
	wrapper.mu.Unlock()

	var actualWorkspace *isolation.WorkspaceRootfsEvidence
	var actualView *isolation.RootfsViewEvidence
	var prepareErr error
	var ioPreparer IORootfsPreparer
	if request.SchemaVersion == IORootfsRequestVersion {
		var supported bool
		ioPreparer, supported = preparer.(IORootfsPreparer)
		if !supported {
			prepareErr = errors.New("PID1 preparer lacks actual I/O source evidence")
		} else {
			prepareErr = ioPreparer.RequireIOEvidence()
		}
	}
	baseRequest := request.ioBase()
	if prepareErr != nil {
		// No preparation is attempted after source-evidence setup fails.
	} else if request.Workspace != nil {
		workspacePreparer, supported := preparer.(WorkspaceRootfsPreparer)
		if !supported {
			prepareErr = errors.New("PID1 preparer does not support Workspace rootfs")
		} else {
			actual, view, err := workspacePreparer.PrepareWorkspaceRootfs(baseRequest.Clone())
			prepareErr = err
			if err == nil {
				actualWorkspace = &actual
				actualView = view
			}
		}
	} else if request.RootfsView != nil {
		viewPreparer, supported := preparer.(RootfsViewPreparer)
		if !supported {
			prepareErr = errors.New("PID1 preparer does not support explicit rootfs views")
		} else {
			view, err := viewPreparer.PrepareRootfsView(baseRequest.Clone())
			prepareErr = err
			if err == nil {
				actualView = &view
			}
		}
	} else {
		prepareErr = preparer.PrepareRootfs(baseRequest.Clone())
	}
	if prepareErr != nil {
		wrapper.mu.Lock()
		wrapper.rootfsErr = prepareErr
		wrapper.mu.Unlock()
		return RootfsPreparation{}, newError(CodeRootfsFailed, "PID1 rootfs preparation failed", prepareErr)
	}
	var preparation RootfsPreparation
	if actualWorkspace != nil {
		preparation, err = newWorkspaceRootfsPreparation(baseRequest, *actualWorkspace, actualView, wrapper.clock.Now())
	} else if actualView != nil {
		preparation, err = newRootfsViewPreparation(baseRequest, *actualView, wrapper.clock.Now())
	} else {
		preparation, err = newRootfsPreparation(baseRequest, wrapper.clock.Now())
	}
	if err == nil && ioPreparer != nil {
		var origin ownership.IODNSOrigin
		origin, err = ioPreparer.IOSourceEvidence()
		if err == nil {
			preparation, err = bindIORootfsPreparation(request, preparation, origin)
		}
	}
	if err != nil {
		wrapper.mu.Lock()
		wrapper.rootfsErr = err
		wrapper.mu.Unlock()
		return RootfsPreparation{}, newError(CodeRootfsFailed, "rootfs ACK construction failed", err)
	}
	wrapper.mu.Lock()
	wrapper.rootfs = &preparation
	wrapper.mu.Unlock()
	return preparation.Clone(), nil
}

// recordStartFailure preserves not-applicable process facts after a pre-exec failure;
// timed wrappers must already hold the unique waiter's positive ECHILD evidence.
func (wrapper *Wrapper) recordStartFailure(startErr error) error {
	record, err := wrapper.newTerminalRecord(TerminalStartFailed, domain.NotApplicableOutcome(), nil, boundedDiagnostic(startErr))
	if err != nil {
		return err
	}
	return wrapper.commitTerminal(record)
}

// recordLaunchAborted persists an unknown terminal result only after the runner
// proves an executed but unpublishable workload tree reached PID1 ECHILD.
func (wrapper *Wrapper) recordLaunchAborted(startErr error) error {
	record, err := wrapper.newTerminalRecord(TerminalLaunchAborted, domain.UnknownOutcome(domain.EvidenceUnknown), nil, boundedDiagnostic(startErr))
	if err != nil {
		return err
	}
	return wrapper.commitTerminal(record)
}

// recordUncertainStart seals unknown exec only after the runner proved the
// entire aborted tree absent; its v2 reason cannot be mistaken for pre-exec.
func (wrapper *Wrapper) recordUncertainStart(startErr error) error {
	record, err := wrapper.newTerminalRecord(TerminalStartUnknown, domain.UnknownOutcome(domain.EvidenceUnknown), nil, boundedDiagnostic(startErr))
	if err != nil {
		return err
	}
	return wrapper.commitTerminal(record)
}

// reap waits exactly once and accepts output completion only from this fresh,
// valid, identity-matched successful wait. Terminal durability and the one seal
// attempt precede publication; failed waits and recovered history never seal.
func (wrapper *Wrapper) reap(child Child) {
	exit, waitErr := child.Wait()
	if errors.Is(waitErr, errDescendantCleanupUnconfirmed) {
		wrapper.mu.Lock()
		wrapper.starting = false
		wrapper.quiescenceErr = waitErr
		wrapper.mu.Unlock()
		return
	}
	validationErr := exit.Validate()
	identity := child.Identity()
	if exit.Identity != identity {
		validationErr = errors.Join(validationErr, errors.New("child wait evidence differs from the waited child identity"))
	}
	sealEligible := waitErr == nil && validationErr == nil && exit.WaitError == ""
	wrapper.mu.Lock()
	wrapper.finalizing = true
	wrapper.starting = false
	wrapper.child = nil
	wrapper.mu.Unlock()
	if waitErr != nil || validationErr != nil {
		wrapper.mu.Lock()
		startedAt := wrapper.childStartedAt
		wrapper.mu.Unlock()
		startedAt, finishedAt, runningDuration := durableExecutionWindow(startedAt, wrapper.clock.Now())
		var retainedDiagnostic error
		if exit.WaitError != "" {
			retainedDiagnostic = errors.New(exit.WaitError)
		}
		exit = ChildExitEvidence{
			Identity: identity, OOM: domain.EvidenceUnknown,
			StartedAt: startedAt, FinishedAt: finishedAt,
			RunningDuration: runningDuration,
			WaitError:       boundedDiagnostic(errors.Join(retainedDiagnostic, waitErr, validationErr)),
		}
	}
	reason := TerminalChildExit
	if exit.WaitError != "" {
		reason = TerminalWaitFailed
	}
	diagnostic := exit.WaitError
	if source, ok := child.(interface{ outputCompletionDiagnostic() string }); ok && sealEligible {
		if gap := source.outputCompletionDiagnostic(); gap != "" {
			sealEligible = false
			diagnostic = gap
		}
	}
	record, err := wrapper.newTerminalRecord(reason, exit.DomainOutcome(), &exit, diagnostic)
	if err != nil {
		wrapper.mu.Lock()
		wrapper.child = nil
		wrapper.persistenceErr = err
		wrapper.finalizing = false
		wrapper.mu.Unlock()
		return
	}
	_ = wrapper.commitTerminalWithOutput(record, sealEligible)
}

// commitTerminal persists a non-sealable terminal fact and retains its exact
// bytes for inspection-driven recovery if durability remains uncertain.
func (wrapper *Wrapper) commitTerminal(record TerminalRecord) error {
	return wrapper.commitTerminalWithOutput(record, false)
}

// persistTerminal performs one bounded persistence attempt and accepts an
// existing destination only when its validated canonical record is identical.
func (wrapper *Wrapper) persistTerminal(record TerminalRecord) error {
	err := wrapper.terminalStore.Commit(record)
	if errors.Is(err, ErrTerminalExists) {
		existing, found, loadErr := wrapper.terminalStore.Load()
		if loadErr != nil {
			return errors.Join(err, loadErr)
		}
		if !found {
			return errors.Join(err, errors.New("existing terminal record could not be loaded"))
		}
		if validateErr := existing.Validate(); validateErr != nil {
			return errors.Join(err, validateErr)
		}
		equal, compareErr := sameTerminalRecord(existing, record)
		if compareErr != nil {
			return errors.Join(err, compareErr)
		}
		if !equal {
			return fmt.Errorf("%w: existing terminal record differs from the retained terminal fact", err)
		}
		return nil
	}
	return err
}

// ForwardSignal rejects terminal finalization and validates the retained child
// before delegating delivery, then stamps evidence for exact control replay.
func (wrapper *Wrapper) ForwardSignal(signal Signal) (SignalDelivery, error) {
	if !signal.Valid() {
		return SignalDelivery{}, newError(CodeInvalidArgument, "unsupported signal name", nil)
	}
	wrapper.mu.Lock()
	if wrapper.mode != ModeInit {
		wrapper.mu.Unlock()
		return SignalDelivery{}, newError(CodeWrongMode, "keeper has no workload child", nil)
	}
	if wrapper.finalizing {
		wrapper.mu.Unlock()
		return SignalDelivery{}, newError(CodeUnavailable, "workload terminal finalization is in progress", nil)
	}
	if wrapper.quiescenceErr != nil {
		wrapper.mu.Unlock()
		return SignalDelivery{}, newError(CodeNotRunning, "workload process tree state is unavailable", wrapper.quiescenceErr)
	}
	if wrapper.child == nil || wrapper.terminal != nil {
		wrapper.mu.Unlock()
		return SignalDelivery{}, newError(CodeNotRunning, "no verified running workload child", nil)
	}
	identity := wrapper.childIdentity
	if err := identity.Validate(); err != nil {
		wrapper.mu.Unlock()
		return SignalDelivery{}, newError(CodeNotRunning, "retained workload child identity is unsafe", err)
	}
	child := wrapper.child
	wrapper.mu.Unlock()

	delivery, err := child.SignalVerified(signal)
	if err != nil {
		return SignalDelivery{}, newError(CodeNotRunning, "verified signal delivery failed", err)
	}
	// The wrapper clock is stamped immediately after the child-owned verified
	// action returns, so every exact control replay carries the same grace anchor.
	delivery.DeliveredAt = wrapper.clock.Now().Round(0).UTC()
	evidence, err := signalDeliveryEvidence(delivery)
	if err != nil {
		return SignalDelivery{}, newError(CodeNotRunning, "construct signal delivery evidence", err)
	}
	delivery.EvidenceSHA256 = evidence
	if err := delivery.Validate(); err != nil {
		return SignalDelivery{}, newError(CodeNotRunning, "child returned invalid signal evidence", err)
	}
	if delivery.Identity != identity || delivery.Signal != signal {
		return SignalDelivery{}, newError(CodeNotRunning, "signal evidence does not match the running child", nil)
	}
	return delivery, nil
}

// initSpec reconstructs immutable init identity for terminal records without exposing runtime state.
func (wrapper *Wrapper) initSpec() InitSpec {
	var policy *walltime.Policy
	if wrapper.wallTime != nil {
		p := wrapper.wallTime.binding.Policy.Clone()
		policy = &p
	}
	return InitSpec{
		Owner: wrapper.owner, SandboxID: wrapper.sandboxID, ContainerID: wrapper.containerID,
		AttemptID: wrapper.attemptID, WrapperEvidence: wrapper.wrapperEvidence, Process: wrapper.process.Clone(), WallTime: policy,
	}
}

// validateTerminalScope prevents a stale or swapped terminal file from closing this wrapper's gate.
func (wrapper *Wrapper) validateTerminalScope(record TerminalRecord) error {
	if err := record.Validate(); err != nil {
		return err
	}
	if record.Owner != wrapper.owner || record.ContainerID != wrapper.containerID || record.AttemptID != wrapper.attemptID ||
		record.WrapperEvidence != wrapper.wrapperEvidence {
		return errors.New("terminal record does not belong to this wrapper instance")
	}
	if (wrapper.wallTime == nil) != (record.WallTime == nil) {
		return errors.New("terminal wall-time presence differs from config")
	}
	if wrapper.wallTime != nil && !reflect.DeepEqual(wrapper.wallTime.binding, record.WallTime.Binding) {
		return errors.New("terminal wall-time authority differs")
	}
	return nil
}

// boundedDiagnostic turns a local error into persistence-safe, bounded text without making it a reason label.
func boundedDiagnostic(err error) string {
	if err == nil {
		return "unknown failure"
	}
	message := err.Error()
	if len(message) > 2048 {
		message = message[:2048]
	}
	bytes := []byte(message)
	for index := range bytes {
		if bytes[index] == 0 {
			bytes[index] = '?'
		}
	}
	return string(bytes)
}
