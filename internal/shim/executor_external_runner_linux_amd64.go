//go:build linux && amd64

package shim

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/pkg/executorabi"
)

// externalExecutorRunner retains actor-provided originals after the final
// rootfs projection and before Release. Its one actual E is a catalog-bound
// image application, never the private fixed executor role.
type externalExecutorRunner struct {
	cgroup                ExecutorCgroupOriginal
	observeDevpts         executorDevptsObserver
	mu                    sync.Mutex
	config                RuntimeConfig
	originals             ExecutorLaunchOriginals
	parent, child, static *os.File
	files                 executorOwnedFiles
	artifact              *ExecutorArtifactOwner
	view                  *isolation.RootfsViewEvidence
	session               *ExecutorSession
	started, closed       bool
	closeErr              error
}

// NewRuntimeChildRunnerWithExecutorOriginals requires actual inherited policy,
// shim and prepared projection owners. Borrowed descriptors are duplicated once
// and never reopened from a saved path/name. The caller retains artifact, DNS and view
// ownership until cleanup confirms this same session's complete terminal chain.
func NewRuntimeChildRunnerWithExecutorOriginals(config RuntimeConfig, originals ExecutorLaunchOriginals, aaParent, aaChild, staticShim *os.File, artifact *ExecutorArtifactOwner, view *isolation.RootfsViewEvidence, dns *ExecutorDNS, cgroup ExecutorCgroupOriginal) (ChildRunner, func() error, error) {
	if (config.WallTimeLimitMilliseconds == nil) != (config.EffectiveWallTime == nil) {
		return nil, nil, errors.New("external Executor requires matching requested and effective wall-time policy")
	}
	if artifact == nil || view == nil || dns == nil || cgroup.File == nil || config.Executor == nil || config.Executor.ApplicationSpool == nil || config.Storage == nil {
		return nil, nil, errors.New("external runner requires complete actual production originals")
	}
	if err := VerifyExecutorLaunchOriginals(config, originals, aaParent, aaChild, staticShim); err != nil {
		return nil, nil, err
	}
	if err := artifact.Verify(); err != nil {
		return nil, nil, err
	}
	proof := artifact.Evidence()
	if err := validateExecutorApplicationSpoolReceipt(config, proof); err != nil {
		return nil, nil, err
	}
	if !proof.FinalSealed || proof.SHA256 != originals.StaticShimSHA256 {
		return nil, nil, errors.New("external artifact and launch proof differ")
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, nil, err
	}
	var owned RuntimeConfig
	if err := json.Unmarshal(raw, &owned); err != nil {
		return nil, nil, err
	}
	membership, err := readAnchorThreadCgroup()
	if err != nil {
		return nil, nil, err
	}
	if err := validateWorkloadCgroupScope(membership, owned); err != nil {
		return nil, nil, err
	}
	if _, err := cgroup.verify(membership); err != nil {
		return nil, nil, err
	}
	viewCopy := view.Clone()
	runner := &externalExecutorRunner{config: owned, originals: originals.Clone(), artifact: artifact, view: &viewCopy, observeDevpts: dns.ObservePrivateDevpts, cgroup: cgroup}
	for i, file := range []*os.File{aaParent, aaChild, staticShim, cgroup.File} {
		copy, err := duplicateExternalOriginal(file)
		if copy != nil {
			runner.files.add(copy)
		}
		if err != nil {
			return nil, nil, errors.Join(err, runner.files.closeAll())
		}
		switch i {
		case 0:
			runner.parent = copy
		case 1:
			runner.child = copy
		case 2:
			runner.static = copy
		case 3:
			runner.cgroup.File = copy
		}
	}
	if _, err := runner.cgroup.verify(membership); err != nil {
		return nil, nil, errors.Join(err, runner.files.closeAll())
	}
	if err := VerifyExecutorLaunchOriginals(owned, runner.originals, runner.parent, runner.child, runner.static); err != nil {
		return nil, nil, errors.Join(err, runner.files.closeAll())
	}
	return runner, runner.close, nil
}

// duplicateExternalOriginal consumes only a fresh CLOEXEC duplicate obtained
// through the already owned file; a failed post-copy observation keeps ownership.
func duplicateExternalOriginal(file *os.File) (copy *os.File, result error) {
	if file == nil {
		return nil, errors.New("external inherited original absent")
	}
	result = executorFileControl(file, func(fd uintptr) error {
		n, err := unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 3)
		if err != nil {
			return err
		}
		copy = os.NewFile(uintptr(n), "external-executor-original")
		var before, after unix.Stat_t
		if err := unix.Fstat(int(fd), &before); err != nil {
			return err
		}
		if err := unix.Fstat(n, &after); err != nil {
			return err
		}
		if !sameAnchorInode(before, after) {
			return errors.New("external original duplicate changed")
		}
		return nil
	})
	return copy, result
}

// verifyExecutorInit is the package-private wrapper admission contract. A
// generic ChildRunner or legacy runner cannot authorize an Executor binding.
func (runner *externalExecutorRunner) verifyExecutorInit(spec InitSpec) error {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if runner.closed || runner.started || !reflect.DeepEqual(spec.WallTime, runner.config.EffectiveWallTime) || !reflect.DeepEqual(spec.Process, runner.config.Process) || !reflect.DeepEqual(spec.Executor, runner.config.Executor) || spec.ExecutorBindingSHA256 != runner.config.ExecutorBindingSHA256 || !reflect.DeepEqual(spec.Storage, runner.config.Storage) || spec.StoragePolicySHA256 != runner.config.StoragePolicySHA256 || spec.WrapperEvidence != runner.config.WrapperEvidence {
		return errors.New("external init and original runner binding differ")
	}
	return runner.artifact.Verify()
}

// Start consumes the single approved external E launch and publishes the
// original Child only after final exec/readback and its inherited ABI handshake.
func (runner *externalExecutorRunner) Start(process domain.ProcessSpec, stdout, stderr io.Writer) (Child, error) {
	if runner.config.EffectiveWallTime != nil {
		return nil, NewPreExecChildStartError(errors.New("external timed runner requires original wall-time session"))
	}
	return runner.start(process, stdout, stderr, nil)
}

// StartWithWallTime uses the controller installed for this exact PID1 start.
// A timed launch cannot enter E preparation with a foreign or expired budget.
func (runner *externalExecutorRunner) StartWithWallTime(process domain.ProcessSpec, stdout, stderr io.Writer, supervision *WallTimeSession) (Child, error) {
	if supervision == nil || supervision.controller == nil || supervision.controller.ValidateFor(runner.config.InitSpec()) != nil {
		return nil, NewPreExecChildStartError(errors.New("external Executor requires its original wall-time controller"))
	}
	if err := supervision.Check(); err != nil {
		return nil, NewPreExecChildStartError(err)
	}
	return runner.start(process, stdout, stderr, supervision)
}

// start owns every partial effect under the one-shot latch. Failed forks or
// final execs retain their actual birth evidence; no failure fabricates quiescence.
func (runner *externalExecutorRunner) start(process domain.ProcessSpec, stdout, stderr io.Writer, supervision *WallTimeSession) (Child, error) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if runner.started || runner.closed || stdout == nil || stderr == nil || !reflect.DeepEqual(process, runner.config.Process) {
		return nil, NewPreExecChildStartError(errors.New("external E launch differs or already consumed"))
	}
	if err := VerifyExecutorLaunchOriginals(runner.config, runner.originals, runner.parent, runner.child, runner.static); err != nil {
		return nil, NewPreExecChildStartError(err)
	}
	if err := runner.artifact.Verify(); err != nil {
		return nil, NewPreExecChildStartError(err)
	}
	runner.started = true
	session := &ExecutorSession{wallTime: supervision, ctx: context.Background(), deadline: time.Now().Add(30 * time.Second), commands: map[uint32]*ExecutorSessionCommand{}, evidence: ExecutorSessionEvidence{SchemaVersion: executorExternalSessionVersion}}
	runner.session = session
	fail := func(cause error) (Child, error) {
		session.fail(cause)
		err := session.closeFailedExternalStart()
		failure := errors.Join(cause, err)
		if session.anchor != nil {
			birth := session.anchor.Evidence()
			if birth.FinalExecObserved {
				return nil, NewExecutedChildStartError(failure, err == nil)
			}
			if birth.ForkAttempted {
				return nil, NewUncertainChildStartError(failure, err == nil)
			}
		}
		if err != nil {
			return nil, NewUncertainChildStartError(failure, false)
		}
		return nil, NewPreExecChildStartError(failure)
	}

	var err error
	session.terminal, err = retainExecutorSessionTerminal(runner.view, runner.observeDevpts)
	if err != nil {
		return fail(err)
	}
	viewCopy := runner.view.Clone()
	session.evidence.TerminalView = &viewCopy
	session.program.file, err = duplicateExternalOriginal(runner.static)
	if err != nil {
		return fail(err)
	}
	session.program.external = true
	if err := executorFileControl(session.program.file, func(fd uintptr) error { return unix.Fstat(int(fd), &session.program.info) }); err != nil {
		return fail(err)
	}
	session.program.digest, err = fixedProgramDigest(session.program.file)
	if err != nil {
		return fail(err)
	}
	nonce, err := newExecutorSessionNonce()
	if err != nil {
		return fail(err)
	}
	if err := runner.artifact.bindSession(session); err != nil {
		return fail(err)
	}
	session.anchor, err = startExternalExecutorAnchor(session.ctx, runner.config, runner.originals, runner.parent, runner.child, runner.cgroup, supervision)
	if err != nil {
		return fail(err)
	}
	session.key = executorSessionKey{Session: nonce, Nonce: nonce, Digest: session.anchor.Evidence().PayloadSHA256, External: true}
	session.evidence.Nonce = nonce
	controller := &externalExecutorController{session: session, binding: executorabi.Binding{Session: nonce, BootstrapSHA256: session.key.Digest}, next: 2, commands: map[uint64]*externalExecutorCommand{}, output: stdout}
	spool, err := executorApplicationPolicy(runner.config.Executor.ApplicationSpool)
	if err != nil {
		return fail(err)
	}
	controller.applicationSpool = &spool
	session.external = controller
	controller.conn, err = executorabi.NewConn(session.anchor.ready, session.anchor.finalGate)
	if err != nil {
		return fail(err)
	}
	if err := session.setDeadlines(session.anchor.finalGate, session.anchor.ready); err != nil {
		return fail(err)
	}
	hello := executorabi.NewFrame(controller.binding, 1, 0, "hello")
	hello.Scope = &executorabi.Scope{SandboxID: string(runner.config.SandboxID), AttemptID: string(runner.config.AttemptID)}
	if err := wallTimeBoundary(supervision, func() error { return controller.conn.Send(hello) }); err != nil {
		return fail(err)
	}
	ready, err := controller.conn.Receive()
	if err != nil {
		return fail(err)
	}
	if !reflect.DeepEqual(ready, executorabi.NewFrame(controller.binding, 1, 0, "ready")) {
		return fail(errors.New("external E actual handshake differs"))
	}
	session.evidence.ReadyFrame, _ = json.Marshal(ready)
	if err := session.checkLive(); err != nil {
		return fail(err)
	}
	birth := session.anchor.Evidence()
	raw, _ := json.Marshal(birth.Identity)
	child := &externalExecutorChild{runner: runner, session: session, controller: controller, identity: ChildIdentity{Handle: "external-executor-" + nonce, EvidenceSHA256: bytesDigest(raw)}, started: time.Now(), done: make(chan error, 1), diagnosticDone: make(chan error, 1)}
	go func() { _, err := io.Copy(stderr, session.anchor.diagnostic); child.diagnosticDone <- err }()
	go func() { child.done <- controller.serve() }()
	return child, nil
}

// close retains unknown birth owners instead of dropping the only handle. Only
// a never-started runner or an actually closed session releases its originals.
func (runner *externalExecutorRunner) close() error {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if runner.closed {
		return runner.closeErr
	}
	if runner.started {
		if runner.session == nil {
			return errors.New("external runner lacks retained session")
		}
		runner.session.mu.Lock()
		closed := runner.session.evidence.Closed && !runner.session.evidence.Unknown || runner.session.externalKernelClosed()
		runner.session.mu.Unlock()
		if !closed {
			return errors.New("external runner original session remains unknown or live")
		}
	}
	runner.closed = true
	runner.closeErr = runner.files.closeAll()
	return runner.closeErr
}

// externalExecutorChild exposes only the original E to the existing wrapper;
// command protocol, A/C ownership and application output remain internal to it.
type externalExecutorChild struct {
	signalAttempted      atomic.Bool
	oomAfter             *ExternalOOMSample
	runner               *externalExecutorRunner
	session              *ExecutorSession
	controller           *externalExecutorController
	identity             ChildIdentity
	started              time.Time
	done, diagnosticDone chan error
	waitMu               sync.Mutex
	waited               bool
	outputGap            string
}

// Identity returns stable diagnostic evidence, never a reopenable PID.
func (child *externalExecutorChild) Identity() ChildIdentity { return child.identity }

// SignalVerified sends only through the still-original E pidfd. An application
// may handle TERM by freezing/cancelling its commands; abrupt death stays unknown.
func (child *externalExecutorChild) SignalVerified(signal Signal) (SignalDelivery, error) {
	kernel, err := linuxSignal(signal)
	if err != nil {
		return SignalDelivery{}, err
	}
	anchor := child.session.anchor
	anchor.mu.Lock()
	defer anchor.mu.Unlock()
	if anchor.pidfd < 0 || anchor.evidence.Reaped || anchor.evidence.Closed || anchor.anchor == nil {
		return SignalDelivery{}, errors.New("external E original already closed")
	}
	child.signalAttempted.Store(true)
	if _, terminal, err := anchor.anchor.ObserveExit(context.Background()); err != nil || terminal {
		return SignalDelivery{}, errors.Join(errors.New("external E is no longer live"), err)
	}
	if err := unix.PidfdSendSignal(anchor.pidfd, kernel, nil, 0); err != nil {
		return SignalDelivery{}, err
	}
	return SignalDelivery{Identity: child.identity, Signal: signal, Delivered: true}, nil
}

// Wait consumes the original E once. Normal finish requires command closure and
// both control and diagnostic EOF. A frame-boundary EOF following real timed
// intervention or a qualified single-E OOM can preserve the original wait and output gap.
func (child *externalExecutorChild) Wait() (evidence ChildExitEvidence, result error) {
	child.waitMu.Lock()
	defer child.waitMu.Unlock()
	if child.waited {
		return evidence, errors.New("external E wait already consumed")
	}
	child.waited = true
	evidence = ChildExitEvidence{Identity: child.identity, OOM: domain.EvidenceUnknown, StartedAt: child.started}
	defer func() {
		evidence.FinishedAt = time.Now()
		evidence.RunningDuration = time.Since(child.started)
		if result != nil {
			result = errors.Join(errDescendantCleanupUnconfirmed, result)
			evidence.WaitError = boundedDiagnostic(result)
			child.session.mu.Lock()
			child.session.fail(result)
			child.session.mu.Unlock()
		}
	}()
	protocolErr := <-child.done
	if protocolErr != nil || !child.controller.finishing {
		if protocolErr == nil {
			protocolErr = errors.New("external E did not finish its original protocol")
		}
		if err := child.recoverExternalTermination(protocolErr); err != nil {
			return evidence, errors.Join(protocolErr, err)
		}
		if child.controller.deadlineEOF {
			if exit, ok := child.session.closedDeadlineExit(); ok {
				child.outputGap = "external Executor protocol EOF at Attempt deadline; command output completion unconfirmed"
				setExternalChildExit(&evidence, exit)
				return evidence, nil
			}
		}
		if child.recordExternalOOM(protocolErr, &evidence) {
			return evidence, nil
		}
		evidence.WaitError = boundedDiagnostic(protocolErr)
		return evidence, nil
	}
	session := child.session
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	exit, err := waitExternalExecutorExit(ctx, session.anchor.observeFinishingExit)
	if err != nil {
		return evidence, err
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	session.evidence.Exit = exit
	if session.evidence.Unknown || !session.evidence.AdmissionFrozen {
		return evidence, errors.New("external final session is not frozen and known")
	}
	if err := session.anchor.reapThenClose(ctx, func(_ isolation.CommandAnchorIdentity, observed isolation.CommandAnchorExit) error {
		if observed != exit {
			return errors.New("external final consuming wait changed")
		}
		for _, command := range session.commands {
			if !command.evidence.GuardClosed || command.evidence.Unknown || command.tree == nil || !command.tree.evidence.Closed || command.tree.evidence.Unknown {
				return errors.New("external final command closure unproven")
			}
		}
		return nil
	}, func() error {
		if err := finishExternalExecution(session.wallTime, externalNoChildren); err != nil {
			return err
		}
		return child.joinExternalStreams(ctx, nil)
	}); err != nil {
		return evidence, err
	}
	if err := session.program.close(); err != nil {
		return evidence, err
	}
	session.evidence.ProgramClosed = true
	if session.terminal != nil {
		if err := session.terminal.files.closeAll(); err != nil {
			return evidence, err
		}
		session.evidence.TerminalOriginalsClosed = true
	}
	session.evidence.Closed = true
	setExternalChildExit(&evidence, exit)
	return evidence, nil
}

// setExternalChildExit projects the actual waitid result already matched by
// the sole consuming wait. A supervision deadline supplies neither value.
func setExternalChildExit(evidence *ChildExitEvidence, exit isolation.CommandAnchorExit) {
	if exit.Code == 1 {
		code := exit.Status
		evidence.ExitCode = &code
	} else {
		evidence.Signal = signalName(syscall.Signal(exit.Status))
	}
}

// outputCompletionDiagnostic is read only by the wrapper after this child's
// synchronous Wait; a lost application protocol precludes sealing its output.
func (child *externalExecutorChild) outputCompletionDiagnostic() string {
	return child.outputGap
}
