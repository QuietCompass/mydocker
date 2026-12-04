package shim

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/logstore"
)

// outputSealSpy observes the real temporary-file sealer only after the exact
// terminal became durable; optional channels expose the publication race.
type outputSealSpy struct {
	store    *logstore.Store
	terminal TerminalStore
	entered  chan logstore.SealRequest
	resume   <-chan struct{}
	err      error
	invalid  bool
	calls    atomic.Int32
}

// blockedOutputTerminal exposes the interval before any terminal is durable.
type blockedOutputTerminal struct {
	TerminalStore
	entered chan struct{}
	resume  <-chan struct{}
}

// Commit pauses before delegating to the actual memory persistence fixture.
func (store blockedOutputTerminal) Commit(record TerminalRecord) error {
	close(store.entered)
	<-store.resume
	return store.TerminalStore.Commit(record)
}

// Seal rejects missing terminal durability, optionally blocks, then delegates
// to the actual logstore or returns a deterministic injected failure.
func (spy *outputSealSpy) Seal(request logstore.SealRequest) (logstore.SealRecord, error) {
	spy.calls.Add(1)
	terminal, found, err := spy.terminal.Load()
	if err != nil || !found || terminal.ChecksumSHA256 != request.TerminalSHA256 || terminal.Reason != TerminalChildExit {
		return logstore.SealRecord{}, errors.New("seal called before exact child-exit terminal durability")
	}
	if spy.entered != nil {
		spy.entered <- request
	}
	if spy.resume != nil {
		<-spy.resume
	}
	if spy.err != nil {
		return logstore.SealRecord{}, spy.err
	}
	sealed, err := spy.store.Seal(request)
	if spy.invalid {
		sealed.Request.TerminalSHA256 = "invalid"
	}
	return sealed, err
}

// newOutputSealFixture constructs fake process supervision around a real
// temporary log; it never creates processes, namespaces or mounted filesystems.
func newOutputSealFixture(t *testing.T, terminal *memoryTerminalStore, child Child) (*Wrapper, *outputSealSpy, string) {
	t.Helper()
	spec := testInitSpec(t, "op-output-seal", "container-output-seal", "attempt-output-seal")
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "workload.log")
	logs, err := logstore.Open(path, logstore.Identity{ContainerID: spec.ContainerID, AttemptID: spec.AttemptID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logs.Close() })
	spy := &outputSealSpy{store: logs, terminal: terminal}
	wrapper, err := NewInit(spec, InitDependencies{
		Runner: &fakeRunner{child: child}, Stdout: io.Discard, Stderr: io.Discard,
		Terminal: terminal, Clock: fixedClock{now: testTime()}, OutputSealer: spy,
	})
	if err != nil {
		t.Fatal(err)
	}
	return wrapper, spy, path
}

// awaitOutputSealFailure observes an asynchronous failed commit without calling
// Inspect, which would itself retry persistence and hide the tested boundary.
func awaitOutputSealFailure(t *testing.T, wrapper *Wrapper) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		wrapper.mu.Lock()
		failed := !wrapper.finalizing && wrapper.persistenceErr != nil
		wrapper.mu.Unlock()
		if failed {
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatal("fake reap never reached failed terminal persistence")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestOutputSealWaitDurabilityAndConcurrentFinalization proves no seal precedes
// Wait or terminal durability and no observation/signal bypasses the seal gate.
func TestOutputSealWaitDurabilityAndConcurrentFinalization(t *testing.T) {
	terminal, child := &memoryTerminalStore{}, newFakeChild()
	wrapper, spy, path := newOutputSealFixture(t, terminal, child)
	entered, resume := make(chan logstore.SealRequest, 1), make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(resume) }) })
	spy.entered, spy.resume = entered, resume
	if _, err := wrapper.Release(); err != nil {
		t.Fatal(err)
	}
	if spy.calls.Load() != 0 {
		t.Fatal("output sealed before Wait completed")
	}
	child.exit <- successfulExit(child.identity, 23, domain.EvidenceUnknown)
	var request logstore.SealRequest
	select {
	case request = <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("fake exit did not reach output sealer")
	}
	var callers sync.WaitGroup
	for index := 0; index < 16; index++ {
		callers.Add(1)
		go func() {
			defer callers.Done()
			if observation, err := wrapper.Inspect(); !IsCode(err, CodeUnavailable) || observation.State != "" {
				t.Errorf("in-flight Inspect exposed state: %+v %v", observation, err)
			}
			if _, err := wrapper.ForwardSignal(SignalTERM); !IsCode(err, CodeUnavailable) {
				t.Errorf("in-flight signal: %v", err)
			}
		}()
	}
	callers.Wait()
	if child.signals.Load() != 0 || spy.calls.Load() != 1 {
		t.Fatal("concurrent finalization forwarded a signal or repeated a seal")
	}
	release.Do(func() { close(resume) })
	observed := waitForState(t, wrapper, StateTerminal)
	if observed.Terminal.ChecksumSHA256 != request.TerminalSHA256 || *observed.Terminal.Outcome.ExitCode != 23 || wrapper.OutputSealError() != nil {
		t.Fatalf("terminal changed during sealing: %+v %v", observed, wrapper.OutputSealError())
	}
	reader, err := logstore.OpenReader(path, request.Identity)
	if err != nil {
		t.Fatal(err)
	}
	complete, err := reader.Completion(context.Background(), request)
	if err != nil || complete == nil || complete.FinalCursor != 0 {
		t.Fatalf("zero-output completion: %+v %v", complete, err)
	}
}

// TestOutputSealTerminalCommitInFlightIsUnavailable covers the earlier commit
// window, before either the terminal fact or output seal can be published.
func TestOutputSealTerminalCommitInFlightIsUnavailable(t *testing.T) {
	terminal, child := &memoryTerminalStore{}, newFakeChild()
	wrapper, spy, _ := newOutputSealFixture(t, terminal, child)
	entered, resume := make(chan struct{}), make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(resume) }) })
	blocked := blockedOutputTerminal{TerminalStore: terminal, entered: entered, resume: resume}
	wrapper.terminalStore, spy.terminal = blocked, blocked
	if _, err := wrapper.Release(); err != nil {
		t.Fatal(err)
	}
	child.exit <- successfulExit(child.identity, 0, domain.EvidenceFalse)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("fake exit did not reach terminal commit")
	}
	if _, err := wrapper.Inspect(); !IsCode(err, CodeUnavailable) {
		t.Fatalf("commit-in-flight Inspect: %v", err)
	}
	if _, err := wrapper.ForwardSignal(SignalTERM); !IsCode(err, CodeUnavailable) {
		t.Fatalf("commit-in-flight signal: %v", err)
	}
	if spy.calls.Load() != 0 {
		t.Fatal("sealer ran before terminal Commit returned")
	}
	release.Do(func() { close(resume) })
	waitForState(t, wrapper, StateTerminal)
	if spy.calls.Load() != 1 {
		t.Fatal("durable terminal did not attempt exactly one seal")
	}
}

// TestOutputSealCapturedSignalQualifies treats a valid, fully drained signal
// exit as child_exit without converting it into an exit code or guessing OOM.
func TestOutputSealCapturedSignalQualifies(t *testing.T) {
	child := newFakeChild()
	wrapper, spy, _ := newOutputSealFixture(t, &memoryTerminalStore{}, child)
	if _, err := wrapper.Release(); err != nil {
		t.Fatal(err)
	}
	exit := successfulExit(child.identity, 0, domain.EvidenceUnknown)
	exit.ExitCode, exit.Signal = nil, "SIGTERM"
	child.exit <- exit
	observed := waitForState(t, wrapper, StateTerminal)
	if spy.calls.Load() != 1 || observed.Terminal.Reason != TerminalChildExit || observed.Terminal.Outcome.Signal != "SIGTERM" || observed.Terminal.Outcome.ExitCode != nil || observed.Terminal.Outcome.OOM != domain.EvidenceUnknown {
		t.Fatalf("captured signal changed: %+v seals=%d", observed, spy.calls.Load())
	}
}

// TestOutputSealCommitRetryKeepsOriginalRecord proves uncertain terminal
// publication is retried once before sealing without changing its checksum.
func TestOutputSealCommitRetryKeepsOriginalRecord(t *testing.T) {
	terminal := &memoryTerminalStore{commitAfterStoreErr: errors.New("uncertain directory sync")}
	child := newFakeChild()
	wrapper, spy, _ := newOutputSealFixture(t, terminal, child)
	if _, err := wrapper.Release(); err != nil {
		t.Fatal(err)
	}
	child.exit <- successfulExit(child.identity, 0, domain.EvidenceFalse)
	awaitOutputSealFailure(t, wrapper)
	original, found, err := terminal.Load()
	if err != nil || !found || spy.calls.Load() != 0 {
		t.Fatalf("failed commit authorized sealing: found=%v calls=%d err=%v", found, spy.calls.Load(), err)
	}
	observed, err := wrapper.Inspect()
	if err != nil || observed.Terminal == nil || !reflect.DeepEqual(original, *observed.Terminal) {
		t.Fatalf("retry changed terminal: %+v %v", observed, err)
	}
	for index := 0; index < 3; index++ {
		if _, err := wrapper.Inspect(); err != nil {
			t.Fatal(err)
		}
	}
	if spy.calls.Load() != 1 || terminal.CommitCount() != 2 {
		t.Fatalf("retry counts seal=%d terminal=%d", spy.calls.Load(), terminal.CommitCount())
	}
}

// TestOutputSealFailurePreservesExitAndNeverRetries separates storage failure
// and malformed sealer replies from the already durable, valid child outcome.
func TestOutputSealFailurePreservesExitAndNeverRetries(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		t.Run(map[bool]string{false: "store_error", true: "invalid_reply"}[invalid], func(t *testing.T) {
			child := newFakeChild()
			wrapper, spy, _ := newOutputSealFixture(t, &memoryTerminalStore{}, child)
			spy.invalid = invalid
			if !invalid {
				spy.err = errors.New("injected footer sync failure")
			}
			if _, err := wrapper.Release(); err != nil {
				t.Fatal(err)
			}
			child.exit <- successfulExit(child.identity, 7, domain.EvidenceFalse)
			observed := waitForState(t, wrapper, StateTerminal)
			if observed.Terminal.Reason != TerminalChildExit || *observed.Terminal.Outcome.ExitCode != 7 || wrapper.OutputSealError() == nil {
				t.Fatalf("sealing failure altered child outcome: %+v", observed)
			}
			for index := 0; index < 3; index++ {
				if _, err := wrapper.Inspect(); err != nil {
					t.Fatal(err)
				}
			}
			if spy.calls.Load() != 1 {
				t.Fatal("published terminal retried sealing")
			}
		})
	}
}

// TestOutputSealRejectsIncompleteOrMismatchedWait covers every missing positive
// wait fact without claiming normal exit or authorizing output completion.
func TestOutputSealRejectsIncompleteOrMismatchedWait(t *testing.T) {
	for _, name := range []string{"wait_error", "wait_diagnostic", "invalid_exit", "wrong_identity", "unconfirmed_tree"} {
		t.Run(name, func(t *testing.T) {
			child := newFakeChild()
			wrapper, spy, _ := newOutputSealFixture(t, &memoryTerminalStore{}, child)
			exit := successfulExit(child.identity, 0, domain.EvidenceFalse)
			switch name {
			case "wait_error":
				child.waitErr = errors.New("pidfd close failed")
			case "wait_diagnostic":
				exit.ExitCode, exit.WaitError = nil, "output copy failed"
			case "invalid_exit":
				exit.ExitCode = nil
			case "wrong_identity":
				exit.Identity.Handle = "another-child"
			case "unconfirmed_tree":
				child.waitErr = errDescendantCleanupUnconfirmed
			}
			if _, err := wrapper.Release(); err != nil {
				t.Fatal(err)
			}
			child.exit <- exit
			if name == "unconfirmed_tree" {
				deadline := time.Now().Add(2 * time.Second)
				for {
					if _, err := wrapper.Inspect(); IsCode(err, CodeUnavailable) {
						break
					}
					if !time.Now().Before(deadline) {
						t.Fatal("unconfirmed tree did not become unavailable")
					}
					time.Sleep(time.Millisecond)
				}
			} else if observed := waitForState(t, wrapper, StateTerminal); observed.Terminal.Reason != TerminalWaitFailed {
				t.Fatalf("incomplete wait claimed child_exit: %+v", observed)
			}
			if spy.calls.Load() != 0 {
				t.Fatal("incomplete wait called output sealer")
			}
		})
	}
}

// TestOutputSealHistoricalAndNonChildTerminalStayUnsealed rejects retroactive
// sealing of restored child-exit facts and every non-child terminal reason.
func TestOutputSealHistoricalAndNonChildTerminalStayUnsealed(t *testing.T) {
	for _, reason := range []TerminalReason{TerminalChildExit, TerminalStartFailed, TerminalLaunchAborted, TerminalStartUnknown, TerminalWaitFailed} {
		t.Run(string(reason), func(t *testing.T) {
			spec := testInitSpec(t, "op-output-seal", "container-output-seal", "attempt-output-seal")
			exit := successfulExit(newFakeChild().identity, 0, domain.EvidenceFalse)
			outcome, childExit, diagnostic := exit.DomainOutcome(), &exit, ""
			switch reason {
			case TerminalStartFailed:
				outcome, childExit, diagnostic = domain.NotApplicableOutcome(), nil, "no child"
			case TerminalLaunchAborted, TerminalStartUnknown:
				outcome, childExit, diagnostic = domain.UnknownOutcome(domain.EvidenceUnknown), nil, "verified abort"
			case TerminalWaitFailed:
				exit.ExitCode, exit.WaitError = nil, "wait failure"
				outcome, diagnostic = exit.DomainOutcome(), exit.WaitError
			}
			record, err := NewTerminalRecord(spec, reason, outcome, childExit, diagnostic, testTime())
			if err != nil {
				t.Fatal(err)
			}
			terminal := &memoryTerminalStore{record: &record}
			wrapper, spy, _ := newOutputSealFixture(t, terminal, newFakeChild())
			if observed, err := wrapper.Inspect(); err != nil || observed.Terminal == nil || !reflect.DeepEqual(record, *observed.Terminal) {
				t.Fatalf("history changed: %+v %v", observed, err)
			}
			if reason != TerminalChildExit {
				if err := wrapper.commitTerminal(record); err != nil {
					t.Fatal(err)
				}
			}
			if spy.calls.Load() != 0 {
				t.Fatal("historical or non-child terminal was sealed")
			}
		})
	}
}

// outputGapTestChild returns a valid wait and an independent incomplete-stream
// observation, matching the optional runtime capability used by the wrapper.
type outputGapTestChild struct{ *fakeChild }

// outputCompletionDiagnostic reports an application-level acknowledgement gap
// independently of the exact signal provided by the test's original wait.
func (*outputGapTestChild) outputCompletionDiagnostic() string {
	return "output acknowledgement missing"
}

// TestOutputSealCapturedSignalWithGapIsUnsealed keeps a proven child signal
// and its diagnostic durable across reload without publishing a complete log.
func TestOutputSealCapturedSignalWithGapIsUnsealed(t *testing.T) {
	child := &outputGapTestChild{newFakeChild()}
	store := &memoryTerminalStore{}
	wrapper, spy, _ := newOutputSealFixture(t, store, child)
	if _, err := wrapper.Release(); err != nil {
		t.Fatal(err)
	}
	exit := successfulExit(child.identity, 0, domain.EvidenceUnknown)
	exit.ExitCode, exit.Signal = nil, "SIGKILL"
	child.exit <- exit
	term := waitForState(t, wrapper, StateTerminal).Terminal
	if term == nil || term.Reason != TerminalChildExit || term.Outcome.Signal != "SIGKILL" || term.Outcome.ExitCode != nil || term.Diagnostic != child.outputCompletionDiagnostic() || term.ChildExit == nil || term.ChildExit.WaitError != "" || spy.calls.Load() != 0 {
		t.Fatal("actual exit or incomplete output changed", term)
	}
	original, ok, err := store.Load()
	if err != nil || !ok || original.Validate() != nil || original.ChecksumSHA256 != term.ChecksumSHA256 || original.Diagnostic != term.Diagnostic {
		t.Fatal("original unsealed terminal lost", original, err)
	}
}
