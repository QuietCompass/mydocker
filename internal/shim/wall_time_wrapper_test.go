package shim

import (
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"sync/atomic"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/logstore"
)

// wallTimeControlledChild places an explicit whole-tree ECHILD boundary before a separately blocked output drain.
type wallTimeControlledChild struct {
	*fakeChild
	session       *WallTimeSession
	reaped, drain chan struct{}
	waits         atomic.Int32
}

// Wait represents the one production wait owner and exposes post-ECHILD/pre-drain timing for tests.
func (c *wallTimeControlledChild) Wait() (ChildExitEvidence, error) {
	c.waits.Add(1)
	exit, err := c.fakeChild.Wait()
	c.session.FinishExecution()
	close(c.reaped)
	<-c.drain
	return exit, err
}

// wallTimeControlledRunner never invokes the host; its optional barrier models launch publication after detach.
type wallTimeControlledRunner struct {
	child           *wallTimeControlledChild
	entered, resume chan struct{}
	starts          atomic.Int32
	preErr          error
}

// Start refuses a test regression that drops the explicit timing session at the legacy runner boundary.
func (r *wallTimeControlledRunner) Start(domain.ProcessSpec, io.Writer, io.Writer) (Child, error) {
	return nil, errors.New("timed runner reached legacy entry")
}

// StartWithWallTime preserves the same session through one fake launch and reports controlled pre-fork failures.
func (r *wallTimeControlledRunner) StartWithWallTime(_ domain.ProcessSpec, _, _ io.Writer, s *WallTimeSession) (Child, error) {
	r.starts.Add(1)
	if r.preErr != nil {
		return nil, NewPreExecChildStartError(r.preErr)
	}
	r.child.session = s
	if r.entered != nil {
		close(r.entered)
		<-r.resume
	}
	return r.child, nil
}

// wallTimeSealOrder checks terminal and ECHILD proof before one finalization call, without any host runtime effects.
type wallTimeSealOrder struct {
	terminal *memoryTerminalStore
	calls    atomic.Int32
	request  logstore.SealRequest
}

// Seal validates durability and returns an intentional storage fault, which must not rewrite the child result.
func (s *wallTimeSealOrder) Seal(request logstore.SealRequest) (logstore.SealRecord, error) {
	record, found, err := s.terminal.Load()
	if err != nil || !found || record.WallTime == nil || !record.WallTime.ChildrenReaped || record.ChecksumSHA256 != request.TerminalSHA256 {
		return logstore.SealRecord{}, errors.New("sealed before original terminal/ECHILD")
	}
	s.request = request
	s.calls.Add(1)
	return logstore.SealRecord{}, errors.New("injected output sync fault")
}

// timedWrapperFixture binds the fake controller to an explicit restricted init and a one-shot controlled child.
func timedWrapperFixture(t *testing.T) (*Wrapper, *wallTimeExecutionFixture, *wallTimeControlledRunner, *memoryTerminalStore, *wallTimeSealOrder, InitSpec) {
	t.Helper()
	f := newWallTimeExecutionFixture(t)
	b := f.c.binding
	spec := InitSpec{Owner: b.Owner, SandboxID: b.SandboxID, ContainerID: b.ContainerID, AttemptID: b.AttemptID, WrapperEvidence: b.WrapperEvidenceSHA256, Process: domain.ProcessSpec{Argv: []string{"/fake/timed"}, Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}, WallTime: &b.Policy}
	r := &wallTimeControlledRunner{child: &wallTimeControlledChild{fakeChild: newFakeChild(), reaped: make(chan struct{}), drain: make(chan struct{})}}
	store := &memoryTerminalStore{}
	seal := &wallTimeSealOrder{terminal: store}
	w, err := NewInit(spec, InitDependencies{Runner: r, Stdout: io.Discard, Stderr: io.Discard, Terminal: store, Clock: fixedClock{now: testTime()}, OutputSealer: seal, WallTime: f.c})
	if err != nil {
		t.Fatal(err)
	}
	return w, f, r, store, seal, spec
}

// TestWallTimeWrapperEndsBeforeDrainAndSealsOriginal proves output I/O cannot extend the execution budget or alter actual exit/OOM facts.
func TestWallTimeWrapperEndsBeforeDrainAndSealsOriginal(t *testing.T) {
	w, f, r, store, seal, spec := timedWrapperFixture(t)
	prepared, err := w.Inspect()
	if err != nil || prepared.SchemaVersion != 2 || prepared.WallTime.State != "unarmed" {
		t.Fatalf("prepared %+v %v", prepared, err)
	}
	running, err := w.Release()
	if err != nil || running.State != StateRunning || running.WallTime.State != "armed" {
		t.Fatalf("running %+v %v", running, err)
	}
	f.clock.set(500, nil)
	r.child.exit <- successfulExit(r.child.identity, 23, domain.EvidenceUnknown)
	<-r.child.reaped
	if _, found, _ := store.Load(); found || seal.calls.Load() != 0 {
		t.Fatal("terminal/seal preceded output drain")
	}
	f.clock.set(10_000_000_000, nil)
	close(r.child.drain)
	terminal := waitForState(t, w, StateTerminal)
	if terminal.Terminal.Outcome.WallTime.State != domain.WallTimeNotReached || terminal.Terminal.Outcome.ExitCode == nil || *terminal.Terminal.Outcome.ExitCode != 23 || terminal.Terminal.Outcome.OOM != domain.EvidenceUnknown || *terminal.Terminal.WallTime.EndBoottimeNS != 500 || terminal.Terminal.Reason != TerminalChildExit {
		t.Fatalf("terminal %+v", terminal.Terminal)
	}
	if r.child.waits.Load() != 1 || seal.calls.Load() != 1 || w.OutputSealError() == nil {
		t.Fatal("wait/seal ownership")
	}
	if _, err := w.Release(); !IsCode(err, CodeAlreadyReleased) {
		t.Fatal("gate reopened")
	}
	restoredFixture := newWallTimeExecutionFixture(t)
	restoredFixture.store.record = f.store.record
	reopened, err := NewInit(spec, InitDependencies{Runner: r, Stdout: io.Discard, Stderr: io.Discard, Terminal: store, Clock: fixedClock{now: testTime()}, OutputSealer: seal, WallTime: restoredFixture.c})
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := reopened.Inspect()
	if err != nil || !reflect.DeepEqual(replayed.Terminal, terminal.Terminal) || len(restoredFixture.armed) != 0 || seal.calls.Load() != 1 || r.starts.Load() != 1 {
		t.Fatalf("reopen: %+v %v", replayed, err)
	}
	if err := restoredFixture.c.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestWallTimeWrapperExpiredPublicationRetainsWait prevents expired detach-to-publication windows from dropping the sole Child.Wait owner.
func TestWallTimeWrapperExpiredPublicationRetainsWait(t *testing.T) {
	w, f, r, _, _, _ := timedWrapperFixture(t)
	r.entered = make(chan struct{})
	r.resume = make(chan struct{})
	released := make(chan error, 1)
	go func() { _, e := w.Release(); released <- e }()
	<-r.entered
	f.clock.set(1_000_000_100, nil)
	f.timer.events <- nil
	<-f.killed
	starting, err := w.Inspect()
	if err != nil || starting.State != StateStarting || starting.WallTime.State != "expired" {
		t.Fatalf("expired start %+v %v", starting, err)
	}
	close(r.resume)
	if err := <-released; !IsCode(err, CodeUnavailable) {
		t.Fatalf("published expired start %v", err)
	}
	r.child.exit <- successfulExit(r.child.identity, 23, domain.EvidenceFalse)
	<-r.child.reaped
	close(r.child.drain)
	terminal := waitForState(t, w, StateTerminal)
	if r.child.waits.Load() != 1 || terminal.Terminal.Outcome.WallTime.State != domain.WallTimeReached || *terminal.Terminal.Outcome.ExitCode != 23 {
		t.Fatalf("lost wait/result %+v", terminal.Terminal)
	}
}

// TestWallTimeWrapperRecoveryRefusesConsumedAnchor never relaunches a gate consumed by a previous PID1 without a matching terminal.
func TestWallTimeWrapperRecoveryRefusesConsumedAnchor(t *testing.T) {
	_, f, r, store, seal, spec := timedWrapperFixture(t)
	a, _ := NewWallTimeAnchorRecord(f.c.binding, 100)
	f.store.record = &a
	if w, err := NewInit(spec, InitDependencies{Runner: r, Stdout: io.Discard, Stderr: io.Discard, Terminal: store, Clock: fixedClock{now: testTime()}, OutputSealer: seal, WallTime: f.c}); err == nil || w != nil || r.starts.Load() != 0 {
		t.Fatalf("consumed recovery %v", err)
	}
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestWallTimeWrapperPreExecFailureStillRequiresECHILD keeps original not-applicable process facts while recording only verified timing evidence.
func TestWallTimeWrapperPreExecFailureStillRequiresECHILD(t *testing.T) {
	w, f, r, _, seal, _ := timedWrapperFixture(t)
	r.preErr = errors.New("fork rejected")
	if _, err := w.Release(); !IsCode(err, CodeStartFailed) {
		t.Fatal(err)
	}
	terminal := waitForState(t, w, StateTerminal)
	if f.emptyCalls != 1 || terminal.Terminal.Reason != TerminalStartFailed || terminal.Terminal.Outcome.Presence != domain.OutcomeNotApplicable || terminal.Terminal.Outcome.WallTime.State != domain.WallTimeNotReached || seal.calls.Load() != 0 {
		t.Fatalf("pre-exec result %+v", terminal.Terminal)
	}
}

// TestWallTimeWireRejectsIncompleteAndLegacyVocabulary checks false fields, nulls, aliases and re-signed outcome/evidence disagreement.
func TestWallTimeWireRejectsIncompleteAndLegacyVocabulary(t *testing.T) {
	w, _, r, _, _, _ := timedWrapperFixture(t)
	if _, err := w.Release(); err != nil {
		t.Fatal(err)
	}
	r.child.exit <- successfulExit(r.child.identity, 23, domain.EvidenceUnknown)
	<-r.child.reaped
	close(r.child.drain)
	obs := waitForState(t, w, StateTerminal)
	record := *obs.Terminal
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	var decoded TerminalRecord
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded.Validate() != nil {
		t.Fatalf("roundtrip %v", err)
	}
	for _, change := range []func(map[string]any){func(m map[string]any) { delete(m["wall_time"].(map[string]any), "expired") }, func(m map[string]any) { m["wall_time"].(map[string]any)["expired"] = nil }, func(m map[string]any) { m["wall_time"].(map[string]any)["Expired"] = false }, func(m map[string]any) { m["wall_time"].(map[string]any)["children_reaped"] = false }, func(m map[string]any) { m["schema_version"] = 1 }, func(m map[string]any) { m["wall_time"] = nil }} {
		var fields map[string]any
		_ = json.Unmarshal(raw, &fields)
		change(fields)
		bad, _ := json.Marshal(fields)
		if err := json.Unmarshal(bad, &decoded); err == nil && decoded.Validate() == nil {
			t.Fatalf("accepted incomplete %s", bad)
		}
	}
	bad := record.Clone()
	bad.Outcome.WallTime.State = domain.WallTimeReached
	bad.ChecksumSHA256, _ = terminalChecksum(bad)
	if bad.Validate() == nil {
		t.Fatal("re-signed mismatch accepted")
	}
	bad = record.Clone()
	bad.WallTime.Binding.AttemptID += "-foreign"
	bad.ChecksumSHA256, _ = terminalChecksum(bad)
	if bad.Validate() == nil {
		t.Fatal("foreign authority accepted")
	}
	legacySpec := testInitSpec(t, "op-legacy-time-wire", "container-legacy-time-wire", "attempt-legacy-time-wire")
	exit := successfulExit(newFakeChild().identity, 7, domain.EvidenceUnknown)
	legacy, _ := NewTerminalRecord(legacySpec, TerminalChildExit, exit.DomainOutcome(), &exit, "", testTime())
	old, _ := json.Marshal(legacy)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(old, &fields)
	fields["wall_time"] = json.RawMessage("null")
	injected, _ := json.Marshal(fields)
	if json.Unmarshal(injected, &decoded) == nil {
		t.Fatal("legacy null vocabulary accepted")
	}
}

// TestWallTimeTerminalRetryPreservesOriginalDeadlineAndResult keeps a failed
// terminal commit retryable without reading a new start/end or sealing twice.
func TestWallTimeTerminalRetryPreservesOriginalDeadlineAndResult(t *testing.T) {
	w, f, r, store, seal, _ := timedWrapperFixture(t)
	store.commitErr = errors.New("injected terminal sync")
	if _, err := w.Release(); err != nil {
		t.Fatal(err)
	}
	f.clock.set(700, nil)
	r.child.exit <- successfulExit(r.child.identity, 23, domain.EvidenceUnknown)
	<-r.child.reaped
	close(r.child.drain)
	awaitOutputSealFailure(t, w)
	if seal.calls.Load() != 0 {
		t.Fatal("sealed failed terminal")
	}
	f.clock.set(10_000_000_000, nil)
	store.mu.Lock()
	store.commitErr = nil
	store.mu.Unlock()
	result := waitForState(t, w, StateTerminal)
	if result.Terminal.Outcome.WallTime.State != domain.WallTimeNotReached || *result.Terminal.WallTime.EndBoottimeNS != 700 || seal.calls.Load() != 1 || f.store.commits != 1 {
		t.Fatalf("retry changed facts %+v", result.Terminal)
	}
}
