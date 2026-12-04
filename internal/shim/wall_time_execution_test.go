package shim

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"mydocker/internal/domain"
)

// wallTimeTestClock changes BOOTTIME through barriers instead of unstable elapsed-time assertions.
type wallTimeTestClock struct {
	mu            sync.Mutex
	now           int64
	err, closeErr error
	closed        bool
}

// Now supplies one synchronized injected kernel reading without host clock operations.
func (c *wallTimeTestClock) Now() (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now, c.err
}

// Close records the final observation boundary and preserves injected close failures.
func (c *wallTimeTestClock) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return c.closeErr
}

// set atomically advances or corrupts the fake clock for a specific execution boundary.
func (c *wallTimeTestClock) set(now int64, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now, c.err = now, err
}

// wallTimeTestAnchor simulates atomic first publication, including identical-t0 retries.
type wallTimeTestAnchor struct {
	mu            sync.Mutex
	binding       WallTimeAnchorBinding
	record        *WallTimeAnchorRecord
	err, closeErr error
	commits       int
}

// Load returns immutable history without granting first-execution authority.
func (s *wallTimeTestAnchor) Load(context.Context) (WallTimeAnchorRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return WallTimeAnchorRecord{}, false, s.err
	}
	if s.record == nil {
		return WallTimeAnchorRecord{}, false, nil
	}
	return s.record.Clone(), true, nil
}

// CommitFresh serializes first publication, never deriving freshness from matching time values.
func (s *wallTimeTestAnchor) CommitFresh(_ context.Context, start int64) (WallTimeAnchorRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commits++
	if s.err != nil {
		return WallTimeAnchorRecord{}, false, s.err
	}
	if s.record != nil {
		return s.record.Clone(), false, nil
	}
	r, e := NewWallTimeAnchorRecord(s.binding, start)
	if e != nil {
		return WallTimeAnchorRecord{}, false, e
	}
	s.record = &r
	return r, true, nil
}

// Close exposes a retained-store failure to the terminal timing result.
func (s *wallTimeTestAnchor) Close() error { return s.closeErr }

// wallTimeTestTimer models independent timer/wake descriptors through channels only.
type wallTimeTestTimer struct {
	events            chan error
	mu                sync.Mutex
	closed            bool
	wakeErr, closeErr error
}

// Wait receives an explicit expiry/fault or the wait owner's final join request.
func (t *wallTimeTestTimer) Wait(stop <-chan struct{}) error {
	select {
	case e := <-t.events:
		return e
	case <-stop:
		return errWallTimeTimerWake
	}
}

// Wake can fail independently while the stop channel still permits the unique waiter to join.
func (t *wallTimeTestTimer) Wake() error {
	if t.wakeErr != nil {
		return t.wakeErr
	}
	select {
	case t.events <- errWallTimeTimerWake:
	default:
	}
	return nil
}

// Close records descriptor disposal after Wait has ended.
func (t *wallTimeTestTimer) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	return t.closeErr
}

// wallTimeExecutionFixture owns synthetic seams; it never forks, mounts, signals or reads host namespaces.
type wallTimeExecutionFixture struct {
	c                 *WallTimeController
	clock             *wallTimeTestClock
	store             *wallTimeTestAnchor
	timer             *wallTimeTestTimer
	killed            chan struct{}
	killErr, emptyErr error
	armed             []int64
	emptyCalls        int
}

// newWallTimeExecutionFixture supplies a fully bound one-second Attempt and observable side-effect seams.
func newWallTimeExecutionFixture(t *testing.T) *wallTimeExecutionFixture {
	t.Helper()
	b := wallTimeAnchorBindingFixture(t)
	f := &wallTimeExecutionFixture{clock: &wallTimeTestClock{now: 100}, store: &wallTimeTestAnchor{binding: b}, timer: &wallTimeTestTimer{events: make(chan error, 16)}, killed: make(chan struct{}, 16)}
	var err error
	f.c, err = newWallTimeController(b, f.store, f.clock, func(deadline int64) (wallTimeTimer, error) { f.armed = append(f.armed, deadline); return f.timer, nil }, func() (bool, error) {
		select {
		case f.killed <- struct{}{}:
		default:
		}
		return f.killErr == nil, f.killErr
	}, func() error { f.emptyCalls++; return f.emptyErr })
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// begin requires one durable original anchor and successful absolute arm before returning execution authority.
func (f *wallTimeExecutionFixture) begin(t *testing.T) *WallTimeSession {
	t.Helper()
	s, e := f.c.Begin()
	if e != nil {
		t.Fatal(e)
	}
	if len(f.armed) != 1 || f.armed[0] != 100+1_000_000_000 || f.store.commits != 1 {
		t.Fatalf("arm/anchor: %+v %d", f.armed, f.store.commits)
	}
	return s
}

// finish requires positive whole-tree absence before observing a terminal result and joining all seams.
func (f *wallTimeExecutionFixture) finish(t *testing.T, s *WallTimeSession, want string) WallTimeEvidence {
	t.Helper()
	if err := s.FinishPreExec(); err != nil {
		t.Fatal(err)
	}
	e, err := s.Evidence()
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Result()
	if err != nil || r.State != want {
		t.Fatalf("result=%+v error=%v evidence=%+v", r, err, e)
	}
	return e
}

// TestWallTimeExecutionBoundary ends the budget at positive ECHILD, including the exact deadline, before later output I/O.
func TestWallTimeExecutionBoundary(t *testing.T) {
	for _, test := range []struct {
		name  string
		end   int64
		state string
	}{{"before", 1_000_000_099, domain.WallTimeNotReached}, {"at", 1_000_000_100, domain.WallTimeReached}, {"after", 1_000_000_101, domain.WallTimeReached}} {
		t.Run(test.name, func(t *testing.T) {
			f := newWallTimeExecutionFixture(t)
			s := f.begin(t)
			if _, err := s.Evidence(); err == nil {
				t.Fatal("published timing before ECHILD")
			}
			f.clock.set(test.end, nil)
			e := f.finish(t, s, test.state)
			f.clock.set(test.end+10_000_000_000, nil)
			again, _ := s.Evidence()
			if *again.EndBoottimeNS != *e.EndBoottimeNS {
				t.Fatal("output drain extended deadline")
			}
			if !f.clock.closed || !f.timer.closed {
				t.Fatal("descriptors not closed before result")
			}
			if f.c.Close() != nil {
				t.Fatal("finished controller did not close idempotently")
			}
		})
	}
}

// TestWallTimeExecutionExpiryLatch prevents a later clock reading or publication retry from clearing an observed expiry.
func TestWallTimeExecutionExpiryLatch(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	s := f.begin(t)
	f.clock.set(1_000_000_100, nil)
	f.timer.events <- nil
	<-f.killed
	f.clock.set(100, nil)
	if !errors.Is(s.Check(), errWallTimeExpired) {
		t.Fatal("expiry cleared")
	}
	called := false
	if s.Publish(func() error { called = true; return nil }) == nil || called {
		t.Fatal("expired publication ran")
	}
	select {
	case <-s.Cancelled():
	default:
		t.Fatal("launch cancellation not latched")
	}
	f.clock.set(1_000_000_100, nil)
	f.finish(t, s, domain.WallTimeReached)
}

// TestWallTimeExecutionFaults keeps supervision errors separate from actual child exit and prevents false natural results.
func TestWallTimeExecutionFaults(t *testing.T) {
	for _, name := range []string{"read", "timer", "signal", "timer-close", "clock-close", "store-close", "wake-close", "backward"} {
		t.Run(name, func(t *testing.T) {
			f := newWallTimeExecutionFixture(t)
			fault := errors.New("injected " + name)
			if name == "signal" {
				f.killErr = fault
			}
			if name == "timer-close" {
				f.timer.closeErr = fault
			}
			if name == "clock-close" {
				f.clock.closeErr = fault
			}
			if name == "store-close" {
				f.store.closeErr = fault
			}
			s := f.begin(t)
			switch name {
			case "read":
				f.clock.set(100, fault)
				if s.Check() == nil {
					t.Fatal("clock fault accepted")
				}
				<-f.killed
				f.clock.set(100, nil)
			case "timer":
				f.timer.events <- fault
				<-f.killed
			case "signal":
				f.clock.set(1_000_000_100, nil)
				f.timer.events <- nil
				<-f.killed
			case "wake-close":
				f.timer.wakeErr = fault
			case "backward":
				f.clock.set(99, nil)
			}
			e := f.finish(t, s, domain.WallTimeUnknown)
			if e.Failure == "" {
				t.Fatal("fault missing")
			}
			if name == "read" && s.Check() == nil {
				t.Fatal("error latch cleared")
			}
		})
	}
}

// TestWallTimeExecutionStartAuthority refuses identical-time preexisting records and never arms a second budget.
func TestWallTimeExecutionStartAuthority(t *testing.T) {
	for _, name := range []string{"existing", "clock", "anchor", "arm"} {
		t.Run(name, func(t *testing.T) {
			f := newWallTimeExecutionFixture(t)
			fault := errors.New("injected " + name)
			switch name {
			case "existing":
				r, _ := NewWallTimeAnchorRecord(f.store.binding, 100)
				f.store.record = &r
			case "clock":
				f.clock.err = fault
			case "anchor":
				f.store.err = fault
			case "arm":
				f.c.arm = func(int64) (wallTimeTimer, error) { return nil, fault }
			}
			s, err := f.c.Begin()
			if err == nil || s == nil {
				t.Fatal("unsafe first launch accepted")
			}
			if name != "arm" && len(f.armed) != 0 {
				t.Fatal("armed without fresh anchor")
			}
			f.clock.set(100, nil)
			f.finish(t, s, domain.WallTimeUnknown)
			if _, err = f.c.Begin(); err == nil {
				t.Fatal("failed gate reset")
			}
		})
	}
}

// TestWallTimeExecutionUnconfirmedCleanup retains the armed supervisor until an independent positive whole-tree ECHILD.
func TestWallTimeExecutionUnconfirmedCleanup(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	s := f.begin(t)
	f.emptyErr = errors.New("adopted children remain")
	if !errors.Is(s.FinishPreExec(), errDescendantCleanupUnconfirmed) {
		t.Fatal("accepted unknown child inventory")
	}
	if _, err := s.Evidence(); err == nil {
		t.Fatal("unknown cleanup created terminal")
	}
	if f.c.Close() == nil {
		t.Fatal("closed active timer")
	}
	f.emptyErr = nil
	f.finish(t, s, domain.WallTimeNotReached)
}

// TestWallTimeExecutionClones preserves internal anchor/result authority against caller mutation.
func TestWallTimeExecutionClones(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	s := f.begin(t)
	o := f.c.Observation()
	o.Anchor.Binding.AttemptID = "foreign"
	if f.c.Observation().Anchor.Binding.AttemptID == "foreign" {
		t.Fatal("live clone aliases")
	}
	e := f.finish(t, s, domain.WallTimeNotReached)
	*e.EndBoottimeNS = 0
	e.Anchor.Binding.AttemptID = "foreign"
	fresh, _ := s.Evidence()
	if fresh.Anchor.Binding.AttemptID == "foreign" || *fresh.EndBoottimeNS == 0 {
		t.Fatal("terminal clone aliases")
	}
}

// wallTimePendingTimerError holds an already-observed timer read failure until the finalizer wakes and joins its monitor.
type wallTimePendingTimerError struct {
	observed chan struct{}
	release  chan struct{}
	once     sync.Once
}

// Wait records the simulated read failure before allowing Finish to request shutdown.
func (p *wallTimePendingTimerError) Wait(<-chan struct{}) error {
	close(p.observed)
	<-p.release
	return errors.New("injected timer read failed before ECHILD")
}

// Wake releases the pending error; it does not convert it into a successful shutdown result.
func (p *wallTimePendingTimerError) Wake() error {
	p.once.Do(func() { close(p.release) })
	return nil
}

// Close is intentionally successful so only the original timer error controls the result.
func (p *wallTimePendingTimerError) Close() error { return nil }

// TestWallTimeTimerErrorSurvivesFinish requires a preexisting timer I/O fault to survive concurrent positive ECHILD and join.
func TestWallTimeTimerErrorSurvivesFinish(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	timer := &wallTimePendingTimerError{observed: make(chan struct{}), release: make(chan struct{})}
	f.c.arm = func(int64) (wallTimeTimer, error) { return timer, nil }
	s, err := f.c.Begin()
	if err != nil {
		t.Fatal(err)
	}
	<-timer.observed
	if err = s.FinishPreExec(); err != nil {
		t.Fatal(err)
	}
	evidence, err := s.Evidence()
	if err != nil {
		t.Fatal(err)
	}
	result, err := evidence.Result()
	if err != nil {
		t.Fatal(err)
	}
	if evidence.Failure != "timer" || result.State != domain.WallTimeUnknown {
		t.Fatalf("timer read failure discarded during join: Failure=%q State=%q", evidence.Failure, result.State)
	}
}

// wallTimeWakeFailureTimer exposes the monitor's interrupt channel while refusing eventfd wake.
type wallTimeWakeFailureTimer struct{ input chan (<-chan struct{}) }

// Wait allows the test to inspect the exact fallback signal without relying on scheduling latency.
func (t *wallTimeWakeFailureTimer) Wait(interrupt <-chan struct{}) error {
	t.input <- interrupt
	<-interrupt
	return errWallTimeTimerWake
}

// Wake simulates an unusable eventfd after a permanent supervision failure.
func (*wallTimeWakeFailureTimer) Wake() error { return errors.New("eventfd wake failure") }

// Close has no side effects because this timer owns channels rather than host descriptors.
func (*wallTimeWakeFailureTimer) Close() error { return nil }

// TestWallTimeWakeFailureStillInterruptsMonitor requires cancellation to reach the sole monitor even when eventfd write fails.
func TestWallTimeWakeFailureStillInterruptsMonitor(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	timer := &wallTimeWakeFailureTimer{input: make(chan (<-chan struct{}), 1)}
	f.c.arm = func(int64) (wallTimeTimer, error) { return timer, nil }
	s, err := f.c.Begin()
	if err != nil {
		t.Fatal(err)
	}
	interrupt := <-timer.input
	f.clock.set(100, errors.New("clock failure"))
	if s.Check() == nil {
		t.Error("missing supervision failure")
	}
	select {
	case <-interrupt:
	default:
		t.Error("failed eventfd left monitor waiting for original deadline")
	}
	f.clock.set(100, nil)
	f.finish(t, s, domain.WallTimeUnknown)
}

// TestWallTimeNaturalFinishCancelsWaitOnly proves ordinary ECHILD notification neither kills nor reports expiry.
func TestWallTimeNaturalFinishCancelsWaitOnly(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	s := f.begin(t)
	evidence := f.finish(t, s, domain.WallTimeNotReached)
	if evidence.Expired || evidence.Failure != "" {
		t.Fatalf("false expiry: %+v", evidence)
	}
	select {
	case <-s.Cancelled():
	default:
		t.Fatal("finished monitor not notified")
	}
	select {
	case <-f.killed:
		t.Fatal("natural ECHILD caused a namespace kill")
	default:
	}
}

// wallTimePendingClock records an in-flight read error while permitting the final ECHILD read to succeed independently.
type wallTimePendingClock struct {
	pendingTime int64
	pendingErr  error
	*wallTimeTestClock
	block                       atomic.Bool
	entered, release, finalRead chan struct{}
	finalOnce                   sync.Once
}

// Now holds one selected boundary read until finalization has obtained its own valid timestamp.
func (c *wallTimePendingClock) Now() (int64, error) {
	if c.block.CompareAndSwap(true, false) {
		close(c.entered)
		<-c.release
		return c.pendingTime, c.pendingErr
	}
	select {
	case <-c.entered:
		c.finalOnce.Do(func() { close(c.finalRead) })
	default:
	}
	return c.wallTimeTestClock.Now()
}

// TestWallTimeInFlightClockErrorSurvivesFinish requires all registered clock observations to finish before closing and freezing evidence.
func TestWallTimeInFlightClockErrorSurvivesFinish(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	c := &wallTimePendingClock{pendingErr: errors.New("in-flight clock read failed"), wallTimeTestClock: f.clock, entered: make(chan struct{}), release: make(chan struct{}), finalRead: make(chan struct{})}
	f.c.clock = c
	s := f.begin(t)
	c.block.Store(true)
	checked := make(chan error, 1)
	go func() { checked <- s.Check() }()
	<-c.entered
	finished := make(chan struct{})
	go func() { s.FinishExecution(); close(finished) }()
	<-c.finalRead
	close(c.release)
	if err := <-checked; err == nil {
		t.Fatal("clock failure disappeared")
	}
	<-finished
	e, err := s.Evidence()
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Result()
	if err != nil || e.Failure != "clock" || r.State != domain.WallTimeUnknown {
		t.Fatalf("lost clock error: %+v %+v %v", e, r, err)
	}
}

// TestWallTimeLateSuccessfulCheckDoesNotExtendExecution excludes a read completed after positive ECHILD from the original budget interval.
func TestWallTimeLateSuccessfulCheckDoesNotExtendExecution(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	c := &wallTimePendingClock{pendingTime: 1_000_000_101, wallTimeTestClock: f.clock, entered: make(chan struct{}), release: make(chan struct{}), finalRead: make(chan struct{})}
	f.c.clock = c
	s := f.begin(t)
	c.block.Store(true)
	checked := make(chan error, 1)
	go func() { checked <- s.Check() }()
	<-c.entered
	finished := make(chan struct{})
	go func() { s.FinishExecution(); close(finished) }()
	<-c.finalRead
	close(c.release)
	if err := <-checked; err == nil {
		t.Fatal("late check authorized execution")
	}
	<-finished
	e, err := s.Evidence()
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Result()
	if err != nil || r.State != domain.WallTimeNotReached || e.Expired || *e.EndBoottimeNS != 100 {
		t.Fatalf("late read extended execution: %+v %+v %v", e, r, err)
	}
}
