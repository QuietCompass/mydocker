package shim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sync"
	"time"

	"mydocker/internal/domain"
)

var errWallTimeExpired = errors.New("Attempt CLOCK_BOOTTIME deadline reached")
var errWallTimeTimerWake = errors.New("wall-time timer interrupted by its owner")

// WallTimeAnchorStore persists only the first gate consumption. It never arms
// a timer or authorizes another execution from a previously stored anchor.
type WallTimeAnchorStore interface {
	Load(context.Context) (WallTimeAnchorRecord, bool, error)
	CommitFresh(context.Context, int64) (WallTimeAnchorRecord, bool, error)
	Close() error
}

// wallTimeClock reads one retained, validated BOOTTIME domain. Its Close error
// is part of the final supervision result, independently of child wait facts.
type wallTimeClock interface {
	Now() (int64, error)
	Close() error
}

// wallTimeTimer owns an absolute one-shot timer and an independent wake FD.
// Wake interrupts Wait without claiming expiry; Close joins every owned FD.
type wallTimeTimer interface {
	Wait(<-chan struct{}) error
	Wake() error
	Close() error
}

// WallTimeEvidence binds a terminal result to the complete immutable input,
// original anchor, positive whole-tree ECHILD, and final supervision readback.
// A failure remains explicit even when the kernel child exit itself is known.
type WallTimeEvidence struct {
	SchemaVersion  uint32                `json:"schema_version"`
	Binding        WallTimeAnchorBinding `json:"binding"`
	Anchor         *WallTimeAnchorRecord `json:"anchor,omitempty"`
	EndBoottimeNS  *int64                `json:"end_boottime_ns,omitempty"`
	ChildrenReaped bool                  `json:"children_reaped"`
	Expired        bool                  `json:"expired"`
	Failure        string                `json:"failure"`
}

// Clone isolates optional anchor and timestamp from caller mutation.
func (e WallTimeEvidence) Clone() WallTimeEvidence {
	clone := e
	clone.Binding = e.Binding.Clone()
	if e.Anchor != nil {
		value := e.Anchor.Clone()
		clone.Anchor = &value
	}
	if e.EndBoottimeNS != nil {
		value := *e.EndBoottimeNS
		clone.EndBoottimeNS = &value
	}
	return clone
}

// Validate requires a positive final child inventory; policy alone is never
// execution evidence. Unknown timing may retain the original known child exit.
func (e WallTimeEvidence) Validate() error {
	if e.SchemaVersion != 1 || !e.ChildrenReaped {
		return errors.New("wall-time terminal requires verified namespace ECHILD")
	}
	if err := e.Binding.Validate(); err != nil {
		return err
	}
	switch e.Failure {
	case "", "anchor", "clock", "timer", "signal", "close":
	default:
		return errors.New("unknown wall-time supervision failure")
	}
	if e.Anchor == nil {
		if e.Failure != "anchor" && e.Failure != "clock" {
			return errors.New("wall-time result lacks its original anchor")
		}
		if e.Expired || e.EndBoottimeNS != nil {
			return errors.New("unanchored failure cannot invent execution timing")
		}
		return nil
	}
	if err := e.Anchor.ValidateFor(e.Binding); err != nil {
		return err
	}
	if e.EndBoottimeNS != nil {
		if *e.EndBoottimeNS < e.Anchor.StartBoottimeNS {
			return errors.New("wall-time end precedes its original start")
		}
		if *e.EndBoottimeNS >= e.Anchor.DeadlineBoottimeNS && !e.Expired {
			return errors.New("wall-time deadline was reached without expiry evidence")
		}
	}
	if e.Failure == "" && e.Expired && e.EndBoottimeNS != nil && *e.EndBoottimeNS < e.Anchor.DeadlineBoottimeNS {
		return errors.New("expiry precedes the absolute deadline")
	}
	if e.Failure == "" && e.EndBoottimeNS == nil {
		return errors.New("successful supervision lacks final BOOTTIME readback")
	}
	return nil
}

// Result projects only validated terminal evidence into the public vocabulary.
func (e WallTimeEvidence) Result() (domain.WallTimeResult, error) {
	if err := e.Validate(); err != nil {
		return domain.WallTimeResult{}, err
	}
	state := "not_reached"
	if e.Expired {
		state = "reached"
	}
	if e.Failure != "" {
		state = "unknown"
	}
	return domain.WallTimeResult{SchemaVersion: 1, LimitMilliseconds: e.Binding.Policy.LimitMilliseconds, State: state}, nil
}

// WallTimeObservation exposes a live controller state without promoting it to
// a terminal result. Finished evidence is valid only after the unique waiter.
type WallTimeObservation struct {
	SchemaVersion uint32                `json:"schema_version"`
	Binding       WallTimeAnchorBinding `json:"binding"`
	State         string                `json:"state"`
	Anchor        *WallTimeAnchorRecord `json:"anchor,omitempty"`
	Evidence      *WallTimeEvidence     `json:"evidence,omitempty"`
}

// Clone returns an observation with no mutable controller-owned pointers.
func (o WallTimeObservation) Clone() WallTimeObservation {
	c := o
	c.Binding = o.Binding.Clone()
	if o.Anchor != nil {
		a := o.Anchor.Clone()
		c.Anchor = &a
	}
	if o.Evidence != nil {
		e := o.Evidence.Clone()
		c.Evidence = &e
	}
	return c
}

// Validate separates unarmed/active states from complete ECHILD evidence.
func (o WallTimeObservation) Validate() error {
	if o.SchemaVersion != 1 {
		return errors.New("unsupported wall-time observation")
	}
	if err := o.Binding.Validate(); err != nil {
		return err
	}
	if o.Anchor != nil {
		if err := o.Anchor.ValidateFor(o.Binding); err != nil {
			return err
		}
	}
	switch o.State {
	case "unarmed":
		if o.Anchor != nil || o.Evidence != nil {
			return errors.New("unarmed controller contains execution facts")
		}
	case "armed", "expired":
		if o.Anchor == nil || o.Evidence != nil {
			return errors.New("active controller lacks anchor or contains terminal evidence")
		}
	case "unknown":
		if o.Evidence != nil {
			return errors.New("unfinished unknown controller contains terminal evidence")
		}
	case "finished":
		if o.Evidence == nil {
			return errors.New("finished controller lacks execution evidence")
		}
		if err := o.Evidence.Validate(); err != nil {
			return err
		}
		if !reflect.DeepEqual(o.Binding, o.Evidence.Binding) || !reflect.DeepEqual(o.Anchor, o.Evidence.Anchor) {
			return errors.New("wall-time observation evidence changed authority")
		}
	default:
		return errors.New("unsupported wall-time controller state")
	}
	return nil
}

// WallTimeController owns one immutable Attempt budget. Kernel seams are
// injected for ordinary tests; only the PID1 constructor supplies real syscalls.
type WallTimeController struct {
	mu      sync.Mutex
	binding WallTimeAnchorBinding
	store   WallTimeAnchorStore
	clock   wallTimeClock
	arm     func(int64) (wallTimeTimer, error)
	kill    func() (bool, error)
	empty   func() error
	started bool
	closed  bool
	session *WallTimeSession
}

// newWallTimeController requires complete scope and explicit kernel seams;
// construction is read-only and does not arm a timer or consume a gate.
func newWallTimeController(binding WallTimeAnchorBinding, store WallTimeAnchorStore, clock wallTimeClock, arm func(int64) (wallTimeTimer, error), kill func() (bool, error), empty func() error) (*WallTimeController, error) {
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	if store == nil || clock == nil || arm == nil || kill == nil || empty == nil {
		return nil, errors.New("wall-time controller dependencies incomplete")
	}
	return &WallTimeController{binding: binding.Clone(), store: store, clock: clock, arm: arm, kill: kill, empty: empty}, nil
}

// ValidateFor binds the controller to the exact configured init before any
// persisted start fact can be interpreted by a wrapper.
func (c *WallTimeController) ValidateFor(spec InitSpec) error {
	if c == nil || spec.WallTime == nil {
		return errors.New("timed init requires its controller")
	}
	b := c.binding
	if b.Owner != spec.Owner || b.SandboxID != spec.SandboxID || b.ContainerID != spec.ContainerID || b.AttemptID != spec.AttemptID || b.WrapperEvidenceSHA256 != spec.WrapperEvidence || !reflect.DeepEqual(b.Policy, *spec.WallTime) {
		return errors.New("wall-time controller differs from init authority")
	}
	return b.Validate()
}

// Load checks immutable history without restarting a timer; an existing anchor
// makes a missing terminal fail closed instead of reopening the one-shot gate.
func (c *WallTimeController) Load() (*WallTimeAnchorRecord, error) {
	r, found, err := c.store.Load(context.Background())
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	if err := r.ValidateFor(c.binding); err != nil {
		return nil, err
	}
	clone := r.Clone()
	return &clone, nil
}

// Begin consumes the controller once after the wrapper gate, durably commits
// the original BOOTTIME start, and arms an absolute timer before any fork.
// Even on failure the returned session preserves the original failure latch.
func (c *WallTimeController) Begin() (*WallTimeSession, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.started {
		return nil, errors.New("wall-time start was already consumed or closed")
	}
	c.started = true
	s := &WallTimeSession{controller: c, stop: make(chan struct{}), cancel: make(chan struct{}), done: make(chan struct{}), failure: ""}
	c.session = s
	start, err := c.clock.Now()
	if err != nil {
		s.failure = "clock"
		s.cause = err
		close(s.done)
		return s, err
	}
	a, created, err := c.store.CommitFresh(context.Background(), start)
	if err != nil {
		s.failure = "anchor"
		s.cause = err
		close(s.done)
		return s, err
	}
	if err = a.ValidateFor(c.binding); err != nil || !created || a.StartBoottimeNS != start {
		err = errors.Join(errors.New("existing anchor cannot authorize a second execution"), err)
		s.failure = "anchor"
		s.cause = err
		close(s.done)
		return s, err
	}
	s.anchor = &a
	timer, err := c.arm(a.DeadlineBoottimeNS)
	s.timer = timer
	if err != nil || timer == nil {
		err = errors.Join(err, errors.New("absolute wall-time timer was not armed"))
		s.failure = "timer"
		s.cause = err
		close(s.done)
		return s, err
	}
	go s.monitor()
	return s, s.Check()
}

// Observation snapshots controller facts without reading or resetting time.
func (c *WallTimeController) Observation() WallTimeObservation {
	c.mu.Lock()
	s := c.session
	b := c.binding.Clone()
	c.mu.Unlock()
	o := WallTimeObservation{SchemaVersion: 1, Binding: b, State: "unarmed"}
	if s == nil {
		return o
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.anchor != nil {
		a := s.anchor.Clone()
		o.Anchor = &a
	}
	o.State = "armed"
	if s.expired {
		o.State = "expired"
	}
	if s.failure != "" {
		o.State = "unknown"
	}
	if s.evidence != nil {
		e := s.evidence.Clone()
		o.Evidence = &e
		o.State = "finished"
	}
	return o
}

// Close never cancels an active Attempt budget. Callers may close the retained
// store/domain only before Begin or after positive whole-tree finalization.
func (c *WallTimeController) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	if c.session != nil {
		c.session.mu.Lock()
		finished := c.session.evidence != nil
		c.session.mu.Unlock()
		if !finished {
			return errors.New("cannot close an active wall-time supervisor")
		}
	}
	c.closed = true
	return errors.Join(c.store.Close(), c.clock.Close())
}

// WallTimeSession retains a non-clearing expiry/error latch through fork,
// ptrace, detach, publication and the unique waiter's final ECHILD boundary.
type WallTimeSession struct {
	mu                   sync.Mutex
	controller           *WallTimeController
	anchor               *WallTimeAnchorRecord
	timer                wallTimeTimer
	stop                 chan struct{}
	cancel               chan struct{}
	cancelOnce           sync.Once
	done                 chan struct{}
	finishOnce           sync.Once
	checks               sync.WaitGroup
	ending               bool
	expired              bool
	expirySignalAccepted bool
	failure              string
	cause                error
	evidence             *WallTimeEvidence
}

// Cancelled closes when execution authority is revoked by expiry/error or
// final ECHILD. Closing it alone never claims expiry. Nil preserves legacy selects.
func (s *WallTimeSession) Cancelled() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.cancel
}

// latch preserves the first failure class and all local diagnostics. It never
// needs Wrapper.mu, output-store locks, or a blocking launch critical section.
func (s *WallTimeSession) latch(failure string, err error) {
	s.mu.Lock()
	if s.failure == "" {
		s.failure = failure
	}
	s.cause = errors.Join(s.cause, err)
	s.cancelOnce.Do(func() { close(s.cancel) })
	s.mu.Unlock()
}

// Check reads the authoritative clock immediately at an execution boundary.
// A failure wakes the independent monitor; no later call can clear the latch.
func (s *WallTimeSession) Check() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.ending || s.evidence != nil {
		s.mu.Unlock()
		return errors.New("wall-time execution already ended")
	}
	s.checks.Add(1)
	s.mu.Unlock()
	defer s.checks.Done()
	now, err := s.controller.clock.Now()
	s.mu.Lock()
	if err != nil {
		if s.failure == "" {
			s.failure = "clock"
		}
		s.cause = errors.Join(s.cause, err)
	}
	if err == nil && s.anchor != nil && now < s.anchor.StartBoottimeNS {
		if s.failure == "" {
			s.failure = "clock"
		}
		s.cause = errors.Join(s.cause, errors.New("BOOTTIME moved before original start"))
	}
	if !s.ending && err == nil && s.anchor != nil && now >= s.anchor.DeadlineBoottimeNS {
		s.expired = true
	}
	blocked := s.expired || s.failure != ""
	if blocked {
		s.cancelOnce.Do(func() { close(s.cancel) })
	}
	result := s.cause
	if s.expired {
		result = errors.Join(result, errWallTimeExpired)
	}
	ending := s.ending
	timer := s.timer
	s.mu.Unlock()
	if ending {
		return errors.Join(result, errors.New("wall-time execution already ended"))
	}
	if blocked && timer != nil {
		if err := timer.Wake(); err != nil {
			s.latch("timer", err)
			result = errors.Join(result, err)
		}
	}
	return result
}

// wallTimeBoundary authorizes one nonblocking execution action without holding
// the controller mutex across it; its post-check catches concurrent expiry.
// The independent monitor remains free to kill while a kernel action is in flight.
func wallTimeBoundary(session *WallTimeSession, action func() error) error {
	if err := session.Check(); err != nil {
		return err
	}
	return errors.Join(action(), session.Check())
}

// Publish serializes only in-memory Running publication with the latch. No
// fork, ptrace, filesystem read or log operation may run inside this callback.
func (s *WallTimeSession) Publish(action func() error) error {
	if err := s.Check(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.expired || s.failure != "" || s.ending || s.evidence != nil {
		return errors.Join(errWallTimeExpired, s.cause)
	}
	return action()
}

// monitor owns no Wait4 authority. After any expiry/failure it repeatedly kills
// descendants until the sole execution waiter confirms namespace ECHILD.
func (s *WallTimeSession) monitor() {
	defer close(s.done)
	// Cancellation is also a poll fallback when eventfd Wake itself fails.
	err := s.timer.Wait(s.cancel)
	// A real I/O failure predates this join and must survive concurrent ECHILD.
	if err != nil && !errors.Is(err, errWallTimeTimerWake) {
		s.latch("timer", err)
	}
	select {
	case <-s.stop:
		return
	default:
	}
	s.mu.Lock()
	ending := s.ending
	if err == nil && !ending {
		s.expired = true
		s.cancelOnce.Do(func() { close(s.cancel) })
	}
	s.mu.Unlock()
	if ending {
		return
	}
	if err := s.Check(); err == nil {
		s.latch("timer", errors.New("absolute timer woke before its deadline"))
	}
	for {
		select {
		case <-s.stop:
			return
		default:
		}
		// Order the short PID1 signal syscall and its acknowledgement with the
		// external controller's independently observed frame-boundary EOF.
		s.mu.Lock()
		if s.ending {
			s.mu.Unlock()
			return
		}
		accepted, err := s.controller.kill()
		if accepted && err == nil && s.expired && s.failure == "" {
			s.expirySignalAccepted = true
		}
		s.mu.Unlock()
		if err != nil {
			s.latch("signal", err)
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-s.stop:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// observedExpirySignal reports a live monitor action at the original deadline.
// The final clock sample alone and an empty namespace signal no such action.
func (s *WallTimeSession) observedExpirySignal() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expirySignalAccepted && s.failure == ""
}

// FinishExecution is called only by the sole direct/adopted-child waiter
// immediately after positive ECHILD and before output drain or terminal I/O.
func (s *WallTimeSession) FinishExecution() {
	if s == nil {
		return
	}
	s.finishOnce.Do(func() {
		s.mu.Lock()
		s.ending = true
		e := WallTimeEvidence{SchemaVersion: 1, Binding: s.controller.binding.Clone(), ChildrenReaped: true, Failure: s.failure, Expired: s.expired}
		if s.anchor != nil {
			a := s.anchor.Clone()
			e.Anchor = &a
			now, err := s.controller.clock.Now()
			if err != nil {
				if s.failure == "" {
					s.failure = "clock"
				}
				s.cause = errors.Join(s.cause, err)
			} else {
				if now < a.StartBoottimeNS || (s.expired && now < a.DeadlineBoottimeNS) {
					if s.failure == "" {
						s.failure = "clock"
					}
					s.cause = errors.Join(s.cause, errors.New("final BOOTTIME contradicts prior supervision"))
				} else {
					e.EndBoottimeNS = &now
				}
				if now >= a.DeadlineBoottimeNS {
					s.expired = true
				}
			}
		}
		close(s.stop)
		s.cancelOnce.Do(func() { close(s.cancel) })
		timer := s.timer
		s.mu.Unlock()
		if timer != nil {
			if err := timer.Wake(); err != nil {
				s.latch("timer", err)
			}
		}
		<-s.done
		// Register-before-read checks cannot outlive descriptor closure or erase
		// a real clock failure at the final ECHILD boundary.
		s.checks.Wait()
		if timer != nil {
			if err := timer.Close(); err != nil {
				s.latch("close", err)
			}
		}
		// Clock close participates in the terminal result; later constructor
		// cleanup calls are idempotent and cannot erase this captured failure.
		if err := errors.Join(s.controller.clock.Close(), s.controller.store.Close()); err != nil {
			s.latch("close", err)
		}
		s.mu.Lock()
		e.Failure = s.failure
		e.Expired = s.expired
		s.evidence = &e
		s.mu.Unlock()
	})
}

// FinishPreExec obtains an actual ECHILD observation when no child was handed
// to a runner; it does not infer whole-tree absence from a Start error alone.
func (s *WallTimeSession) FinishPreExec() error {
	if s == nil {
		return nil
	}
	if err := s.controller.empty(); err != nil {
		return fmt.Errorf("%w: %v", errDescendantCleanupUnconfirmed, err)
	}
	s.FinishExecution()
	return nil
}

// Evidence returns only the frozen post-ECHILD supervision result. Unknown
// cleanup never produces a timing result suitable for a terminal or Wait.
func (s *WallTimeSession) Evidence() (WallTimeEvidence, error) {
	if s == nil {
		return WallTimeEvidence{}, errors.New("missing wall-time session")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.evidence == nil {
		return WallTimeEvidence{}, errors.New("wall-time execution has no verified end boundary")
	}
	e := s.evidence.Clone()
	return e, e.Validate()
}

// WallTimeChildRunner is mandatory for a timed Attempt and carries the same
// non-resettable cancellation authority through the entire restricted start.
type WallTimeChildRunner interface {
	StartWithWallTime(domain.ProcessSpec, io.Writer, io.Writer, *WallTimeSession) (Child, error)
}
