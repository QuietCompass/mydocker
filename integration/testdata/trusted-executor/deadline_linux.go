//go:build linux

package main

import "time"

// armRuntimeDeadlineLocked starts one relative, monotonic timer after the
// original Start acknowledgement. Replay reads its original response bytes.
func (e *executor) armRuntimeDeadlineLocked(c *command, milliseconds int) {
	c.snapshot.DeadlineMS = milliseconds
	c.snapshot.DeadlineState = "armed"
	c.deadlineTimer = time.AfterFunc(time.Duration(milliseconds)*time.Millisecond, func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if c.snapshot.DeadlineState != "armed" {
			return
		}
		c.deadlineTimer = nil
		reply, err := e.parent.Exchange(c.runtimeID, "cancel", nil, nil, 0, 0)
		switch {
		case err != nil:
			c.snapshot.DeadlineState = "expired_unknown"
			c.snapshot.DeadlineError = err.Error()
		case reply.Cancel == nil:
			c.snapshot.DeadlineState = "expired_unknown"
			c.snapshot.DeadlineError = "runtime cancellation acknowledgement missing"
		case reply.Cancel.Delivered:
			c.snapshot.DeadlineState = "expired_delivered"
			c.snapshot.InputClosed = true
		default:
			c.snapshot.DeadlineState = "expired_no_delivery"
		}
	})
}

// stopRuntimeDeadlineLocked lets the first terminal observation, explicit
// command cancel or session shutdown withdraw an as-yet undispatched timer.
// A queued callback rechecks the same state while holding the same mutex.
func (c *command) stopRuntimeDeadlineLocked(reason string) {
	if c.snapshot.DeadlineState == "armed" {
		c.deadlineTimer.Stop()
		c.deadlineTimer = nil
		c.snapshot.DeadlineState = reason
	}
}

// deadlineRequested keeps a subsequent external Cancel from claiming a prior
// deadline acknowledgement, including an unresolved or raced delivery.
func (c *command) deadlineRequested() bool {
	switch c.snapshot.DeadlineState {
	case "expired_delivered", "expired_no_delivery", "expired_unknown":
		return true
	}
	return false
}
