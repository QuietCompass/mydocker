//go:build linux && amd64

package shim

// finishTimedAbortedDescendants converts neither a direct-child-specific
// ECHILD nor an abort error into namespace absence; it owns the remaining
// adopted-child wait loop after the direct child has ceased to be waitable.
func (session *restrictedWorkload) finishTimedAbortedDescendants() {
	if session.wallTime != nil {
		finishTimedDescendants(systemDescendantWaiter{}, session.wallTime)
	}
}
