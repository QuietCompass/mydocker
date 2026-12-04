//go:build linux

package shim

import "time"

// finishTimedDescendants retains the only remaining adopted-child wait
// authority after a bounded foreground cleanup failed. It publishes no
// terminal; only positive global ECHILD can stop the active supervisor.
func finishTimedDescendants(reaper descendantWaiter, supervision *WallTimeSession) {
	for {
		if reapDescendants(reaper) == nil {
			supervision.FinishExecution()
			return
		}
		time.Sleep(descendantCleanupPollInterval)
	}
}
