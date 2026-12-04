//go:build mydocker_rootful && linux && amd64

package main

import (
	"testing"

	"mydocker/internal/isolation"
	"mydocker/internal/shim"
)

// TestNativeFixedCommandClosurePure requires original C, E and PID1 ownership
// facts before removing the shared executable leaf; a passed flag is insufficient.
func TestNativeFixedCommandClosurePure(t *testing.T) {
	facts := shim.FixedCommandEvidence{CForkAttempted: true, PID: 3, OriginalCopied: true, Attached: true, CopyAcknowledged: true, BootstrapReleased: true, FinalExecObserved: true, FinalVerified: true, Detached: true, WaitHandedToE: true, TerminalObserved: true, EReportedReap: true, EReportedClose: true, OriginalPIDFDClosed: true, ProgramClosed: true, Output: "fixed-C\n", Exit: isolation.CommandAnchorExit{PID: 3, Code: 1}, Anchor: shim.CommandAnchorBirthEvidence{Reaped: true, Closed: true}, Snapshot: &shim.FixedCommandSnapshot{}}
	makeRecord := func(f shim.FixedCommandEvidence) anchorCaseRecord {
		return anchorCaseRecord{Case: "release", PID1Reaped: true, PIDFDClosed: true, Result: shim.NativeAnchorRecord{Case: "release", Passed: true, ProcMounted: true, ProcUnmounted: true, OwnedFiles: 9, ClosedFiles: 9, FixedCommand: &f}}
	}
	if !fixedCommandCaseReleased(makeRecord(facts)) {
		t.Fatal("complete fixed ownership refused")
	}
	for _, mutate := range []func(*shim.FixedCommandEvidence){
		func(f *shim.FixedCommandEvidence) { f.CForkAttempted = false }, func(f *shim.FixedCommandEvidence) { f.Unknown = true }, func(f *shim.FixedCommandEvidence) { f.ClosedReferenceDomain = true },
		func(f *shim.FixedCommandEvidence) { f.Attached = false }, func(f *shim.FixedCommandEvidence) { f.FinalVerified = false },
		func(f *shim.FixedCommandEvidence) { f.Detached = false }, func(f *shim.FixedCommandEvidence) { f.WaitHandedToE = false },
		func(f *shim.FixedCommandEvidence) { f.EReportedReap = false }, func(f *shim.FixedCommandEvidence) { f.EReportedClose = false },
		func(f *shim.FixedCommandEvidence) { f.OriginalPIDFDClosed = false }, func(f *shim.FixedCommandEvidence) { f.ProgramClosed = false },
		func(f *shim.FixedCommandEvidence) { f.Anchor.Reaped = false }, func(f *shim.FixedCommandEvidence) { f.Snapshot = nil },
		func(f *shim.FixedCommandEvidence) { f.Exit.PID++ }, func(f *shim.FixedCommandEvidence) { f.Output = "" },
	} {
		bad := facts
		mutate(&bad)
		if fixedCommandCaseReleased(makeRecord(bad)) {
			t.Fatal("partial closure accepted")
		}
	}
	for _, mutate := range []func(*anchorCaseRecord){func(r *anchorCaseRecord) { r.PID1Reaped = false }, func(r *anchorCaseRecord) { r.PIDFDClosed = false }, func(r *anchorCaseRecord) { r.Result.ClosedFiles-- }, func(r *anchorCaseRecord) { r.Result.ProcUnmounted = false }} {
		bad := makeRecord(facts)
		mutate(&bad)
		if fixedCommandCaseReleased(bad) {
			t.Fatal("missing controller closure accepted")
		}
	}
}
