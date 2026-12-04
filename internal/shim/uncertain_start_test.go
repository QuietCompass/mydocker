package shim

import (
	"errors"
	"io"
	"path/filepath"
	"testing"

	"mydocker/internal/domain"
)

// TestUncertainExecRequiresQuiescenceBeforeTerminal ensures missing exec
// evidence is never treated as pre-exec or allowed to hide a surviving tree.
func TestUncertainExecRequiresQuiescenceBeforeTerminal(t *testing.T) {
	for _, quiescent := range []bool{false, true} {
		t.Run(map[bool]string{false: "unconfirmed_cleanup", true: "verified_cleanup"}[quiescent], func(t *testing.T) {
			injected := errors.New("helper exited without final exec event")
			store := &memoryTerminalStore{}
			runner := &fakeRunner{err: NewUncertainChildStartError(injected, quiescent)}
			wrapper, err := NewInit(testInitSpec(t, "op-uncertain", "container-uncertain", "attempt-uncertain"), InitDependencies{
				Runner: runner, Stdout: io.Discard, Stderr: io.Discard,
				Terminal: store, Clock: fixedClock{now: testTime()},
			})
			if err != nil {
				t.Fatal(err)
			}
			_, releaseErr := wrapper.Release()
			if !errors.Is(releaseErr, injected) {
				t.Fatalf("original exec uncertainty was lost: %v", releaseErr)
			}
			if _, err := wrapper.Release(); !IsCode(err, CodeAlreadyReleased) {
				t.Fatalf("ambiguous start allowed gate reuse: %v", err)
			}
			observation, err := wrapper.Inspect()
			if !quiescent {
				if !IsCode(releaseErr, CodeUnavailable) || !IsCode(err, CodeUnavailable) || store.CommitCount() != 0 {
					t.Fatalf("unconfirmed tree was published: release=%v inspect=%v commits=%d", releaseErr, err, store.CommitCount())
				}
				return
			}
			if !IsCode(releaseErr, CodeStartFailed) || err != nil || observation.State != StateTerminal || observation.Terminal == nil {
				t.Fatalf("verified abort did not become terminal: release=%v inspect=%v observation=%+v", releaseErr, err, observation)
			}
			record := observation.Terminal
			if record.SchemaVersion != UncertainStartTerminalVersion || record.Reason != TerminalStartUnknown || record.Outcome.Presence != domain.OutcomeUnknown || record.ChildExit != nil {
				t.Fatalf("ambiguous exec gained invented facts: %+v", record)
			}
		})
	}
}

// TestUncertainStartTerminalSurvivesReopenAndRejectsLegacyVersion verifies
// persisted ambiguity remains distinct from both legacy pre/post-exec reasons.
func TestUncertainStartTerminalSurvivesReopenAndRejectsLegacyVersion(t *testing.T) {
	spec := testInitSpec(t, "op-uncertain-file", "container-uncertain-file", "attempt-uncertain-file")
	record, err := NewTerminalRecord(spec, TerminalStartUnknown, domain.UnknownOutcome(domain.EvidenceUnknown), nil, "final exec unknown; tree absent", testTime())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateTempDir(t), "terminal.json")
	store, err := NewFileTerminalStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Commit(record); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileTerminalStore(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, found, err := reopened.Load()
	if err != nil || !found || loaded.ChecksumSHA256 != record.ChecksumSHA256 || loaded.Reason != TerminalStartUnknown {
		t.Fatalf("reopened terminal = %+v, found=%t error=%v", loaded, found, err)
	}
	loaded.SchemaVersion = SchemaVersion
	loaded.ChecksumSHA256, err = terminalChecksum(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.Validate(); err == nil {
		t.Fatal("v1 terminal accepted unknown-exec vocabulary with a valid checksum")
	}
	for _, reason := range []TerminalReason{TerminalStartFailed, TerminalLaunchAborted} {
		outcome := domain.NotApplicableOutcome()
		if reason == TerminalLaunchAborted {
			outcome = domain.UnknownOutcome(domain.EvidenceUnknown)
		}
		legacy, err := NewTerminalRecord(spec, reason, outcome, nil, "legacy reason", testTime())
		if err != nil || legacy.SchemaVersion != SchemaVersion {
			t.Fatalf("legacy reason changed version: %+v %v", legacy, err)
		}
	}
}
