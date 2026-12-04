package daemon

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/logstore"
	"mydocker/internal/operation"
	"mydocker/internal/outputquota"
	"mydocker/internal/shim"
	"mydocker/internal/state"
)

// TestWallTimeFinalProjectionAndOutputFence preserves timer facts without aliasing and refuses missing, conflicting or unbound final evidence.
func TestWallTimeFinalProjectionAndOutputFence(t *testing.T) {
	n := int64(1000)
	now := time.Unix(1, 0)
	outcome := domain.ExitOutcome(23, domain.EvidenceFalse, now, now.Add(time.Second), time.Second)
	outcome.WallTime = &domain.WallTimeResult{SchemaVersion: 1, LimitMilliseconds: n, State: domain.WallTimeReached}
	projected := projectOutcome(outcome)
	if projected.WallTime == nil || projected.WallTime.State != domain.WallTimeReached || *projected.ExitCode != 23 {
		t.Fatal("projection lost independent timer/process facts")
	}
	projected.WallTime.State = "changed"
	if outcome.WallTime.State != domain.WallTimeReached {
		t.Fatal("projection aliases authority")
	}
	a := lifecycle.ContainerOutputAuthority{}
	a.Pair.Container.Spec.Limits.WallTimeLimitMilliseconds = &n
	a.Pair.Attempt.Outcome = outcome.Clone()
	if err := validateOutputWallTimeOutcome(a, outcome); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"", domain.WallTimeNotReached, domain.WallTimeUnknown} {
		changed := outcome.Clone()
		if state == "" {
			changed.WallTime = nil
		} else {
			changed.WallTime.State = state
		}
		if validateOutputWallTimeOutcome(a, changed) == nil {
			t.Fatal("contradictory final accepted")
		}
	}
	a.Pair.Container.Spec.Limits.WallTimeLimitMilliseconds = nil
	if validateOutputWallTimeOutcome(a, outcome) == nil {
		t.Fatal("unbound terminal result accepted")
	}
	a.Pair.Attempt.Outcome = domain.PendingOutcome()
	a.Pair.Container.Spec.Limits.WallTimeLimitMilliseconds = &n
	if err := validateOutputWallTimeOutcome(a, outcome); err != nil {
		t.Fatal("pending state must allow a separately validated terminal to precede the watcher", err)
	}
}

// timedOutputFixture builds real config, terminal and spool encodings with explicitly synthetic clock/child facts; it performs no clock, namespace or process probe.
func timedOutputFixture(t *testing.T, quota bool) (completionFixture, logCompletionEvidence, quotaLogEvidence) {
	t.Helper()
	f := newCompletionFixture(t, false, false, false)
	if err := f.writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.config.LogPath); err != nil {
		t.Fatal(err)
	}
	n := int64(1000)
	f.config.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	var err error
	f.config, err = shim.BindRuntimeSecurity(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if quota {
		limit := outputquota.MinSpoolBytes
		f.config, err = shim.BindRuntimeOutputQuota(f.config, &limit)
		if err != nil {
			t.Fatal(err)
		}
		f.authority.Pair.Container.Spec.Limits.OutputSpoolLimitBytes = &limit
	}
	f.config, err = shim.BindRuntimeWallTime(f.config, &n)
	if err != nil {
		t.Fatal(err)
	}
	f.config.WrapperEvidence, err = shim.RuntimeConfigEvidence(f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.authority.Pair.Container.Spec.Process = f.config.Process.Clone()
	f.authority.Pair.Container.Spec.Limits.WallTimeLimitMilliseconds = &n
	fingerprint, err := operation.CanonicalRequestFingerprint(map[string]any{"sandbox_id": f.authority.Pair.Container.SandboxID, "container_id": f.authority.Pair.Container.ID, "attempt_id": f.authority.Pair.Attempt.ID, "process": f.config.Process.Clone(), "rootfs": f.authority.Pair.Container.Spec.RootFS})
	if err != nil {
		t.Fatal(err)
	}
	b, err := state.NewContainerCreateBinding(f.authority.Pair, f.authority.CreateBinding.CreateOperationID, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	f.authority.CreateBinding = &b
	f.authority.InitReceipt.Attributes["wrapper_evidence_sha256"] = f.config.WrapperEvidence
	if err := f.authority.Validate(); err != nil {
		t.Fatal(err)
	}
	binding, err := shim.RuntimeWallTimeAnchorBinding(f.config, shim.WallTimeClockIdentity{BootID: "12345678-1234-1234-1234-123456789abc", TimeNamespaceDevice: 1, TimeNamespaceInode: 2})
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := shim.NewWallTimeAnchorRecord(*binding, 100)
	if err != nil {
		t.Fatal(err)
	}
	end := anchor.DeadlineBoottimeNS
	proof := shim.WallTimeEvidence{SchemaVersion: 1, Binding: *binding, Anchor: &anchor, EndBoottimeNS: &end, ChildrenReaped: true, Expired: true}
	f.terminal, err = shim.NewWallTimeTerminalRecord(f.config.InitSpec(), shim.TerminalChildExit, f.terminal.Outcome, f.terminal.ChildExit, "", f.terminal.RecordedAt, proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := shim.ValidateRuntimeWallTimeTerminal(f.config, f.terminal); err != nil {
		t.Fatal(err)
	}
	writeCompletionJSON(t, filepath.Join(filepath.Dir(f.config.LogPath), "shim.json"), f.config)
	writeCompletionJSON(t, f.config.TerminalPath, f.terminal)
	// The ordinary host cannot manufacture root-owned deadline files. This in-memory evidence is used only for pure final/state fences below.
	identity := logstore.Identity{ContainerID: f.config.ContainerID, AttemptID: f.config.AttemptID}
	var options []logstore.Option
	if quota {
		q, err := shim.RuntimeOutputQuotaBinding(f.config)
		if err != nil {
			t.Fatal(err)
		}
		options = append(options, logstore.WithOutputQuota(*q))
	}
	f.writer, err = logstore.Open(f.config.LogPath, identity, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.writer.Close(); err != nil {
			t.Error(err)
		}
	})
	request := logstore.SealRequest{Owner: f.config.Owner, Identity: identity, WrapperEvidenceSHA256: f.config.WrapperEvidence, TerminalSHA256: f.terminal.ChecksumSHA256}
	if quota {
		if _, err := f.writer.Consume(logstore.StreamStdout, []byte{0, 255, 'x'}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.writer.FinalizeOutput(request); err != nil {
			t.Fatal(err)
		}
		q, _ := shim.RuntimeOutputQuotaBinding(f.config)
		reader, err := logstore.OpenQuotaReader(context.Background(), f.config.LogPath, identity, *q)
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := reader.ReadQuotaSnapshot(context.Background(), 0, 0, &request)
		if err != nil {
			t.Fatal(err)
		}
		return f, logCompletionEvidence{}, quotaLogEvidence{Snapshot: snapshot, Terminal: &f.terminal}
	}
	if _, err := f.writer.Append(logstore.StreamStdout, []byte{0, 255, 'x'}); err != nil {
		t.Fatal(err)
	}
	seal, err := f.writer.Seal(request)
	if err != nil {
		t.Fatal(err)
	}
	return f, logCompletionEvidence{Seal: seal, Terminal: f.terminal}, quotaLogEvidence{}
}

// TestTimedOutputFinalFences uses actual terminal/footer encoders to reject missing or differing results while preserving an independent child exit 23.
func TestTimedOutputFinalFences(t *testing.T) {
	for _, quota := range []bool{false, true} {
		name := "legacy-footer"
		if quota {
			name = "quota-footer"
		}
		t.Run(name, func(t *testing.T) {
			f, legacy, bounded := timedOutputFixture(t, quota)
			check := func(a lifecycle.ContainerOutputAuthority) error {
				if quota {
					return validateQuotaEvidence(a, bounded)
				}
				return validateCompletionEvidence(a, legacy)
			}
			if err := check(f.authority); err != nil {
				t.Fatal("validated terminal may precede pending watcher", err)
			}
			final := f.authority.Clone()
			final.Pair.Attempt.Outcome = f.terminal.Outcome.Clone()
			final.Pair.Container.Status.Outcome = final.Pair.Attempt.Outcome.Clone()
			if err := check(final); err != nil {
				t.Fatal(err)
			}
			if *projectOutcome(final.Pair.Attempt.Outcome).ExitCode != 23 {
				t.Fatal("wall time replaced child exit")
			}
			for _, timerState := range []string{"", domain.WallTimeNotReached, domain.WallTimeUnknown} {
				changed := final.Clone()
				if timerState == "" {
					changed.Pair.Attempt.Outcome.WallTime = nil
				} else {
					changed.Pair.Attempt.Outcome.WallTime.State = timerState
				}
				if check(changed) == nil {
					t.Fatal("accepted conflicting final timer result", timerState)
				}
			}
			drift := f.config
			changedN := int64(1001)
			drift.WallTimeLimitMilliseconds = &changedN
			if validateOutputWallTimeConfig(f.authority, drift) == nil {
				t.Fatal("runtime copied another limit")
			}
			changed := f.config
			changed.SandboxID = "other-sandbox"
			changed.WrapperEvidence, _ = shim.RuntimeConfigEvidence(changed)
			if shim.ValidateRuntimeWallTimeTerminal(changed, f.terminal) == nil {
				t.Fatal("full config drift accepted")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if !errors.Is(verifyOutputWallTimeTerminal(ctx, f.config, f.terminal), context.Canceled) {
				t.Fatal("timed deadline read ignored cancellation")
			}
			// A real loader must reject this missing root-owned anchor, rather than trust the synthetic terminal claim alone.
			before, err := os.ReadFile(f.config.LogPath)
			if err != nil {
				t.Fatal(err)
			}
			if quota {
				if _, err := f.registry.LocateQuotaSnapshot(context.Background(), f.authority, 0, 0); err == nil {
					t.Fatal("missing deadline was accepted")
				}
			} else {
				if _, err := f.registry.LocateCompletion(context.Background(), f.authority); err == nil {
					t.Fatal("missing deadline was accepted")
				}
			}
			after, err := os.ReadFile(f.config.LogPath)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("failed proof changed spool")
			}
			if quota {
				missing := bounded
				missing.Terminal = nil
				if validateQuotaEvidence(final, missing) == nil {
					t.Fatal("final state without terminal accepted")
				}
			}
		})
	}
}
