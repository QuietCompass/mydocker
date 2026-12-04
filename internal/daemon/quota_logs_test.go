package daemon

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/logstore"
	"mydocker/internal/outputquota"
	"mydocker/internal/shim"
	"mydocker/internal/state"
)

// newQuotaReadFixture builds a bounded spool with production config, state binding, terminal and footer encoders using only temporary regular files.
func newQuotaReadFixture(t *testing.T) completionFixture {
	t.Helper()
	return newQuotaFixtureForProfile(t, false)
}

// newQuotaFixtureForProfile writes a real bounded spool and config under the
// original test owner, using the selected profile's separate receipt issuers.
func newQuotaFixtureForProfile(t *testing.T, executor bool) completionFixture {
	t.Helper()
	f := newCompletionFixture(t, false, false, false)
	if err := f.writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.config.LogPath); err != nil {
		t.Fatal(err)
	}
	var admission *domain.ExecutorBinding
	if executor {
		admission = prepareQuotaExecutorFixture(t, &f)
	}
	n := outputquota.MinSpoolBytes
	var err error
	f.config, err = shim.BindRuntimeOutputQuota(f.config, &n)
	if err != nil {
		t.Fatal(err)
	}
	if executor {
		f.config.Process.Executor = f.authority.Pair.Container.Spec.Process.Executor.Clone()
		f.config, err = shim.BindRuntimeExecutor(f.config, admission)
		if err != nil {
			t.Fatal(err)
		}
	}
	f.config.WrapperEvidence, err = shim.RuntimeConfigEvidence(f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.authority.Pair.Container.Spec.Limits.OutputSpoolLimitBytes = &n
	pair := f.authority.Pair
	spec := pair.Container.Spec
	request := lifecycle.ContainerCreateRequest{OperationID: f.authority.CreateBinding.CreateOperationID, SandboxID: pair.Container.SandboxID,
		ContainerID: pair.Container.ID, AttemptID: pair.Attempt.ID, Process: spec.Process, ImageDigest: spec.ImageDigest, RootFS: spec.RootFS,
		RootfsView: spec.RootfsView, Workspace: spec.Workspace}
	intent, err := request.Binding()
	if err != nil {
		t.Fatal(err)
	}
	b, err := state.NewContainerCreateBinding(pair, request.OperationID, intent.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	f.authority.CreateBinding = &b
	if executor {
		bindQuotaExecutorReceipts(t, &f)
	} else {
		f.authority.InitReceipt.Attributes["wrapper_evidence_sha256"] = f.config.WrapperEvidence
	}
	if err := f.authority.Validate(); err != nil {
		t.Fatal(err)
	}
	f.terminal, err = shim.NewTerminalRecord(f.config.InitSpec(), shim.TerminalChildExit, f.terminal.Outcome, f.terminal.ChildExit, "", f.terminal.RecordedAt)
	if err != nil {
		t.Fatal(err)
	}
	writeCompletionJSON(t, filepath.Join(filepath.Dir(f.config.LogPath), "shim.json"), f.config)
	binding, err := shim.RuntimeOutputQuotaBinding(f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.writer, err = logstore.Open(f.config.LogPath, binding.Identity, logstore.WithOutputQuota(*binding))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.writer.Close(); err != nil {
			t.Error(err)
		}
	})
	return f
}

// finalizeQuotaFixture commits the exact terminal before attempting the bounded final control record.
func finalizeQuotaFixture(t *testing.T, f completionFixture) {
	t.Helper()
	store, err := shim.NewFileTerminalStore(f.config.TerminalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Commit(f.terminal); err != nil {
		t.Fatal(err)
	}
	if _, err := f.writer.FinalizeOutput(logstore.SealRequest{Owner: f.config.Owner, Identity: logstore.Identity{ContainerID: f.config.ContainerID, AttemptID: f.config.AttemptID}, WrapperEvidenceSHA256: f.config.WrapperEvidence, TerminalSHA256: f.terminal.ChecksumSHA256}); err != nil {
		t.Fatal(err)
	}
}

// quotaPageRequest selects one small exact-Attempt page so binary stream continuity is exercised across calls.
func quotaPageRequest(after v1.LogCursor) v1.QuotaLogsRequest {
	return v1.QuotaLogsRequest{ContainerID: "container-1", AttemptID: "attempt-1", After: after, Limit: 1}
}

// TestQuotaReadFourStatesAndBinaryPages checks live/pending/truncated/final observations and daemon registry reopen without any registration or lifecycle changes.
func TestQuotaReadFourStatesAndBinaryPages(t *testing.T) {
	for _, test := range []string{"empty-unsealed", "empty-complete", "binary-complete", "truncated-unsealed", "truncated-final", "reopened-truncated"} {
		t.Run(test, func(t *testing.T) {
			f := newQuotaReadFixture(t)
			expected := v1.QuotaLogUnsealed
			if test == "binary-complete" {
				for _, part := range []struct {
					s logstore.Stream
					p []byte
				}{{logstore.StreamStdout, []byte{0, 255, 'a'}}, {logstore.StreamStderr, []byte{'e', 0, 254}}, {logstore.StreamStdout, []byte{'z'}}} {
					if _, err := f.writer.Consume(part.s, part.p); err != nil {
						t.Fatal(err)
					}
				}
			}
			truncated := strings.Contains(test, "truncated")
			if truncated {
				result, err := f.writer.Consume(logstore.StreamStdout, bytes.Repeat([]byte{0, 255}, 80000))
				if err != nil || !result.Truncated {
					t.Fatal(result, err)
				}
				if _, err := f.writer.Consume(logstore.StreamStderr, []byte("dropped")); err != nil {
					t.Fatal(err)
				}
				expected = v1.QuotaLogTruncatedUnsealed
			}
			if test == "reopened-truncated" {
				if err := f.writer.Close(); err != nil {
					t.Fatal(err)
				}
				binding, _ := shim.RuntimeOutputQuotaBinding(f.config)
				var err error
				f.writer, err = logstore.Open(f.config.LogPath, binding.Identity, logstore.WithOutputQuota(*binding))
				if err != nil {
					t.Fatal(err)
				}
				defer f.writer.Close()
			}
			if test == "empty-complete" || test == "binary-complete" || test == "truncated-final" || test == "reopened-truncated" {
				finalizeQuotaFixture(t, f)
				expected = v1.QuotaLogFinalComplete
				if truncated {
					expected = v1.QuotaLogFinalTruncated
				}
			}
			for i := 0; i < 2; i++ {
				registry, err := NewRuntimeLogRegistry(f.root)
				if err != nil {
					t.Fatal(err)
				}
				f.registry = registry
				s := completionServiceFixture(f)
				before := f.authority.Clone()
				status, err := s.GetQuotaLogCompletion(context.Background(), v1.RequestContext{RequestID: "read-quota"}, completionRequest())
				if err != nil || status.Status.State != expected {
					t.Fatalf("%+v %v", status, err)
				}
				if len(registry.owners) != 0 || len(registry.sources) != 0 || !reflect.DeepEqual(before, f.authority) {
					t.Fatal("read mutated authority or registry")
				}
				if test == "reopened-truncated" && status.Status.Dropped.CountsExact {
					t.Fatal("writer reopen invented exact drops")
				}
				if test == "truncated-unsealed" && (status.Status.Dropped == nil || status.Status.Dropped.CountsExact) {
					t.Fatal("missing durable lower bound")
				}
				var after v1.LogCursor
				var stdout, stderr []byte
				var frames int
				for {
					page, err := s.QuotaLogs(context.Background(), v1.RequestContext{RequestID: "page-quota"}, quotaPageRequest(after))
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(page.Status, status.Status) {
						t.Fatal("paging/status snapshot differs on immutable file")
					}
					for _, frame := range page.Frames {
						frames++
						if frame.Stream == "stdout" {
							stdout = append(stdout, frame.Payload...)
						} else {
							stderr = append(stderr, frame.Payload...)
						}
					}
					after = page.NextCursor
					if !page.HasMore {
						break
					}
				}
				if uint64(len(stdout)) != status.Status.Retained.StdoutBytes || uint64(len(stderr)) != status.Status.Retained.StderrBytes {
					t.Fatal("raw payload count mismatch")
				}
				if test == "binary-complete" && (!bytes.Equal(stdout, []byte{0, 255, 'a', 'z'}) || !bytes.Equal(stderr, []byte{'e', 0, 254}) || frames != 3) {
					t.Fatal("binary output changed")
				}
			}
		})
	}
}

// quotaReadHook injects a deterministic boundary after real descriptor verification, retaining the real artifact recheck.
type quotaReadHook struct {
	*LogRegistry
	after func()
}

// LocateQuotaSnapshot delegates production I/O before injecting state changes for the final publication fence.
func (h quotaReadHook) LocateQuotaSnapshot(ctx context.Context, a lifecycle.ContainerOutputAuthority, c logstore.Cursor, n int) (quotaLogEvidence, error) {
	e, err := h.LogRegistry.LocateQuotaSnapshot(ctx, a, c, n)
	if h.after != nil {
		h.after()
	}
	return e, err
}

// TestQuotaReadFencesStateAndArtifacts rejects deletion, valid identity drift and post-scan file replacement while allowing ordinary captured terminal progress.
func TestQuotaReadFencesStateAndArtifacts(t *testing.T) {
	for _, test := range []string{"deleted", "receipt", "cancel", "config-after-scan", "log-after-scan", "config-during-second-view", "wrong-exit", "phase-progress"} {
		t.Run(test, func(t *testing.T) {
			f := newQuotaReadFixture(t)
			finalizeQuotaFixture(t, f)
			a := f.authority.Clone()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			deleted := false
			mutateConfig := func() {
				p := filepath.Join(filepath.Dir(f.config.LogPath), "shim.json")
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, append(raw, ' '), 0600); err != nil {
					t.Fatal(err)
				}
			}
			s := &Service{queries: completionTestQuery{read: func(context.Context, domain.ContainerID) (lifecycle.ContainerOutputAuthority, error) {
				calls++
				if calls == 2 && test == "config-during-second-view" {
					mutateConfig()
				}
				if deleted {
					return lifecycle.ContainerOutputAuthority{}, state.ErrNotFound
				}
				return a.Clone(), nil
			}}, logs: quotaReadHook{LogRegistry: f.registry, after: func() {
				switch test {
				case "deleted":
					deleted = true
				case "receipt":
					a.InitReceipt.EvidenceSHA256 = strings.Repeat("c", 64)
				case "cancel":
					cancel()
				case "config-after-scan":
					mutateConfig()
				case "log-after-scan":
					p := f.config.LogPath
					raw, err := os.ReadFile(p)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(p, p+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, raw, 0600); err != nil {
						t.Fatal(err)
					}
				case "wrong-exit", "phase-progress":
					if err := a.Pair.Transition(domain.AttemptRunning, domain.PendingOutcome()); err != nil {
						t.Fatal(err)
					}
					outcome := f.terminal.Outcome.Clone()
					if test == "wrong-exit" {
						code := int32(4)
						outcome.ExitCode = &code
					}
					if err := a.Pair.Transition(domain.AttemptStopped, outcome); err != nil {
						t.Fatal(err)
					}
				}
			}}}
			response, err := s.GetQuotaLogCompletion(ctx, v1.RequestContext{RequestID: "race-read"}, completionRequest())
			if test == "phase-progress" {
				if err != nil || response.Status.State != v1.QuotaLogFinalComplete {
					t.Fatal(response, err)
				}
			} else if err == nil || response.SchemaVersion != 0 {
				t.Fatal("unsafe read returned success", response, err)
			}
		})
	}
}

// TestQuotaReadIncompleteAndContradictoryAuthority never converts missing, partial or foreign artifacts into successful unsealed observations.
func TestQuotaReadIncompleteAndContradictoryAuthority(t *testing.T) {
	for _, test := range []string{"no-init", "state-policy", "config-policy", "missing-log", "missing-config", "partial-log", "corrupt-log", "non-child-final", "non-child-unsealed", "terminal-appears"} {
		t.Run(test, func(t *testing.T) {
			f := newQuotaReadFixture(t)
			switch test {
			case "no-init":
				f.authority.InitReceipt = nil
				f.authority.HostBinding = nil
			case "state-policy":
				n := outputquota.MinSpoolBytes + 1
				f.authority.Pair.Container.Spec.Limits.OutputSpoolLimitBytes = &n
				b, err := state.NewContainerCreateBinding(f.authority.Pair, f.authority.CreateBinding.CreateOperationID, f.authority.CreateBinding.RequestFingerprint)
				if err != nil {
					t.Fatal(err)
				}
				f.authority.CreateBinding = &b
			case "config-policy":
				config := f.config
				config.OutputQuotaSHA256 = strings.Repeat("c", 64)
				writeCompletionJSON(t, filepath.Join(filepath.Dir(config.LogPath), "shim.json"), config)
			case "missing-log":
				if err := os.Remove(f.config.LogPath); err != nil {
					t.Fatal(err)
				}
			case "missing-config":
				if err := os.Remove(filepath.Join(filepath.Dir(f.config.LogPath), "shim.json")); err != nil {
					t.Fatal(err)
				}
			case "partial-log":
				file, err := os.OpenFile(f.config.LogPath, os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = file.Write([]byte{1})
				if err != nil {
					t.Fatal(err)
				}
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
			case "corrupt-log":
				file, err := os.OpenFile(f.config.LogPath, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = file.WriteAt([]byte{1}, 0)
				if err != nil {
					t.Fatal(err)
				}
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
			case "non-child-final", "non-child-unsealed":
				record, err := shim.NewTerminalRecord(f.config.InitSpec(), shim.TerminalStartFailed, domain.NotApplicableOutcome(), nil, "exec failed", f.terminal.RecordedAt)
				if err != nil {
					t.Fatal(err)
				}
				f.terminal = record
				if test == "non-child-final" {
					finalizeQuotaFixture(t, f)
				} else {
					writeCompletionJSON(t, f.config.TerminalPath, record)
				}
			}
			s := completionServiceFixture(f)
			if test == "terminal-appears" {
				s.logs = quotaReadHook{LogRegistry: f.registry, after: func() { writeCompletionJSON(t, f.config.TerminalPath, f.terminal) }}
			}
			response, err := s.GetQuotaLogCompletion(context.Background(), v1.RequestContext{RequestID: "bad-read"}, completionRequest())
			if test == "non-child-unsealed" {
				if err != nil || response.Status.State != v1.QuotaLogUnsealed {
					t.Fatal(response, err)
				}
			} else if err == nil || response.SchemaVersion != 0 {
				t.Fatal("incomplete authority accepted", response, err)
			}
		})
	}
}

// TestQuotaReadGateIsBoundedAndCancellationIndependent uses channels to prove overload/cancel behavior without timing thresholds or writer/state locks.
func TestQuotaReadGateIsBoundedAndCancellationIndependent(t *testing.T) {
	f := newQuotaReadFixture(t)
	entered := make(chan struct{}, maximumConcurrentQuotaReads)
	resume := make(chan struct{})
	var wg sync.WaitGroup
	s := &Service{logs: f.registry, queries: completionTestQuery{read: func(context.Context, domain.ContainerID) (lifecycle.ContainerOutputAuthority, error) {
		entered <- struct{}{}
		<-resume
		return f.authority.Clone(), nil
	}}}
	// Directly hold permits to isolate admission from storage scheduling.
	releases := make([]func(), 0, maximumConcurrentQuotaReads)
	for i := 0; i < maximumConcurrentQuotaReads; i++ {
		release, err := s.quotaReads.acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	_, err := s.GetQuotaLogCompletion(context.Background(), v1.RequestContext{RequestID: "overload"}, completionRequest())
	var apiErr *v1.Error
	if !errors.As(err, &apiErr) || apiErr.Code != v1.CodeUnavailable {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.GetQuotaLogCompletion(ctx, v1.RequestContext{RequestID: "canceled"}, completionRequest()); err == nil {
		t.Fatal("canceled call accepted")
	}
	for _, release := range releases {
		release()
	}
	select {
	case <-entered:
		t.Fatal("overloaded read reached state")
	default:
	}
	// A subsequent request can acquire admission after release; both state views are deliberately synchronized.
	close(resume)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := s.GetQuotaLogCompletion(context.Background(), v1.RequestContext{RequestID: "resumed"}, completionRequest()); err != nil {
			t.Error(err)
		}
	}()
	wg.Wait()
}

// quotaLegacyQuery supplies only the historical pair read, proving rejection happens before registry discovery or any file access.
type quotaLegacyQuery struct {
	queryService
	pair domain.ContainerAttempt
}

// GetContainer returns an isolated immutable pair for the old endpoint compatibility gate.
func (q quotaLegacyQuery) GetContainer(context.Context, domain.ContainerID) (domain.ContainerAttempt, error) {
	return q.pair.Clone(), nil
}

// TestQuotaLegacyEndpointsRejectBeforeReader preserves nil wire behavior while refusing explicit quota at both legacy read surfaces.
func TestQuotaLegacyEndpointsRejectBeforeReader(t *testing.T) {
	f := newQuotaReadFixture(t)
	s := completionServiceFixture(f)
	_, err := s.GetLogCompletion(context.Background(), v1.RequestContext{RequestID: "legacy-completion"}, completionRequest())
	var apiErr *v1.Error
	if !errors.As(err, &apiErr) || apiErr.Code != v1.CodeFailedPrecondition || apiErr.Field != "logs.quota" {
		t.Fatal(err)
	}
	s.queries = quotaLegacyQuery{pair: f.authority.Pair}
	s.logs = nil
	frames, err := s.LogsAfter(context.Background(), v1.RequestContext{RequestID: "legacy-page"}, v1.ListLogsRequest{ContainerID: "container-1", AttemptID: "attempt-1", Limit: 1})
	if !errors.As(err, &apiErr) || apiErr.Code != v1.CodeFailedPrecondition || len(frames) != 0 {
		t.Fatal(frames, err)
	}
	legacy := newCompletionFixture(t, false, false, false)
	status, err := completionServiceFixture(legacy).GetQuotaLogCompletion(context.Background(), v1.RequestContext{RequestID: "wrong-endpoint"}, completionRequest())
	if !errors.As(err, &apiErr) || apiErr.Code != v1.CodeFailedPrecondition || status.SchemaVersion != 0 {
		t.Fatal(status, err)
	}
}

// quotaFaultLocator inserts deterministic scan/close failures without changing trusted config derivation or suppressing its artifact checks.
type quotaFaultLocator struct {
	*LogRegistry
	read quotaSnapshotRead
}

// LocateQuotaSnapshot exercises the production locator using a controlled descriptor boundary.
func (l quotaFaultLocator) LocateQuotaSnapshot(ctx context.Context, a lifecycle.ContainerOutputAuthority, c logstore.Cursor, n int) (quotaLogEvidence, error) {
	return l.locateQuotaSnapshot(ctx, a, c, n, l.read)
}

// TestQuotaReaderFailuresEraseStatusAndFrames covers late cancellation and injected close-like failure after an otherwise valid durable scan.
func TestQuotaReaderFailuresEraseStatusAndFrames(t *testing.T) {
	for _, scenario := range []string{"close-error", "cancel", "swapped-owner-directory"} {
		t.Run(scenario, func(t *testing.T) {
			f := newQuotaReadFixture(t)
			finalizeQuotaFixture(t, f)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := completionServiceFixture(f)
			s.logs = quotaFaultLocator{LogRegistry: f.registry, read: func(ctx context.Context, path string, b logstore.QuotaBinding, after logstore.Cursor, limit int, r *logstore.SealRequest) (logstore.QuotaSnapshot, error) {
				snapshot, err := readBoundQuotaSnapshot(ctx, path, b, after, limit, r)
				if err != nil {
					t.Fatal(err)
				}
				switch scenario {
				case "close-error":
					return snapshot, errors.New("injected descriptor close failure")
				case "cancel":
					cancel()
				case "swapped-owner-directory":
					dir := filepath.Dir(path)
					if err := os.Rename(dir, dir+".old"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Fatal(err)
					}
				}
				return snapshot, nil
			}}
			page, err := s.QuotaLogs(ctx, v1.RequestContext{RequestID: "fault-page"}, quotaPageRequest(""))
			if err == nil || page.SchemaVersion != 0 || page.Frames != nil {
				t.Fatal("failed reader leaked evidence", page, err)
			}
		})
	}
}

// TestQuotaPublicClientReadsRealBoundedSpool exercises actual UDS serialization of NUL/non-UTF8 bytes, same-snapshot counters and final-truncated status.
func TestQuotaPublicClientReadsRealBoundedSpool(t *testing.T) {
	f := newQuotaReadFixture(t)
	payload := bytes.Repeat([]byte{0, 255, 7}, 60000)
	if _, err := f.writer.Consume(logstore.StreamStdout, payload); err != nil {
		t.Fatal(err)
	}
	finalizeQuotaFixture(t, f)
	client := workspaceAdapterUDS(t, completionServiceFixture(f))
	ctx := context.Background()
	final, err := client.GetQuotaLogCompletion(ctx, "container-1", "attempt-1")
	if err != nil || final.Status.State != v1.QuotaLogFinalTruncated {
		t.Fatal(final, err)
	}
	var after v1.LogCursor
	var actual []byte
	for {
		page, err := client.QuotaLogs(ctx, "container-1", "attempt-1", after, 1)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(final.Status, page.Status) {
			t.Fatal("public page/status mismatch")
		}
		for _, frame := range page.Frames {
			actual = append(actual, frame.Payload...)
		}
		after = page.NextCursor
		if !page.HasMore {
			break
		}
	}
	if !bytes.Equal(actual, payload[:len(actual)]) || uint64(len(actual)) != final.Status.Retained.StdoutBytes || final.Status.Dropped.StdoutBytesLowerBound != uint64(len(payload)-len(actual)) || !final.Status.Dropped.CountsExact {
		t.Fatal("public retained/drop contract mismatch")
	}
	_, err = client.GetLogCompletion(ctx, "container-1", "attempt-1")
	if err == nil {
		t.Fatal("legacy client falsely accepted quota completion")
	}
}

// TestQuotaCapturedOutcomeRequiresOriginalTerminal rejects lost captured history in either state view while retaining legitimate pre-terminal observations.
func TestQuotaCapturedOutcomeRequiresOriginalTerminal(t *testing.T) {
	for _, scenario := range []string{"captured-final-terminal-lost", "second-view-captured-terminal-missing", "created-pending", "running-pending"} {
		t.Run(scenario, func(t *testing.T) {
			f := newQuotaReadFixture(t)
			authority := f.authority.Clone()
			capture := func() {
				if err := authority.Pair.Transition(domain.AttemptRunning, domain.PendingOutcome()); err != nil {
					t.Fatal(err)
				}
				if err := authority.Pair.Transition(domain.AttemptStopped, f.terminal.Outcome.Clone()); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "captured-final-terminal-lost" {
				finalizeQuotaFixture(t, f)
				capture()
				if err := os.Remove(f.config.TerminalPath); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "running-pending" {
				if err := authority.Pair.Transition(domain.AttemptRunning, domain.PendingOutcome()); err != nil {
					t.Fatal(err)
				}
			}
			views := 0
			s := &Service{logs: f.registry, queries: completionTestQuery{read: func(context.Context, domain.ContainerID) (lifecycle.ContainerOutputAuthority, error) {
				views++
				if scenario == "second-view-captured-terminal-missing" && views == 2 {
					capture()
				}
				return authority.Clone(), nil
			}}}
			response, err := s.GetQuotaLogCompletion(context.Background(), v1.RequestContext{RequestID: "capture-fence"}, completionRequest())
			if strings.Contains(scenario, "captured") {
				if err == nil || response.SchemaVersion != 0 {
					t.Fatalf("captured outcome without original terminal returned evidence: %+v error=%v views=%d", response, err, views)
				}
			} else if err != nil || response.Status.State != v1.QuotaLogUnsealed || views != 2 {
				t.Fatalf("pending output lost legitimate unsealed observation: %+v %v views=%d", response, err, views)
			}
		})
	}
}
