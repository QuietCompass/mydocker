package daemon

import (
	"context"
	"errors"
	"reflect"
	"sync"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/logstore"
	"mydocker/internal/server"
	"mydocker/internal/shim"
)

const maximumConcurrentQuotaReads = 4

// quotaReadGate bounds simultaneous full scans and page allocations without queuing or holding state/writer locks.
type quotaReadGate struct {
	once  sync.Once
	slots chan struct{}
}

// acquire reserves one read or reports overload immediately; callers release only after all publication fences.
func (g *quotaReadGate) acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.once.Do(func() { g.slots = make(chan struct{}, maximumConcurrentQuotaReads) })
	select {
	case g.slots <- struct{}{}:
		return func() { <-g.slots }, nil
	default:
		return nil, v1.NewError(v1.CodeUnavailable, "logs.quota", "quota observation concurrency limit reached")
	}
}

// quotaLogEvidence keeps private terminal and artifact fences out of public wire objects.
type quotaLogEvidence struct {
	Snapshot logstore.QuotaSnapshot
	Terminal *shim.TerminalRecord
	recheck  func(context.Context) error
}

// quotaLogLocator derives policy only from verified original config/state authority, never from log sniffing or registry adoption.
type quotaLogLocator interface {
	SupportsLogCompletion() bool
	LocateQuotaSnapshot(context.Context, lifecycle.ContainerOutputAuthority, logstore.Cursor, int) (quotaLogEvidence, error)
}

var _ server.QuotaLogService = (*Service)(nil)

// quotaLogDependencies shares the exact state, locator and trusted-root requirement between discovery and quota reads without opening workload artifacts.
func (s *Service) quotaLogDependencies() (outputAuthorityQuery, quotaLogLocator, bool) {
	queries, hasQueries := s.queries.(outputAuthorityQuery)
	locator, hasLocator := s.logs.(quotaLogLocator)
	return queries, locator, hasQueries && hasLocator && locator.SupportsLogCompletion()
}

// QuotaLogs returns retained raw bytes and status from one bounded synchronized snapshot.
func (s *Service) QuotaLogs(ctx context.Context, c v1.RequestContext, r v1.QuotaLogsRequest) (v1.QuotaLogsResponse, error) {
	if err := validateReadCall(ctx, c); err != nil {
		return v1.QuotaLogsResponse{}, err
	}
	if err := r.Validate(); err != nil {
		return v1.QuotaLogsResponse{}, err
	}
	release, err := s.quotaReads.acquire(ctx)
	if err != nil {
		return v1.QuotaLogsResponse{}, MapError(err)
	}
	defer release()
	after, _ := v1.ParseLogCursor(r.After, r.ContainerID, r.AttemptID)
	evidence, err := s.observeQuota(ctx, c, v1.GetLogCompletionRequest{ContainerID: r.ContainerID, AttemptID: r.AttemptID}, logstore.Cursor(after), r.Limit)
	if err != nil {
		return v1.QuotaLogsResponse{}, err
	}
	status, err := projectQuotaStatus(r.ContainerID, r.AttemptID, evidence.Snapshot)
	if err != nil {
		return v1.QuotaLogsResponse{}, MapError(err)
	}
	response := v1.QuotaLogsResponse{SchemaVersion: v1.QuotaLogSchemaVersion, ContainerID: r.ContainerID, AttemptID: r.AttemptID, Status: status, Frames: make([]v1.LogFrame, len(evidence.Snapshot.Frames)), NextCursor: r.After}
	identity := logstore.Identity{ContainerID: domain.ContainerID(r.ContainerID), AttemptID: domain.AttemptID(r.AttemptID)}
	next := after
	for i, frame := range evidence.Snapshot.Frames {
		response.Frames[i], err = projectLogFrame(identity, frame)
		if err != nil {
			return v1.QuotaLogsResponse{}, MapError(err)
		}
		next = uint64(frame.Cursor)
	}
	if next > 0 {
		response.NextCursor, err = v1.NewLogCursor(r.ContainerID, r.AttemptID, next)
		if err != nil {
			return v1.QuotaLogsResponse{}, MapError(err)
		}
	}
	response.HasMore = next < uint64(evidence.Snapshot.Inventory.FinalCursor)
	if err := response.ValidateFor(r); err != nil {
		return v1.QuotaLogsResponse{}, MapError(err)
	}
	if err := ctx.Err(); err != nil {
		return v1.QuotaLogsResponse{}, MapError(err)
	}
	return response, nil
}

// GetQuotaLogCompletion observes four-state output evidence without collecting frames or conflating finalization with Wait.
func (s *Service) GetQuotaLogCompletion(ctx context.Context, c v1.RequestContext, r v1.GetLogCompletionRequest) (v1.QuotaLogCompletionResponse, error) {
	if err := validateReadCall(ctx, c); err != nil {
		return v1.QuotaLogCompletionResponse{}, err
	}
	if err := r.Validate(); err != nil {
		return v1.QuotaLogCompletionResponse{}, err
	}
	release, err := s.quotaReads.acquire(ctx)
	if err != nil {
		return v1.QuotaLogCompletionResponse{}, MapError(err)
	}
	defer release()
	evidence, err := s.observeQuota(ctx, c, r, 0, 0)
	if err != nil {
		return v1.QuotaLogCompletionResponse{}, err
	}
	status, err := projectQuotaStatus(r.ContainerID, r.AttemptID, evidence.Snapshot)
	if err != nil {
		return v1.QuotaLogCompletionResponse{}, MapError(err)
	}
	response := v1.QuotaLogCompletionResponse{SchemaVersion: v1.QuotaLogSchemaVersion, ContainerID: r.ContainerID, AttemptID: r.AttemptID, Status: status}
	if err := response.Validate(); err != nil {
		return v1.QuotaLogCompletionResponse{}, MapError(err)
	}
	if err := ctx.Err(); err != nil {
		return v1.QuotaLogCompletionResponse{}, MapError(err)
	}
	return response, nil
}

// observeQuota runs under its caller's read permit across two immutable state views and repeated artifact fences; incomplete authority is never successful unsealed output.
func (s *Service) observeQuota(ctx context.Context, c v1.RequestContext, r v1.GetLogCompletionRequest, after logstore.Cursor, limit int) (quotaLogEvidence, error) {
	if err := validateReadCall(ctx, c); err != nil {
		return quotaLogEvidence{}, err
	}
	if err := r.Validate(); err != nil {
		return quotaLogEvidence{}, err
	}
	queries, locator, available := s.quotaLogDependencies()
	if !available {
		return quotaLogEvidence{}, v1.NewError(v1.CodeUnavailable, "logs.quota", "quota observation requires trusted state and runtime artifacts")
	}
	before, err := queries.GetContainerOutputAuthority(ctx, domain.ContainerID(r.ContainerID))
	if err != nil {
		return quotaLogEvidence{}, MapError(err)
	}
	if err := validateQuotaAuthority(before, r); err != nil {
		return quotaLogEvidence{}, err
	}
	evidence, err := locator.LocateQuotaSnapshot(ctx, before.Clone(), after, limit)
	if err != nil {
		return quotaLogEvidence{}, MapError(err)
	}
	if err := ctx.Err(); err != nil {
		return quotaLogEvidence{}, MapError(err)
	}
	afterState, err := queries.GetContainerOutputAuthority(ctx, domain.ContainerID(r.ContainerID))
	if err != nil {
		return quotaLogEvidence{}, MapError(err)
	}
	if err := validateQuotaAuthority(afterState, r); err != nil {
		return quotaLogEvidence{}, err
	}
	if !before.SameIncarnation(afterState) {
		return quotaLogEvidence{}, v1.NewError(v1.CodeConflict, "logs.quota", "Container authority changed during observation")
	}
	if err := validateQuotaEvidence(before, evidence); err != nil {
		return quotaLogEvidence{}, MapError(err)
	}
	if err := validateQuotaEvidence(afterState, evidence); err != nil {
		return quotaLogEvidence{}, MapError(err)
	}
	if evidence.recheck == nil {
		return quotaLogEvidence{}, MapError(errors.New("quota observation lacks artifact fence"))
	}
	if err := evidence.recheck(ctx); err != nil {
		return quotaLogEvidence{}, MapError(err)
	}
	if err := ctx.Err(); err != nil {
		return quotaLogEvidence{}, MapError(err)
	}
	return evidence, nil
}

// validateQuotaAuthority requires explicit intent and the original adopted init before attempting a quota read.
func validateQuotaAuthority(a lifecycle.ContainerOutputAuthority, r v1.GetLogCompletionRequest) error {
	if err := validateCompletionAuthority(a, r); err != nil {
		return err
	}
	if a.Pair.Container.Spec.Limits.OutputSpoolLimitBytes == nil {
		return v1.NewError(v1.CodeFailedPrecondition, "logs.quota", "Attempt has no explicit output quota")
	}
	if a.InitReceipt == nil || a.HostBinding == nil {
		return v1.NewError(v1.CodeFailedPrecondition, "logs.quota", "Attempt has no adopted init output authority")
	}
	return nil
}

// validateQuotaEvidence checks policy and terminal against both state views; captured history requires its original terminal, and a non-child terminal can never authorize a final footer.
func validateQuotaEvidence(a lifecycle.ContainerOutputAuthority, e quotaLogEvidence) error {
	if (a.Pair.Attempt.Outcome.Presence == domain.OutcomeCaptured || a.Pair.Attempt.Outcome.WallTime != nil) && e.Terminal == nil {
		return errors.New("captured quota outcome lacks its original terminal artifact")
	}
	b := e.Snapshot.Observation.Header.Binding
	if err := e.Snapshot.Observation.Header.Validate(); err != nil {
		return err
	}
	if a.InitReceipt == nil || a.HostBinding == nil || a.Pair.Container.Spec.Limits.OutputSpoolLimitBytes == nil || b.Owner != a.HostBinding.Owner || b.Identity.ContainerID != a.Pair.Container.ID || b.Identity.AttemptID != a.Pair.Attempt.ID || b.WrapperEvidenceSHA256 != a.WrapperEvidenceSHA256() || b.Policy.MaxSpoolBytes != *a.Pair.Container.Spec.Limits.OutputSpoolLimitBytes {
		return ErrLogRegistrationUnsafe
	}
	if e.Terminal != nil {
		terminal := e.Terminal
		if err := terminal.Validate(); err != nil {
			return err
		}
		if terminal.Owner != b.Owner || terminal.ContainerID != b.Identity.ContainerID || terminal.AttemptID != b.Identity.AttemptID || terminal.WrapperEvidence != b.WrapperEvidenceSHA256 {
			return ErrLogRegistrationUnsafe
		}
		if err := validateOutputWallTimeOutcome(a, terminal.Outcome); err != nil {
			return err
		}
		outcome := a.Pair.Attempt.Outcome
		if outcome.Presence == domain.OutcomeCaptured && (!reflect.DeepEqual(outcome.ExitCode, terminal.Outcome.ExitCode) || outcome.Signal != terminal.Outcome.Signal) {
			return errors.New("quota terminal contradicts captured outcome")
		}
	}
	if final := e.Snapshot.Observation.Final; final != nil {
		if e.Terminal == nil || e.Terminal.Reason != shim.TerminalChildExit || a.Pair.Attempt.Outcome.Presence == domain.OutcomeNotApplicable {
			return errors.New("quota final lacks an eligible child_exit terminal")
		}
		if err := final.ValidateFor(logstore.SealRequest{Owner: b.Owner, Identity: b.Identity, WrapperEvidenceSHA256: b.WrapperEvidenceSHA256, TerminalSHA256: e.Terminal.ChecksumSHA256}); err != nil {
			return err
		}
		if final.Inventory != e.Snapshot.Inventory {
			return errors.New("quota final disagrees with retained snapshot")
		}
	}
	return nil
}

// projectQuotaStatus exposes retained counters and durable loss bounds, never treating an absent marker as zero loss.
func projectQuotaStatus(containerID, attemptID string, s logstore.QuotaSnapshot) (v1.QuotaLogStatus, error) {
	v := s.Inventory
	var cursor v1.LogCursor
	var err error
	if v.FinalCursor != 0 {
		cursor, err = v1.NewLogCursor(containerID, attemptID, uint64(v.FinalCursor))
		if err != nil {
			return v1.QuotaLogStatus{}, err
		}
	}
	result := v1.QuotaLogStatus{State: v1.QuotaLogUnsealed, PolicyProfile: s.Observation.Header.Binding.Policy.Profile, OutputSpoolLimitBytes: s.Observation.Header.Binding.Policy.MaxSpoolBytes, EncodedSpoolBytes: s.EncodedSpoolBytes, Retained: v1.QuotaLogRetained{Cursor: cursor, StdoutSequence: v.StdoutSequence, StderrSequence: v.StderrSequence, StdoutBytes: v.StdoutBytes, StderrBytes: v.StderrBytes, EncodedDataBytes: v.EncodedDataBytes}}
	if marker := s.Observation.Truncation; marker != nil {
		result.State = v1.QuotaLogTruncatedUnsealed
		result.Dropped = &v1.QuotaLogDroppedCounts{}
		if marker.FirstDroppedStream == logstore.StreamStdout {
			result.Dropped.StdoutBytesLowerBound = marker.FirstDroppedBytes
		} else if marker.FirstDroppedStream == logstore.StreamStderr {
			result.Dropped.StderrBytesLowerBound = marker.FirstDroppedBytes
		} else {
			return v1.QuotaLogStatus{}, errors.New("invalid first dropped stream")
		}
	}
	if final := s.Observation.Final; final != nil {
		switch final.State {
		case "complete":
			result.State = v1.QuotaLogFinalComplete
		case "truncated":
			result.State = v1.QuotaLogFinalTruncated
		default:
			return v1.QuotaLogStatus{}, errors.New("invalid final quota state")
		}
		result.Dropped = &v1.QuotaLogDroppedCounts{StdoutBytesLowerBound: final.StdoutDroppedBytes, StderrBytesLowerBound: final.StderrDroppedBytes, CountsExact: final.DroppedCountsExact}
	}
	if err := result.ValidateFor(containerID, attemptID); err != nil {
		return v1.QuotaLogStatus{}, err
	}
	return result, nil
}
