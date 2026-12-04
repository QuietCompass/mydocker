package daemon

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/logstore"
	"mydocker/internal/server"
	"mydocker/internal/shim"
)

// outputAuthorityQuery provides an atomic immutable owner snapshot without
// widening the legacy read facade or requiring artifact adoption during reads.
type outputAuthorityQuery interface {
	GetContainerOutputAuthority(context.Context, domain.ContainerID) (lifecycle.ContainerOutputAuthority, error)
}

// logCompletionEvidence retains private binding facts only inside the daemon;
// public responses expose raw output counters rather than host identities.
type logCompletionEvidence struct {
	Seal     logstore.SealRecord
	Terminal shim.TerminalRecord
}

// logCompletionLocator confirms existing exact-owner artifacts without owner
// discovery, registration, repair, or mutation of lifecycle state.
type logCompletionLocator interface {
	SupportsLogCompletion() bool
	LocateCompletion(context.Context, lifecycle.ContainerOutputAuthority) (*logCompletionEvidence, error)
}

var _ server.LogCompletionService = (*Service)(nil)

// logCompletionDependencies advertises completion only when both authoritative
// state and a trusted artifact root have been wired into this daemon instance.
func (service *Service) logCompletionDependencies() (outputAuthorityQuery, logCompletionLocator, bool) {
	queries, hasQueries := service.queries.(outputAuthorityQuery)
	locator, hasLocator := service.logs.(logCompletionLocator)
	return queries, locator, hasQueries && hasLocator && locator.SupportsLogCompletion()
}

// GetLogCompletion verifies durable output independently of lifecycle phase.
// A second state snapshot fences deletion or replacement during artifact I/O;
// ordinary phase progress does not invalidate a final output proof. Explicit quota
// requires the separate four-state endpoint and cannot be projected as legacy complete.
func (service *Service) GetLogCompletion(ctx context.Context, correlation v1.RequestContext, request v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error) {
	if err := validateReadCall(ctx, correlation); err != nil {
		return v1.LogCompletionResponse{}, err
	}
	if err := request.Validate(); err != nil {
		return v1.LogCompletionResponse{}, err
	}
	queries, locator, available := service.logCompletionDependencies()
	if !available {
		return v1.LogCompletionResponse{}, v1.NewError(v1.CodeUnavailable, "logs.completion", "log completion observation is not configured")
	}
	before, err := queries.GetContainerOutputAuthority(ctx, domain.ContainerID(request.ContainerID))
	if canceled := ctx.Err(); canceled != nil {
		return v1.LogCompletionResponse{}, MapError(canceled)
	}
	if err != nil {
		return v1.LogCompletionResponse{}, MapError(err)
	}
	if err := validateCompletionAuthority(before, request); err != nil {
		return v1.LogCompletionResponse{}, err
	}
	if before.Pair.Container.Spec.Limits.OutputSpoolLimitBytes != nil {
		return v1.LogCompletionResponse{}, v1.NewError(v1.CodeFailedPrecondition, "logs.quota", "explicit output quota requires the quota completion endpoint")
	}
	var evidence *logCompletionEvidence
	if before.InitReceipt != nil {
		evidence, err = locator.LocateCompletion(ctx, before.Clone())
		if canceled := ctx.Err(); canceled != nil {
			return v1.LogCompletionResponse{}, MapError(canceled)
		}
		if err != nil {
			return v1.LogCompletionResponse{}, MapError(err)
		}
	}
	after, err := queries.GetContainerOutputAuthority(ctx, domain.ContainerID(request.ContainerID))
	if canceled := ctx.Err(); canceled != nil {
		return v1.LogCompletionResponse{}, MapError(canceled)
	}
	if err != nil {
		return v1.LogCompletionResponse{}, MapError(err)
	}
	if err := validateCompletionAuthority(after, request); err != nil {
		return v1.LogCompletionResponse{}, err
	}
	if !before.SameIncarnation(after) {
		return v1.LogCompletionResponse{}, v1.NewError(v1.CodeConflict, "logs.completion", "Container artifact authority changed during observation")
	}
	response := v1.LogCompletionResponse{SchemaVersion: v1.LogCompletionSchemaVersion,
		ContainerID: request.ContainerID, AttemptID: request.AttemptID, State: v1.LogCompletionUnsealed}
	if evidence != nil {
		if err := validateCompletionEvidence(before, *evidence); err != nil {
			return v1.LogCompletionResponse{}, MapError(err)
		}
		if err := validateCompletionEvidence(after, *evidence); err != nil {
			return v1.LogCompletionResponse{}, MapError(err)
		}
		var cursor v1.LogCursor
		if evidence.Seal.FinalCursor != 0 {
			cursor, err = v1.NewLogCursor(request.ContainerID, request.AttemptID, uint64(evidence.Seal.FinalCursor))
			if err != nil {
				return v1.LogCompletionResponse{}, MapError(err)
			}
		}
		response.State = v1.LogCompletionComplete
		response.Completion = &v1.LogCompletionSummary{FinalCursor: cursor,
			StdoutSequence: evidence.Seal.StdoutSequence, StderrSequence: evidence.Seal.StderrSequence,
			StdoutBytes: evidence.Seal.StdoutBytes, StderrBytes: evidence.Seal.StderrBytes}
	}
	if err := response.Validate(); err != nil {
		return v1.LogCompletionResponse{}, MapError(err)
	}
	if err := ctx.Err(); err != nil {
		return v1.LogCompletionResponse{}, MapError(err)
	}
	return response, nil
}

// validateCompletionAuthority rejects mismatched queries before artifact lookup
// while preserving a precise wrong-Attempt precondition for public clients.
func validateCompletionAuthority(authority lifecycle.ContainerOutputAuthority, request v1.GetLogCompletionRequest) error {
	if err := authority.Validate(); err != nil {
		return MapError(err)
	}
	if string(authority.Pair.Container.ID) != request.ContainerID {
		return v1.NewError(v1.CodeInternal, "container_id", "query returned a different Container")
	}
	if string(authority.Pair.Attempt.ID) != request.AttemptID {
		return v1.NewError(v1.CodeFailedPrecondition, "attempt_id", "does not identify the Container's canonical Attempt")
	}
	return nil
}

// validateCompletionEvidence binds a footer to the durable init and terminal;
// independently captured OOM metadata may advance without changing output.
func validateCompletionEvidence(authority lifecycle.ContainerOutputAuthority, evidence logCompletionEvidence) error {
	if authority.InitReceipt == nil || authority.HostBinding == nil {
		return fmt.Errorf("%w: completion lacks init authority", ErrLogRegistrationUnsafe)
	}
	terminal := evidence.Terminal
	if err := terminal.Validate(); err != nil {
		return err
	}
	identity := logstore.Identity{ContainerID: authority.Pair.Container.ID, AttemptID: authority.Pair.Attempt.ID}
	if terminal.Owner != authority.HostBinding.Owner || terminal.ContainerID != identity.ContainerID ||
		terminal.AttemptID != identity.AttemptID || terminal.WrapperEvidence != authority.WrapperEvidenceSHA256() ||
		terminal.Reason != shim.TerminalChildExit {
		return fmt.Errorf("%w: terminal differs from original init authority", ErrLogRegistrationUnsafe)
	}
	request := logstore.SealRequest{Owner: terminal.Owner, Identity: identity,
		WrapperEvidenceSHA256: terminal.WrapperEvidence, TerminalSHA256: terminal.ChecksumSHA256}
	if err := evidence.Seal.ValidateFor(request); err != nil {
		return err
	}
	if err := validateOutputWallTimeOutcome(authority, terminal.Outcome); err != nil {
		return err
	}
	outcome := authority.Pair.Attempt.Outcome
	if outcome.Presence == domain.OutcomeNotApplicable || (outcome.Presence == domain.OutcomeCaptured &&
		(!reflect.DeepEqual(outcome.ExitCode, terminal.Outcome.ExitCode) || outcome.Signal != terminal.Outcome.Signal)) {
		return errors.New("completion terminal contradicts authoritative execution outcome")
	}
	return nil
}
