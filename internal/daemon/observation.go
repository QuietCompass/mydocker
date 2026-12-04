package daemon

import (
	"context"
	"fmt"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/server"
)

const containerWaitPollInterval = 50 * time.Millisecond

var _ server.CapabilityService = (*Service)(nil)

// sandboxIncarnationQuery provides a single-view identity and phase read for Sandbox observation.
type sandboxIncarnationQuery interface {
	GetSandboxIncarnation(context.Context, domain.SandboxID) (domain.Sandbox, operation.OperationID, error)
}

var _ server.SandboxWaitService = (*Service)(nil)
var _ server.ContainerWaitService = (*Service)(nil)

// Capabilities reports only protocol boundaries backed by this service's actual dependencies, without probing workloads or claiming acceptance.
func (service *Service) Capabilities(ctx context.Context, correlation v1.RequestContext, _ v1.GetCapabilitiesRequest) (v1.CapabilitiesResponse, error) {
	if err := validateReadCall(ctx, correlation); err != nil {
		return v1.CapabilitiesResponse{}, err
	}
	response := v1.CapabilitiesResponse{
		SchemaVersion: v1.CapabilitiesSchemaVersion, APIVersions: []string{v1.Version}, Capabilities: []v1.Capability{},
	}
	if service.queries != nil {
		response.Capabilities = append(response.Capabilities,
			v1.Capability{Name: v1.CapabilityAttemptWait, Revision: 1},
			v1.Capability{Name: v1.CapabilityEventsPage, Revision: 1},
			v1.Capability{Name: v1.CapabilityEventsWatch, Revision: 1})
		if service.logs != nil {
			response.Capabilities = append(response.Capabilities, v1.Capability{Name: v1.CapabilityLogsPage, Revision: 1})
		}
		if _, _, available := service.logCompletionDependencies(); available {
			response.Capabilities = append(response.Capabilities, v1.Capability{Name: v1.CapabilityLogsCompletion, Revision: 1})
		}
		if _, _, available := service.quotaLogDependencies(); available {
			response.Capabilities = append(response.Capabilities,
				v1.Capability{Name: v1.CapabilityQuotaLogsPage, Revision: 1},
				v1.Capability{Name: v1.CapabilityQuotaLogsCompletion, Revision: 1})
		}
	}
	if _, ok := service.queries.(sandboxIncarnationQuery); ok {
		response.Capabilities = append(response.Capabilities, v1.Capability{Name: v1.CapabilitySandboxWait, Revision: 1})
	}
	if source, ok := service.mutator.(interface{ ManagedOCIIOAvailable() bool }); ok && source.ManagedOCIIOAvailable() {
		response.Capabilities = append(response.Capabilities, v1.Capability{Name: v1.CapabilityManagedOCIIO, Revision: 1})
	}
	return response, nil
}

// observationClock isolates bounded polling from wall-clock test thresholds; Now retains monotonic time in production.
type observationClock interface {
	Now() time.Time
	Wait(context.Context, time.Duration) error
}

// systemObservationClock supplies cancelable timers without retaining background goroutines or subscriptions.
type systemObservationClock struct{}

// Now returns a monotonic-bearing instant for the current request's wait budget.
func (systemObservationClock) Now() time.Time { return time.Now() }

// Wait releases its timer on every path; cancellation affects only this observation request.
func (systemObservationClock) Wait(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

// WaitContainer performs a bounded read of durable exact-Attempt state without creating operations, signaling workloads, or taking lifecycle locks.
func (service *Service) WaitContainer(ctx context.Context, correlation v1.RequestContext, request v1.WaitContainerRequest) (v1.WaitContainerResponse, error) {
	return service.waitContainer(ctx, correlation, request, systemObservationClock{})
}

// waitContainer refreshes the authoritative aggregate after each bounded pause, including the final deadline snapshot; context cancellation remains an error.
func (service *Service) waitContainer(ctx context.Context, correlation v1.RequestContext, request v1.WaitContainerRequest, clock observationClock) (v1.WaitContainerResponse, error) {
	if err := validateReadCall(ctx, correlation); err != nil {
		return v1.WaitContainerResponse{}, err
	}
	if err := request.Validate(); err != nil {
		return v1.WaitContainerResponse{}, err
	}
	if service.queries == nil || clock == nil {
		return v1.WaitContainerResponse{}, v1.NewError(v1.CodeUnavailable, "wait", "Container observation is not configured")
	}
	return pollTerminal(ctx, request.WaitMilliseconds, clock, func() (v1.WaitContainerResponse, bool, error) {
		pair, err := service.queries.GetContainer(ctx, domain.ContainerID(request.ContainerID))
		if err != nil {
			return v1.WaitContainerResponse{}, false, MapError(err)
		}
		if string(pair.Container.ID) != request.ContainerID {
			return v1.WaitContainerResponse{}, false, v1.NewError(v1.CodeInternal, "container_id", "query returned a different Container")
		}
		if string(pair.Attempt.ID) != request.AttemptID {
			return v1.WaitContainerResponse{}, false, v1.NewError(v1.CodeFailedPrecondition, "attempt_id", "does not identify the Container's canonical Attempt")
		}
		container, err := projectContainer(pair)
		if err != nil {
			return v1.WaitContainerResponse{}, false, MapError(err)
		}
		response := v1.WaitContainerResponse{Container: container, Satisfied: pair.Attempt.Phase == domain.AttemptStopped}
		if err := response.Validate(); err != nil {
			return v1.WaitContainerResponse{}, false, v1.WrapError(v1.CodeInternal, "wait", "query returned an invalid Container snapshot", false, err)
		}
		return response, response.Satisfied, nil
	})
}

// WaitSandbox observes only the caller's original Sandbox creation, including after daemon reopen.
func (service *Service) WaitSandbox(ctx context.Context, correlation v1.RequestContext, request v1.WaitSandboxRequest) (v1.WaitSandboxResponse, error) {
	return service.waitSandbox(ctx, correlation, request, systemObservationClock{})
}

// waitSandbox revalidates the incarnation on each poll and publishes only the current legitimate terminal state.
func (service *Service) waitSandbox(ctx context.Context, correlation v1.RequestContext, request v1.WaitSandboxRequest, clock observationClock) (v1.WaitSandboxResponse, error) {
	if err := validateReadCall(ctx, correlation); err != nil {
		return v1.WaitSandboxResponse{}, err
	}
	if err := request.Validate(); err != nil {
		return v1.WaitSandboxResponse{}, err
	}
	q, ok := service.queries.(sandboxIncarnationQuery)
	if !ok || clock == nil {
		return v1.WaitSandboxResponse{}, v1.NewError(v1.CodeUnavailable, "wait", "Sandbox incarnation observation is not configured")
	}
	return pollTerminal(ctx, request.WaitMilliseconds, clock, func() (v1.WaitSandboxResponse, bool, error) {
		sandbox, original, err := q.GetSandboxIncarnation(ctx, domain.SandboxID(request.SandboxID))
		if err != nil {
			return v1.WaitSandboxResponse{}, false, MapError(err)
		}
		if string(sandbox.ID) != request.SandboxID {
			return v1.WaitSandboxResponse{}, false, v1.NewError(v1.CodeInternal, "sandbox_id", "query returned a different Sandbox")
		}
		if string(original) != request.CreateOperationID {
			return v1.WaitSandboxResponse{}, false, v1.NewError(v1.CodeFailedPrecondition, "create_operation_id", "does not identify the retained Sandbox creation")
		}
		projection, err := projectSandbox(sandbox)
		if err != nil {
			return v1.WaitSandboxResponse{}, false, MapError(err)
		}
		response := v1.WaitSandboxResponse{Sandbox: projection, CreateOperationID: string(original), Satisfied: sandbox.Status.Phase == domain.SandboxStopped}
		if err := response.Validate(); err != nil {
			return v1.WaitSandboxResponse{}, false, v1.WrapError(v1.CodeInternal, "wait", "query returned an invalid Sandbox snapshot", false, err)
		}
		return response, response.Satisfied, nil
	})
}

// pollTerminal shares the observation budget between independent reads, including one final read at expiry.
// Cancellation wins over a concurrent terminal read and never requests any lifecycle change.
func pollTerminal[T any](ctx context.Context, milliseconds int, clock observationClock, read func() (T, bool, error)) (T, error) {
	var zero T
	deadline := clock.Now().Add(time.Duration(milliseconds) * time.Millisecond)
	for {
		if err := ctx.Err(); err != nil {
			return zero, waitObservationError(err)
		}
		snapshot, terminal, err := read()
		if canceled := ctx.Err(); canceled != nil {
			return zero, waitObservationError(canceled)
		}
		if err != nil {
			return zero, err
		}
		remaining := deadline.Sub(clock.Now())
		if terminal || remaining <= 0 {
			if canceled := ctx.Err(); canceled != nil {
				return zero, waitObservationError(canceled)
			}
			return snapshot, nil
		}
		if remaining > containerWaitPollInterval {
			remaining = containerWaitPollInterval
		}
		if err := clock.Wait(ctx, remaining); err != nil {
			return zero, waitObservationError(err)
		}
	}
}

// waitObservationError keeps observation deadlines distinct from mutation retry advice while preserving the original cause privately.
func waitObservationError(err error) error {
	if err == context.DeadlineExceeded {
		return v1.WrapError(v1.CodeDeadlineExceeded, "wait", "observation deadline was exceeded; workload state is unchanged by waiting", true, err)
	}
	if err == context.Canceled {
		return v1.WrapError(v1.CodeCanceled, "wait", "observation was canceled; workload state is unchanged by waiting", false, err)
	}
	return MapError(fmt.Errorf("wait for lifecycle observation: %w", err))
}
