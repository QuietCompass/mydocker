package daemon

import (
	"context"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/server"
)

var _ server.EventWatchService = (*Service)(nil)

// WatchEvents observes committed events after a durable cursor for one bounded
// request. It never creates a subscription, mutates state or cancels workloads.
func (service *Service) WatchEvents(ctx context.Context, correlation v1.RequestContext, request v1.WatchEventsRequest) (v1.EventListResponse, error) {
	return service.watchEvents(ctx, correlation, request, systemObservationClock{})
}

// watchEvents rereads the retained event suffix after each cancelable pause,
// including at the budget boundary. A lost cursor remains an explicit error;
// empty pages preserve the original cursor and never indicate stream EOF.
func (service *Service) watchEvents(ctx context.Context, correlation v1.RequestContext, request v1.WatchEventsRequest, clock observationClock) (v1.EventListResponse, error) {
	if err := validateReadCall(ctx, correlation); err != nil {
		return v1.EventListResponse{}, err
	}
	if err := request.Validate(); err != nil {
		return v1.EventListResponse{}, err
	}
	if service.queries == nil || clock == nil {
		return v1.EventListResponse{}, v1.NewError(v1.CodeUnavailable, "events.watch", "event observation is not configured")
	}
	deadline := clock.Now().Add(time.Duration(request.WaitMilliseconds) * time.Millisecond)
	for {
		if err := ctx.Err(); err != nil {
			return v1.EventListResponse{}, MapError(err)
		}
		events, err := service.EventsAfter(ctx, correlation, v1.ListEventsRequest{AfterSequence: request.AfterSequence, Limit: request.Limit + 1})
		if canceled := ctx.Err(); canceled != nil {
			return v1.EventListResponse{}, MapError(canceled)
		}
		if err != nil {
			return v1.EventListResponse{}, err
		}
		if len(events) > request.Limit+1 {
			return v1.EventListResponse{}, v1.NewError(v1.CodeInternal, "events", "query returned more events than requested")
		}
		previous := request.AfterSequence
		for index, event := range events {
			if (previous != 0 || index > 0) && event.Sequence != previous+1 {
				return v1.EventListResponse{}, v1.NewError(v1.CodeInternal, "events", "query returned a non-contiguous event sequence")
			}
			previous = event.Sequence
		}
		response := v1.EventListResponse{Events: events, NextResumeToken: v1.NewResumeToken(request.AfterSequence), HasMore: len(events) > request.Limit}
		if response.HasMore {
			response.Events = response.Events[:request.Limit]
		}
		if len(response.Events) > 0 {
			response.NextResumeToken = v1.NewResumeToken(response.Events[len(response.Events)-1].Sequence)
		}
		if err := response.Validate(); err != nil {
			return v1.EventListResponse{}, v1.WrapError(v1.CodeInternal, "events", "query returned an invalid event page", false, err)
		}
		remaining := deadline.Sub(clock.Now())
		if len(response.Events) > 0 || remaining <= 0 {
			if err := ctx.Err(); err != nil {
				return v1.EventListResponse{}, MapError(err)
			}
			return response, nil
		}
		if remaining > containerWaitPollInterval {
			remaining = containerWaitPollInterval
		}
		if err := clock.Wait(ctx, remaining); err != nil {
			return v1.EventListResponse{}, MapError(err)
		}
	}
}
