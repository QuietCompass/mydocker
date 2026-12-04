package server

import (
	"context"
	"net/http"
	"strconv"

	v1 "mydocker/api/runtime/v1"
)

// EventWatchService adds one bounded event read while preserving the legacy
// service interface and avoiding persistent subscription or lifecycle state.
type EventWatchService interface {
	WatchEvents(context.Context, v1.RequestContext, v1.WatchEventsRequest) (v1.EventListResponse, error)
}

// handleWatchEvents accepts only canonical observation selectors and validates
// the returned page against the original cursor before publishing JSON success.
func (s *Server) handleWatchEvents(writer http.ResponseWriter, request *http.Request) error {
	if err := requireMethod(writer, request, http.MethodGet); err != nil {
		return err
	}
	if err := rejectUnknownQuery(request, "after", "limit", "wait_ms"); err != nil {
		return err
	}
	if err := rejectReadBody(request); err != nil {
		return err
	}
	correlation, err := readRequestContext(request, false)
	if err != nil {
		return err
	}
	query := request.URL.Query()
	token := v1.ResumeToken(query.Get("after"))
	after, err := v1.ParseResumeToken(token)
	if err != nil {
		return err
	}
	limit, err := parseEventLimit(query.Get("limit"))
	if err != nil {
		return err
	}
	if value := query.Get("limit"); value != "" && strconv.Itoa(limit) != value {
		return v1.NewError(v1.CodeInvalidArgument, "limit", "must be a canonical integer from 1 through 500")
	}
	wait := query.Get("wait_ms")
	milliseconds, err := strconv.Atoi(wait)
	if err != nil || strconv.Itoa(milliseconds) != wait {
		return v1.NewError(v1.CodeInvalidArgument, "wait_ms", "must be an explicit canonical integer from 0 through 10000")
	}
	input := v1.WatchEventsRequest{AfterSequence: after, Limit: limit, WaitMilliseconds: milliseconds}
	if err := input.Validate(); err != nil {
		return err
	}
	service, ok := s.service.(EventWatchService)
	if !ok {
		return v1.NewError(v1.CodeUnavailable, "events.watch", "event observation is not configured")
	}
	response, err := service.WatchEvents(request.Context(), correlation, input)
	if canceled := request.Context().Err(); canceled != nil {
		return canceled
	}
	if err != nil {
		return err
	}
	if err := validateWatchEventsResponse(input, token, response); err != nil {
		return err
	}
	writeSuccess(writer, correlation, http.StatusOK, response)
	return nil
}

// validateWatchEventsResponse rejects malformed, oversized, skipped or
// misbound service pages, including empty replies that move the caller's cursor.
func validateWatchEventsResponse(input v1.WatchEventsRequest, token v1.ResumeToken, response v1.EventListResponse) error {
	if err := response.Validate(); err != nil {
		return v1.WrapError(v1.CodeInternal, "events", "service returned an invalid event watch page", false, err)
	}
	if len(response.Events) > input.Limit || response.HasMore && len(response.Events) != input.Limit {
		return v1.NewError(v1.CodeInternal, "events", "service returned an event watch page outside the requested limit")
	}
	if err := validateEventPage(input.AfterSequence, response.Events); err != nil {
		return err
	}
	if len(response.Events) == 0 && response.NextResumeToken != token {
		return v1.NewError(v1.CodeInternal, "events", "service changed the resume token without returning an event")
	}
	return nil
}
