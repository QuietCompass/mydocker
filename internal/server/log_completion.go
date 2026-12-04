package server

import (
	"context"
	"net/http"

	v1 "mydocker/api/runtime/v1"
)

// LogCompletionService is an optional exact-Attempt read boundary; implementations may sync existing descriptors but must not create artifacts or lifecycle operations.
type LogCompletionService interface {
	GetLogCompletion(context.Context, v1.RequestContext, v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error)
}

// handleLogCompletion validates immutable selectors and a path-free response without interpreting paging or lifecycle state as completion.
func (s *Server) handleLogCompletion(writer http.ResponseWriter, request *http.Request, containerID string) error {
	if err := requireMethod(writer, request, http.MethodGet); err != nil {
		return err
	}
	if err := rejectUnknownQuery(request, "attempt_id"); err != nil {
		return err
	}
	if err := rejectReadBody(request); err != nil {
		return err
	}
	correlation, err := readRequestContext(request, false)
	if err != nil {
		return err
	}
	input := v1.GetLogCompletionRequest{ContainerID: containerID, AttemptID: request.URL.Query().Get("attempt_id")}
	if err := input.Validate(); err != nil {
		return err
	}
	service, ok := s.service.(LogCompletionService)
	if !ok {
		return v1.NewError(v1.CodeUnavailable, "logs.completion", "log completion observation is not configured")
	}
	if err := request.Context().Err(); err != nil {
		return err
	}
	response, err := service.GetLogCompletion(request.Context(), correlation, input)
	if canceled := request.Context().Err(); canceled != nil {
		return canceled
	}
	if err != nil {
		return err
	}
	if err := response.Validate(); err != nil {
		return v1.WrapError(v1.CodeInternal, "logs.completion", "service returned invalid log completion evidence", false, err)
	}
	if response.ContainerID != input.ContainerID || response.AttemptID != input.AttemptID {
		return v1.NewError(v1.CodeInternal, "logs.completion", "service returned a different Container Attempt")
	}
	writeSuccess(writer, correlation, http.StatusOK, response)
	return nil
}
