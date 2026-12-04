package server

import (
	"context"
	"net/http"

	v1 "mydocker/api/runtime/v1"
)

// QuotaLogService observes explicitly bounded raw output without creating artifacts or lifecycle operations.
type QuotaLogService interface {
	QuotaLogs(context.Context, v1.RequestContext, v1.QuotaLogsRequest) (v1.QuotaLogsResponse, error)
	GetQuotaLogCompletion(context.Context, v1.RequestContext, v1.GetLogCompletionRequest) (v1.QuotaLogCompletionResponse, error)
}

// handleQuotaLogs validates exact selectors, bounded pages and the service's same-snapshot response.
func (s *Server) handleQuotaLogs(w http.ResponseWriter, r *http.Request, id string, completion bool) error {
	if err := requireMethod(w, r, http.MethodGet); err != nil {
		return err
	}
	names := []string{"attempt_id"}
	if !completion {
		names = append(names, "after", "limit")
	}
	if err := rejectUnknownQuery(r, names...); err != nil {
		return err
	}
	if err := rejectReadBody(r); err != nil {
		return err
	}
	correlation, err := readRequestContext(r, false)
	if err != nil {
		return err
	}
	selector := v1.GetLogCompletionRequest{ContainerID: id, AttemptID: r.URL.Query().Get("attempt_id")}
	if err := selector.Validate(); err != nil {
		return err
	}
	input := v1.QuotaLogsRequest{ContainerID: id, AttemptID: selector.AttemptID}
	if !completion {
		input.After = v1.LogCursor(r.URL.Query().Get("after"))
		input.Limit, err = parseLogLimit(r.URL.Query().Get("limit"))
		if err != nil {
			return err
		}
		if err := input.Validate(); err != nil {
			return err
		}
	}
	service, ok := s.service.(QuotaLogService)
	if !ok {
		return v1.NewError(v1.CodeUnavailable, "logs.quota", "quota output observation is not configured")
	}
	if err := r.Context().Err(); err != nil {
		return err
	}
	if completion {
		response, err := service.GetQuotaLogCompletion(r.Context(), correlation, selector)
		if canceled := r.Context().Err(); canceled != nil {
			return canceled
		}
		if err != nil {
			return err
		}
		if err := response.Validate(); err != nil {
			return v1.WrapError(v1.CodeInternal, "logs.quota", "invalid quota status", false, err)
		}
		if response.ContainerID != id || response.AttemptID != selector.AttemptID {
			return v1.NewError(v1.CodeInternal, "logs.quota", "quota status identifies another Attempt")
		}
		writeSuccess(w, correlation, http.StatusOK, response)
		return nil
	}
	response, err := service.QuotaLogs(r.Context(), correlation, input)
	if canceled := r.Context().Err(); canceled != nil {
		return canceled
	}
	if err != nil {
		return err
	}
	if err := response.ValidateFor(input); err != nil {
		return v1.WrapError(v1.CodeInternal, "logs.quota", "invalid quota page", false, err)
	}
	writeSuccess(w, correlation, http.StatusOK, response)
	return nil
}
