package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	v1 "mydocker/api/runtime/v1"
)

// QuotaLogs reads bounded retained raw frames with explicit loss status; transport retry repeats only this exact read, with no legacy fallback.
func (c *Client) QuotaLogs(ctx context.Context, containerID, attemptID string, after v1.LogCursor, limit int) (v1.QuotaLogsResponse, error) {
	request := v1.QuotaLogsRequest{ContainerID: containerID, AttemptID: attemptID, After: after, Limit: limit}
	if err := request.Validate(); err != nil {
		return v1.QuotaLogsResponse{}, err
	}
	path, err := quotaLogPath(ctx, containerID, attemptID, false)
	if err != nil {
		return v1.QuotaLogsResponse{}, err
	}
	path += "&limit=" + strconv.Itoa(limit) + "&after=" + url.QueryEscape(string(after))
	var response v1.QuotaLogsResponse
	if err := c.doJSON(ctx, http.MethodGet, path, "", nil, &response); err != nil {
		return v1.QuotaLogsResponse{}, err
	}
	if err := ctx.Err(); err != nil {
		return v1.QuotaLogsResponse{}, err
	}
	if err := response.ValidateFor(request); err != nil {
		return v1.QuotaLogsResponse{}, err
	}
	return response, nil
}

// GetQuotaLogCompletion distinguishes unsealed, observed loss and exact terminal finalization without treating truncation as legacy completion.
func (c *Client) GetQuotaLogCompletion(ctx context.Context, containerID, attemptID string) (v1.QuotaLogCompletionResponse, error) {
	path, err := quotaLogPath(ctx, containerID, attemptID, true)
	if err != nil {
		return v1.QuotaLogCompletionResponse{}, err
	}
	var response v1.QuotaLogCompletionResponse
	if err := c.doJSON(ctx, http.MethodGet, path, "", nil, &response); err != nil {
		return v1.QuotaLogCompletionResponse{}, err
	}
	if err := ctx.Err(); err != nil {
		return v1.QuotaLogCompletionResponse{}, err
	}
	if response.ContainerID != containerID || response.AttemptID != attemptID {
		return v1.QuotaLogCompletionResponse{}, errors.New("quota status identifies another Container Attempt")
	}
	return response, nil
}

// quotaLogPath rejects incomplete authority selectors or cancellation before constructing an observation-only URL.
func quotaLogPath(ctx context.Context, containerID, attemptID string, completion bool) (string, error) {
	if err := (v1.GetLogCompletionRequest{ContainerID: containerID, AttemptID: attemptID}).Validate(); err != nil {
		return "", err
	}
	if ctx == nil {
		return "", errors.New("request context is required")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	suffix := "/logs/quota"
	if completion {
		suffix += "/completion"
	}
	path, err := resourcePath(v1.BasePath+"/containers/", containerID, suffix)
	if err != nil {
		return "", err
	}
	return path + "?attempt_id=" + url.QueryEscape(attemptID), nil
}
