package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	v1 "mydocker/api/runtime/v1"
)

// GetLogCompletion reads the independently verified final raw-output boundary for one exact Attempt.
// The daemon may sync existing evidence descriptors; this request never starts, stops or seals a workload.
// Transport retries repeat only this observation, and caller cancellation cannot fabricate complete evidence.
func (c *Client) GetLogCompletion(ctx context.Context, containerID, attemptID string) (v1.LogCompletionResponse, error) {
	input := v1.GetLogCompletionRequest{ContainerID: containerID, AttemptID: attemptID}
	if err := input.Validate(); err != nil {
		return v1.LogCompletionResponse{}, err
	}
	if ctx == nil {
		return v1.LogCompletionResponse{}, errors.New("request context is required")
	}
	if err := ctx.Err(); err != nil {
		return v1.LogCompletionResponse{}, err
	}
	path, err := resourcePath(v1.BasePath+"/containers/", containerID, "/logs/completion")
	if err != nil {
		return v1.LogCompletionResponse{}, err
	}
	query := make(url.Values)
	query.Set("attempt_id", attemptID)
	var response v1.LogCompletionResponse
	if err := c.doJSON(ctx, http.MethodGet, path+"?"+query.Encode(), "", nil, &response); err != nil {
		return v1.LogCompletionResponse{}, err
	}
	if err := ctx.Err(); err != nil {
		return v1.LogCompletionResponse{}, err
	}
	if response.ContainerID != containerID || response.AttemptID != attemptID {
		return v1.LogCompletionResponse{}, errors.New("log completion response does not match the requested Container Attempt")
	}
	return response, nil
}
