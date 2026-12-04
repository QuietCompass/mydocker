package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	v1 "mydocker/api/runtime/v1"
)

// Capabilities discovers implemented protocol revisions without inferring security readiness or changing the legacy Info request.
func (c *Client) Capabilities(ctx context.Context) (v1.CapabilitiesResponse, error) {
	var response v1.CapabilitiesResponse
	if err := c.doJSON(ctx, http.MethodGet, v1.BasePath+"/capabilities", "", nil, &response); err != nil {
		return v1.CapabilitiesResponse{}, err
	}
	return response, nil
}

// WaitContainer performs one bounded exact-Attempt observation; cancellation and transport retries never signal or restart the workload.
func (c *Client) WaitContainer(ctx context.Context, containerID, attemptID string, waitMilliseconds int) (v1.WaitContainerResponse, error) {
	input := v1.WaitContainerRequest{ContainerID: containerID, AttemptID: attemptID, WaitMilliseconds: waitMilliseconds}
	if err := input.Validate(); err != nil {
		return v1.WaitContainerResponse{}, err
	}
	path, err := resourcePath(v1.BasePath+"/containers/", containerID, "/wait")
	if err != nil {
		return v1.WaitContainerResponse{}, err
	}
	query := make(url.Values)
	query.Set("attempt_id", attemptID)
	query.Set("wait_ms", strconv.Itoa(waitMilliseconds))
	var response v1.WaitContainerResponse
	if err := c.doJSON(ctx, http.MethodGet, path+"?"+query.Encode(), "", nil, &response); err != nil {
		return v1.WaitContainerResponse{}, err
	}
	if response.Container.ID != containerID || response.Container.AttemptID != attemptID {
		return v1.WaitContainerResponse{}, errors.New("wait response does not match the requested Container Attempt")
	}
	return response, nil
}

// WaitSandbox performs one bounded read of the original Sandbox creation; transport retries preserve that identity.
func (c *Client) WaitSandbox(ctx context.Context, sandboxID, createOperationID string, waitMilliseconds int) (v1.WaitSandboxResponse, error) {
	input := v1.WaitSandboxRequest{SandboxID: sandboxID, CreateOperationID: createOperationID, WaitMilliseconds: waitMilliseconds}
	if err := input.Validate(); err != nil {
		return v1.WaitSandboxResponse{}, err
	}
	path, err := resourcePath(v1.BasePath+"/sandboxes/", sandboxID, "/wait")
	if err != nil {
		return v1.WaitSandboxResponse{}, err
	}
	query := make(url.Values)
	query.Set("create_operation_id", createOperationID)
	query.Set("wait_ms", strconv.Itoa(waitMilliseconds))
	var response v1.WaitSandboxResponse
	if err := c.doJSON(ctx, http.MethodGet, path+"?"+query.Encode(), "", nil, &response); err != nil {
		return v1.WaitSandboxResponse{}, err
	}
	if response.Sandbox.ID != sandboxID || response.CreateOperationID != createOperationID {
		return v1.WaitSandboxResponse{}, errors.New("wait response does not match the requested Sandbox creation")
	}
	return response, nil
}
