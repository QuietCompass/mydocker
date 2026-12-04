package client

import (
	"context"
	"errors"
	"net/http"

	v1 "mydocker/api/runtime/v1"
)

// CreateWorkspace submits persistent Sandbox data creation with an explicit durable operation identity.
func (c *Client) CreateWorkspace(ctx context.Context, operationID, sandboxID string, input v1.CreateWorkspaceRequest) (v1.WorkspaceResponse, error) {
	input.SandboxID = sandboxID
	if err := input.Validate(); err != nil {
		return v1.WorkspaceResponse{}, err
	}
	path, err := resourcePath(v1.BasePath+"/sandboxes/", sandboxID, "/workspaces")
	if err != nil {
		return v1.WorkspaceResponse{}, err
	}
	var response v1.WorkspaceResponse
	if err = c.doJSON(ctx, http.MethodPost, path, operationID, input, &response); err != nil {
		return v1.WorkspaceResponse{}, err
	}
	if response.Workspace.ID != input.WorkspaceID || response.Workspace.SandboxID != sandboxID || response.Workspace.Spec != input.Spec || response.Workspace.Phase != "ready" || response.Operation == nil {
		return v1.WorkspaceResponse{}, errors.New("mydocker API returned a different or incomplete Workspace create result")
	}
	if err := validateMutationOperation(*response.Operation, operationID, "create", "workspace", input.WorkspaceID); err != nil {
		return v1.WorkspaceResponse{}, err
	}
	return response, nil
}

// GetWorkspace reads one authoritative data resource without opening its source or acquiring a lease.
func (c *Client) GetWorkspace(ctx context.Context, workspaceID string) (v1.WorkspaceResponse, error) {
	path, err := resourcePath(v1.BasePath+"/workspaces/", workspaceID, "")
	if err != nil {
		return v1.WorkspaceResponse{}, err
	}
	var response v1.WorkspaceResponse
	if err = c.doJSON(ctx, http.MethodGet, path, "", nil, &response); err != nil {
		return v1.WorkspaceResponse{}, err
	}
	if response.Workspace.ID != workspaceID || response.Operation != nil {
		return v1.WorkspaceResponse{}, errors.New("mydocker API returned mismatched Workspace read metadata")
	}
	return response, nil
}

// ListWorkspaces reads the Sandbox collection and rejects any cross-Sandbox response substitution.
func (c *Client) ListWorkspaces(ctx context.Context, sandboxID string) (v1.WorkspaceListResponse, error) {
	path, err := resourcePath(v1.BasePath+"/sandboxes/", sandboxID, "/workspaces")
	if err != nil {
		return v1.WorkspaceListResponse{}, err
	}
	var response v1.WorkspaceListResponse
	if err = c.doJSON(ctx, http.MethodGet, path, "", nil, &response); err != nil {
		return v1.WorkspaceListResponse{}, err
	}
	for _, workspace := range response.Workspaces {
		if workspace.SandboxID != sandboxID {
			return v1.WorkspaceListResponse{}, errors.New("mydocker API returned a Workspace from a different Sandbox")
		}
	}
	return response, nil
}

// DeleteWorkspace requests explicit persistent data removal; retries retain the original operation ID and cannot delete a newer incarnation.
func (c *Client) DeleteWorkspace(ctx context.Context, operationID, workspaceID string) (v1.OperationResponse, error) {
	path, err := resourcePath(v1.BasePath+"/workspaces/", workspaceID, "")
	if err != nil {
		return v1.OperationResponse{}, err
	}
	var response v1.OperationResponse
	if err = c.doJSON(ctx, http.MethodDelete, path, operationID, v1.DeleteWorkspaceRequest{}, &response); err != nil {
		return v1.OperationResponse{}, err
	}
	if err := validateMutationOperation(response.Operation, operationID, "delete", "workspace", workspaceID); err != nil {
		return v1.OperationResponse{}, err
	}
	if len(response.Operation.Response) != 0 {
		return v1.OperationResponse{}, errors.New("mydocker API exposed private Workspace deletion replay data")
	}
	return response, nil
}
