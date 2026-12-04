package server

import (
	"context"
	"net/http"
	"strings"

	v1 "mydocker/api/runtime/v1"
)

// WorkspaceService is the additive persistent-data API; missing backend configuration must remain an explicit unavailable result.
type WorkspaceService interface {
	CreateWorkspace(context.Context, v1.RequestContext, v1.CreateWorkspaceRequest) (v1.WorkspaceResponse, error)
	GetWorkspace(context.Context, v1.RequestContext, v1.GetWorkspaceRequest) (v1.WorkspaceResponse, error)
	ListWorkspaces(context.Context, v1.RequestContext, v1.ListWorkspacesRequest) (v1.WorkspaceListResponse, error)
	DeleteWorkspace(context.Context, v1.RequestContext, v1.DeleteWorkspaceRequest) (v1.OperationResponse, error)
}

// workspaceService requires the additive service before routing any persistent data operation.
func (s *Server) workspaceService() (WorkspaceService, error) {
	service, ok := s.service.(WorkspaceService)
	if !ok {
		return nil, v1.NewError(v1.CodeUnavailable, "workspace", "workspace service is not configured")
	}
	return service, nil
}

// handleSandboxWorkspaces validates route authority, strict JSON and response bindings before returning create or list results.
func (s *Server) handleSandboxWorkspaces(writer http.ResponseWriter, request *http.Request, sandboxID string) error {
	if err := requireMethod(writer, request, http.MethodGet, http.MethodPost); err != nil {
		return err
	}
	if err := rejectUnknownQuery(request); err != nil {
		return err
	}
	service, err := s.workspaceService()
	if err != nil {
		return err
	}
	if request.Method == http.MethodPost {
		requestContext, err := readRequestContext(request, true)
		if err != nil {
			return err
		}
		var input v1.CreateWorkspaceRequest
		if err := s.decodeJSON(writer, request, &input); err != nil {
			return err
		}
		input.SandboxID = sandboxID
		if err := input.Validate(); err != nil {
			return err
		}
		response, err := service.CreateWorkspace(request.Context(), requestContext, input)
		if err != nil {
			return err
		}
		if err := response.Validate(); err != nil {
			return v1.WrapError(v1.CodeInternal, "workspace", "service returned an invalid Workspace", false, err)
		}
		if response.Workspace.ID != input.WorkspaceID || response.Workspace.SandboxID != sandboxID || response.Workspace.Spec != input.Spec || response.Workspace.Phase != "ready" || response.Operation == nil {
			return v1.NewError(v1.CodeInternal, "workspace", "service returned a mismatched Workspace create result")
		}
		if err := validateWorkspaceMutation(*response.Operation, requestContext.OperationID, "create", input.WorkspaceID); err != nil {
			return err
		}
		writeSuccess(writer, requestContext, http.StatusCreated, response)
		return nil
	}
	if err := rejectReadBody(request); err != nil {
		return err
	}
	requestContext, err := readRequestContext(request, false)
	if err != nil {
		return err
	}
	response, err := service.ListWorkspaces(request.Context(), requestContext, v1.ListWorkspacesRequest{SandboxID: sandboxID})
	if err != nil {
		return err
	}
	if err := response.Validate(); err != nil {
		return v1.WrapError(v1.CodeInternal, "workspaces", "service returned an invalid Workspace list", false, err)
	}
	for _, workspace := range response.Workspaces {
		if workspace.SandboxID != sandboxID {
			return v1.NewError(v1.CodeInternal, "workspace", "service returned a different Sandbox's Workspace")
		}
	}
	writeSuccess(writer, requestContext, http.StatusOK, response)
	return nil
}

// handleWorkspacePath admits only a single opaque data ID and operation-scoped deletion with an empty strict body.
func (s *Server) handleWorkspacePath(writer http.ResponseWriter, request *http.Request, suffix string) error {
	if strings.Contains(suffix, "/") {
		return v1.NewError(v1.CodeNotFound, "path", "v1 endpoint does not exist")
	}
	id, err := decodeResourceID("workspace_id", suffix)
	if err != nil {
		return err
	}
	if err := requireMethod(writer, request, http.MethodGet, http.MethodDelete); err != nil {
		return err
	}
	if err := rejectUnknownQuery(request); err != nil {
		return err
	}
	service, err := s.workspaceService()
	if err != nil {
		return err
	}
	if request.Method == http.MethodDelete {
		requestContext, err := readRequestContext(request, true)
		if err != nil {
			return err
		}
		var input v1.DeleteWorkspaceRequest
		if err := s.decodeJSON(writer, request, &input); err != nil {
			return err
		}
		input.WorkspaceID = id
		response, err := service.DeleteWorkspace(request.Context(), requestContext, input)
		if err != nil {
			return err
		}
		if err := validateWorkspaceMutation(response.Operation, requestContext.OperationID, "delete", id); err != nil {
			return err
		}
		writeSuccess(writer, requestContext, http.StatusOK, response)
		return nil
	}
	if err := rejectReadBody(request); err != nil {
		return err
	}
	requestContext, err := readRequestContext(request, false)
	if err != nil {
		return err
	}
	response, err := service.GetWorkspace(request.Context(), requestContext, v1.GetWorkspaceRequest{WorkspaceID: id})
	if err != nil {
		return err
	}
	if err := response.Validate(); err != nil {
		return v1.WrapError(v1.CodeInternal, "workspace", "service returned an invalid Workspace", false, err)
	}
	if response.Workspace.ID != id || response.Operation != nil {
		return v1.NewError(v1.CodeInternal, "workspace", "service returned mismatched Workspace read metadata")
	}
	writeSuccess(writer, requestContext, http.StatusOK, response)
	return nil
}

// validateWorkspaceMutation binds successful replies to the exact public operation while excluding private source and cleanup evidence.
func validateWorkspaceMutation(operation v1.Operation, operationID, verb, workspaceID string) error {
	if err := operation.Validate(); err != nil {
		return v1.WrapError(v1.CodeInternal, "operation", "service returned an invalid Workspace operation", false, err)
	}
	if operation.ID != operationID || operation.Type != verb || operation.Target != (v1.ResourceRef{Kind: "workspace", ID: workspaceID}) || operation.State != "succeeded" || operation.Stage != "complete" || (operation.Result != "succeeded" && operation.Result != "noop") || len(operation.Response) != 0 {
		return v1.NewError(v1.CodeInternal, "operation", "service returned mismatched Workspace operation metadata")
	}
	return nil
}
