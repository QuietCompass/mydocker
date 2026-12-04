package daemon

import (
	"context"
	"errors"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/engine"
	imageapi "mydocker/internal/image"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/server"
	"mydocker/internal/state"
	workspaceapi "mydocker/internal/workspace"
)

// workspaceBackend keeps transport adaptation separate from same-store source coordination and private filesystem evidence.
type workspaceBackend interface {
	Create(context.Context, lifecycle.WorkspaceCreateRequest) (lifecycle.WorkspaceResult, error)
	Delete(context.Context, lifecycle.WorkspaceDeleteRequest) (lifecycle.WorkspaceResult, error)
	Get(context.Context, domain.WorkspaceID) (domain.Workspace, error)
	List(context.Context, domain.SandboxID) ([]domain.Workspace, error)
}

var _ server.WorkspaceService = (*Service)(nil)

// NewServiceWithWorkspaces wires the actual managed source service before API publication; images may be omitted for read/delete recovery, while acquisition policy belongs to daemon configuration.
func NewServiceWithWorkspaces(runtime *engine.Engine, logs LogAccess, images *imageapi.Service, workspaces *workspaceapi.Service, info v1.InfoResponse, storageInfo v1.StorageInfoResponse) (*Service, error) {
	if runtime == nil || workspaces == nil {
		return nil, errors.New("daemon Workspace service requires engine and source coordinator")
	}
	var imageBackendValue imageBackend
	if images != nil {
		imageBackendValue = images
	}
	return newServiceWithWorkspaceBackend(runtime, runtime.Coordinator(), logs, imageBackendValue, workspaces, info, storageInfo)
}

// newServiceWithWorkspaceBackend validates ordinary adapter dependencies and installs an immutable source boundary for production and effect-free tests.
func newServiceWithWorkspaceBackend(mutations mutator, queries queryService, logs LogAccess, images imageBackend, workspaces workspaceBackend, info v1.InfoResponse, storageInfo v1.StorageInfoResponse) (*Service, error) {
	if workspaces == nil {
		return nil, errors.New("daemon Workspace backend must not be nil")
	}
	service, err := newServiceWithImageBackend(mutations, queries, logs, images, info, storageInfo)
	if err != nil {
		return nil, err
	}
	service.workspaces = workspaces
	return service, nil
}

// requireWorkspaces rejects missing production configuration before a Workspace reservation or source mutation can be persisted.
func (service *Service) requireWorkspaces() error {
	if service.workspaces == nil {
		return v1.NewError(v1.CodeUnavailable, "workspace", "workspace service is not configured")
	}
	return nil
}

// CreateWorkspace validates the public parent and immutable data identity before delegating original-operation retry and rollback to the source coordinator.
func (service *Service) CreateWorkspace(ctx context.Context, requestContext v1.RequestContext, request v1.CreateWorkspaceRequest) (v1.WorkspaceResponse, error) {
	if err := validateMutationCall(ctx, requestContext); err != nil {
		return v1.WorkspaceResponse{}, err
	}
	if err := request.Validate(); err != nil {
		return v1.WorkspaceResponse{}, err
	}
	if err := service.requireWorkspaces(); err != nil {
		return v1.WorkspaceResponse{}, err
	}
	result, err := service.workspaces.Create(ctx, lifecycle.WorkspaceCreateRequest{
		OperationID: operation.OperationID(requestContext.OperationID), WorkspaceID: domain.WorkspaceID(request.WorkspaceID),
		Spec: domain.WorkspaceSpec{SandboxID: domain.SandboxID(request.SandboxID), UID: request.Spec.UID, GID: request.Spec.GID},
	})
	if err != nil {
		return v1.WorkspaceResponse{}, MapError(err)
	}
	if result.Workspace == nil || result.Removed {
		return v1.WorkspaceResponse{}, v1.NewError(v1.CodeInternal, "workspace", "create returned no retained Workspace")
	}
	value, err := projectWorkspace(result.Workspace.Workspace)
	if err != nil {
		return v1.WorkspaceResponse{}, MapError(err)
	}
	operationValue, err := projectOperation(result.Operation)
	if err != nil {
		return v1.WorkspaceResponse{}, MapError(err)
	}
	response := v1.WorkspaceResponse{Workspace: value, Operation: &operationValue}
	if err := response.Validate(); err != nil {
		return v1.WorkspaceResponse{}, v1.WrapError(v1.CodeInternal, "workspace", "invalid Workspace create result", false, err)
	}
	if value.ID != request.WorkspaceID || value.SandboxID != request.SandboxID || value.Spec != request.Spec || value.Phase != "ready" || !workspaceOperationMatches(operationValue, requestContext.OperationID, "create", request.WorkspaceID) {
		return v1.WorkspaceResponse{}, v1.NewError(v1.CodeInternal, "workspace", "create returned mismatched Workspace metadata")
	}
	return response, nil
}

// GetWorkspace reads only authoritative public metadata and never substitutes source discovery for a lifecycle result.
func (service *Service) GetWorkspace(ctx context.Context, requestContext v1.RequestContext, request v1.GetWorkspaceRequest) (v1.WorkspaceResponse, error) {
	if err := validateReadResourceCall(ctx, requestContext, "workspace_id", request.WorkspaceID); err != nil {
		return v1.WorkspaceResponse{}, err
	}
	if err := service.requireWorkspaces(); err != nil {
		return v1.WorkspaceResponse{}, err
	}
	workspace, err := service.workspaces.Get(ctx, domain.WorkspaceID(request.WorkspaceID))
	if err != nil {
		return v1.WorkspaceResponse{}, MapError(err)
	}
	value, err := projectWorkspace(workspace)
	if err != nil {
		return v1.WorkspaceResponse{}, MapError(err)
	}
	if value.ID != request.WorkspaceID {
		return v1.WorkspaceResponse{}, v1.NewError(v1.CodeInternal, "workspace", "query returned a different Workspace")
	}
	return v1.WorkspaceResponse{Workspace: value}, nil
}

// ListWorkspaces projects one same-store Sandbox collection without exposing source or attachment receipts.
func (service *Service) ListWorkspaces(ctx context.Context, requestContext v1.RequestContext, request v1.ListWorkspacesRequest) (v1.WorkspaceListResponse, error) {
	if err := validateReadResourceCall(ctx, requestContext, "sandbox_id", request.SandboxID); err != nil {
		return v1.WorkspaceListResponse{}, err
	}
	if err := service.requireWorkspaces(); err != nil {
		return v1.WorkspaceListResponse{}, err
	}
	workspaces, err := service.workspaces.List(ctx, domain.SandboxID(request.SandboxID))
	if err != nil {
		return v1.WorkspaceListResponse{}, MapError(err)
	}
	response := v1.WorkspaceListResponse{Workspaces: make([]v1.Workspace, 0, len(workspaces))}
	for _, workspace := range workspaces {
		value, err := projectWorkspace(workspace)
		if err != nil {
			return v1.WorkspaceListResponse{}, MapError(err)
		}
		if value.SandboxID != request.SandboxID {
			return v1.WorkspaceListResponse{}, v1.NewError(v1.CodeInternal, "workspace", "query returned a different Sandbox's Workspace")
		}
		response.Workspaces = append(response.Workspaces, value)
	}
	if err := response.Validate(); err != nil {
		return v1.WorkspaceListResponse{}, v1.WrapError(v1.CodeInternal, "workspace", "invalid Workspace collection", false, err)
	}
	return response, nil
}

// DeleteWorkspace delegates explicit data removal under the existing durable lease fence and projects only the terminal public operation.
func (service *Service) DeleteWorkspace(ctx context.Context, requestContext v1.RequestContext, request v1.DeleteWorkspaceRequest) (v1.OperationResponse, error) {
	if err := validateMutationResourceCall(ctx, requestContext, "workspace_id", request.WorkspaceID); err != nil {
		return v1.OperationResponse{}, err
	}
	if err := service.requireWorkspaces(); err != nil {
		return v1.OperationResponse{}, err
	}
	result, err := service.workspaces.Delete(ctx, lifecycle.WorkspaceDeleteRequest{OperationID: operation.OperationID(requestContext.OperationID), WorkspaceID: domain.WorkspaceID(request.WorkspaceID)})
	if err != nil {
		return v1.OperationResponse{}, MapError(err)
	}
	value, err := projectOperation(result.Operation)
	if err != nil {
		return v1.OperationResponse{}, MapError(err)
	}
	if !result.Removed || !workspaceOperationMatches(value, requestContext.OperationID, "delete", request.WorkspaceID) {
		return v1.OperationResponse{}, v1.NewError(v1.CodeInternal, "workspace", "delete returned incomplete or mismatched metadata")
	}
	return v1.OperationResponse{Operation: value}, nil
}

// workspaceOperationMatches checks the exact successful operation contract at the direct adapter boundary.
func workspaceOperationMatches(value v1.Operation, id, verb, workspaceID string) bool {
	return value.ID == id && value.Type == verb && value.Target == (v1.ResourceRef{Kind: "workspace", ID: workspaceID}) && value.State == "succeeded" && value.Stage == "complete" && (value.Result == "succeeded" || value.Result == "noop") && len(value.Response) == 0
}

// projectWorkspace copies only the domain resource, keeping storage authority and data paths out of every public endpoint.
func projectWorkspace(value domain.Workspace) (v1.Workspace, error) {
	if err := value.Validate(); err != nil {
		return v1.Workspace{}, err
	}
	projected := v1.Workspace{Storage: projectWorkspaceStoragePolicy(value.Storage), ID: string(value.ID), SandboxID: string(value.Spec.SandboxID), Spec: v1.WorkspaceSpec{UID: value.Spec.UID, GID: value.Spec.GID}, Generation: uint64(value.Generation), Phase: string(value.Phase)}
	return projected, projected.Validate()
}

// workspaceToDomain copies an optional immutable attachment request without sharing caller memory or defaulting legacy nil.
func workspaceToDomain(spec *v1.WorkspaceAttachmentSpec) *domain.WorkspaceAttachmentSpec {
	if spec == nil {
		return nil
	}
	return &domain.WorkspaceAttachmentSpec{WorkspaceID: domain.WorkspaceID(spec.WorkspaceID), Mode: domain.WorkspaceMode(spec.Mode)}
}

// projectWorkspaceAttachment exposes only the original opaque selection and access mode, never its live namespace or source receipt.
func projectWorkspaceAttachment(spec *domain.WorkspaceAttachmentSpec) *v1.WorkspaceAttachmentSpec {
	if spec == nil {
		return nil
	}
	return &v1.WorkspaceAttachmentSpec{WorkspaceID: string(spec.WorkspaceID), Mode: string(spec.Mode)}
}

// mapWorkspaceError classifies source failures without copying private paths or durable cleanup diagnostics into wire messages.
func mapWorkspaceError(err error) error {
	var failure *workspaceapi.CreateFailure
	if errors.As(err, &failure) {
		return v1.WrapError(v1.CodeInternal, "workspace", "Workspace create failed; query the original operation for its durable result", false, err)
	}
	if errors.Is(err, workspaceapi.ErrConflict) {
		return v1.WrapError(v1.CodeUnsafeIdentity, "workspace", "Workspace storage ownership could not be verified", false, err)
	}
	if errors.Is(err, workspaceapi.ErrUnknown) || errors.Is(err, state.ErrWorkspaceKernelUnknown) {
		return v1.WrapError(v1.CodeFailedPrecondition, "workspace", "Workspace storage or attachment evidence cannot be interpreted safely", false, err)
	}
	if errors.Is(err, workspaceapi.ErrNotFound) {
		return v1.WrapError(v1.CodeFailedPrecondition, "workspace", "required Workspace source is absent", false, err)
	}
	return nil
}
