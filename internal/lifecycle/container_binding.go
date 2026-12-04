package lifecycle

import "mydocker/internal/operation"

// Binding computes the client create identity shared by engine admission and
// the atomic lifecycle transaction. Resolved Executor authority is deliberately
// excluded; the explicit selector and complete requested Process remain bound.
func (request ContainerCreateRequest) Binding() (operation.Binding, error) {
	semantic := containerCreateSemantic{SandboxID: request.SandboxID, ContainerID: request.ContainerID, AttemptID: request.AttemptID, Process: request.Process, ImageDigest: request.ImageDigest, RootFS: request.RootFS, RootfsView: request.RootfsView.Clone(), Workspace: request.Workspace.Clone()}
	return bindingFor(request.OperationID, operation.TypeCreate, operation.Target{Kind: operation.TargetContainer, ID: string(request.ContainerID)}, semantic)
}
