package daemon

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/engine"
	imageapi "mydocker/internal/image"
	"mydocker/internal/lifecycle"
	"mydocker/internal/logstore"
	"mydocker/internal/operation"
	"mydocker/internal/provider"
	"mydocker/internal/server"
	"mydocker/internal/state"
)

const (
	maximumEventReadLimit = 501
	maximumImageReadLimit = 100
)

// mutator is the host-changing boundary implemented by Engine; tests replace
// it with a recorder so transport conversion never needs privileged effects.
type mutator interface {
	CreateSandbox(context.Context, lifecycle.SandboxCreateRequest) (lifecycle.SandboxResult, error)
	StopSandbox(context.Context, lifecycle.SandboxActionRequest) (lifecycle.SandboxResult, error)
	RemoveSandbox(context.Context, lifecycle.SandboxActionRequest) (lifecycle.SandboxResult, error)
	CreateContainer(context.Context, lifecycle.ContainerCreateRequest) (lifecycle.ContainerResult, error)
	StartContainer(context.Context, lifecycle.ContainerActionRequest) (lifecycle.ContainerResult, error)
	KillContainer(context.Context, lifecycle.KillRequest) (lifecycle.KillResult, error)
	DeleteContainer(context.Context, lifecycle.ContainerActionRequest) (lifecycle.ContainerResult, error)
}

// queryService is the read-only lifecycle facade exposed by Engine.Coordinator.
type queryService interface {
	GetSandbox(context.Context, domain.SandboxID) (domain.Sandbox, error)
	ListSandboxes(context.Context) ([]domain.Sandbox, error)
	GetContainer(context.Context, domain.ContainerID) (domain.ContainerAttempt, error)
	ListContainers(context.Context, domain.SandboxID) ([]domain.ContainerAttempt, error)
	GetOperation(context.Context, operation.OperationID) (operation.Operation, error)
	ListEvents(context.Context, state.EventSequence, int) ([]operation.Event, error)
}

// imageBackend is the transport-free M4A image boundary. Production uses
// image.Service while adapter tests replace it without filesystem effects.
type imageBackend interface {
	Import(context.Context, imageapi.ImportRequest) (imageapi.Result, error)
	EnsureWithInventory(context.Context, string) (domain.Image, imageapi.Inventory, error)
	Get(context.Context, imageapi.Selector) (domain.Image, error)
	List(context.Context, string, int) ([]domain.Image, bool, error)
	Remove(context.Context, operation.OperationID, imageapi.Selector) (imageapi.Result, error)
}

// filesystemUsageBackend is the read-only M4B engine boundary used only when
// production wiring supplies an image filesystem provider.
type filesystemUsageBackend interface {
	GetContainerFilesystemUsage(context.Context, domain.ContainerID, domain.AttemptID) (engine.ContainerFilesystemUsage, error)
}

// Service is the transport adapter that sends mutations through Engine and
// authoritative reads through its Coordinator while keeping v1 DTOs isolated.
type Service struct {
	quotaReads      quotaReadGate
	mutator         mutator
	queries         queryService
	logs            LogAccess
	images          imageBackend
	workspaces      workspaceBackend
	filesystemUsage filesystemUsageBackend
	containerLocks  *serviceContainerLocks
	info            v1.InfoResponse
	storageInfo     v1.StorageInfoResponse
}

// serviceContainerLocks serializes Container create/delete plus their
// process-local artifact registry update without retaining idle ID entries.
type serviceContainerLocks struct {
	mu    sync.Mutex
	locks map[domain.ContainerID]*serviceContainerLock
}

// serviceContainerLock couples one mutex with its holders and waiters so a
// released key cannot overlap a waiter through map-entry replacement.
type serviceContainerLock struct {
	mutex sync.Mutex
	refs  uint64
}

var _ server.Service = (*Service)(nil)
var _ server.ImageService = (*Service)(nil)

// NewService wires one Engine into the v1 adapter and requires identity-scoped log registration and lookup; it performs no recovery or host mutation itself.
func NewService(runtime *engine.Engine, logs LogAccess) (*Service, error) {
	return NewServiceWithRuntimeInfo(runtime, logs, defaultUnavailableInfo(), defaultUnavailableStorageInfo())
}

// NewServiceWithInfo wires one Engine with an immutable daemon-build snapshot and explicit unavailable storage provenance.
func NewServiceWithInfo(runtime *engine.Engine, logs LogAccess, info v1.InfoResponse) (*Service, error) {
	return NewServiceWithRuntimeInfo(runtime, logs, info, defaultUnavailableStorageInfo())
}

// NewServiceWithRuntimeInfo wires one Engine with independent immutable build and managed-storage snapshots.
func NewServiceWithRuntimeInfo(runtime *engine.Engine, logs LogAccess, info v1.InfoResponse, storageInfo v1.StorageInfoResponse) (*Service, error) {
	if runtime == nil {
		return nil, errors.New("daemon service engine must not be nil")
	}
	return newServiceWithInfoAndStorage(runtime, runtime.Coordinator(), logs, info, storageInfo)
}

// NewServiceWithImages wires one Engine and the M4A image coordinator into the
// additive v1 adapter using explicit unavailable build and storage metadata.
func NewServiceWithImages(runtime *engine.Engine, logs LogAccess, images *imageapi.Service) (*Service, error) {
	return NewServiceWithImagesAndRuntimeInfo(runtime, logs, images, defaultUnavailableInfo(), defaultUnavailableStorageInfo())
}

// NewServiceWithImagesAndInfo wires one Engine, the M4A image coordinator, and
// an immutable daemon-build snapshot plus explicit unavailable storage provenance.
func NewServiceWithImagesAndInfo(runtime *engine.Engine, logs LogAccess, images *imageapi.Service, info v1.InfoResponse) (*Service, error) {
	return NewServiceWithImagesAndRuntimeInfo(runtime, logs, images, info, defaultUnavailableStorageInfo())
}

// NewServiceWithImagesAndRuntimeInfo wires one Engine and image coordinator with independent immutable build and storage snapshots.
func NewServiceWithImagesAndRuntimeInfo(runtime *engine.Engine, logs LogAccess, images *imageapi.Service, info v1.InfoResponse, storageInfo v1.StorageInfoResponse) (*Service, error) {
	if runtime == nil {
		return nil, errors.New("daemon service engine must not be nil")
	}
	if images == nil {
		return nil, errors.New("daemon service image coordinator must not be nil")
	}
	return newServiceWithImageBackend(runtime, runtime.Coordinator(), logs, images, info, storageInfo)
}

// newService accepts narrow mutation, query, and log-access dependencies for deterministic unprivileged adapter tests.
func newService(mutations mutator, queries queryService, logs LogAccess) (*Service, error) {
	return newServiceWithInfo(mutations, queries, logs, defaultUnavailableInfo())
}

// newServiceWithInfo accepts narrow dependencies plus a build snapshot and defaults storage provenance to unavailable.
func newServiceWithInfo(mutations mutator, queries queryService, logs LogAccess, info v1.InfoResponse) (*Service, error) {
	return newServiceWithInfoAndStorage(mutations, queries, logs, info, defaultUnavailableStorageInfo())
}

// newServiceWithInfoAndStorage accepts narrow dependencies plus independent caller-owned identity snapshots for deterministic tests.
func newServiceWithInfoAndStorage(mutations mutator, queries queryService, logs LogAccess, info v1.InfoResponse, storageInfo v1.StorageInfoResponse) (*Service, error) {
	return newServiceWithImageBackend(mutations, queries, logs, nil, info, storageInfo)
}

// newServiceWithImages accepts a replaceable image backend for deterministic adapter tests.
func newServiceWithImages(mutations mutator, queries queryService, logs LogAccess, images imageBackend) (*Service, error) {
	if images == nil {
		return nil, errors.New("daemon service image coordinator must not be nil")
	}
	return newServiceWithImageBackend(mutations, queries, logs, images, defaultUnavailableInfo(), defaultUnavailableStorageInfo())
}

// newServiceWithImageBackend validates all transport dependencies and both immutable runtime-information snapshots.
func newServiceWithImageBackend(mutations mutator, queries queryService, logs LogAccess, images imageBackend, info v1.InfoResponse, storageInfo v1.StorageInfoResponse) (*Service, error) {
	if mutations == nil || queries == nil {
		return nil, errors.New("daemon service requires mutation and query dependencies")
	}
	if logs == nil {
		return nil, errors.New("daemon service log locator must not be nil")
	}
	if err := info.Validate(); err != nil {
		return nil, fmt.Errorf("daemon service info: %w", err)
	}
	if err := storageInfo.Validate(); err != nil {
		return nil, fmt.Errorf("daemon service storage info: %w", err)
	}
	usage, _ := mutations.(filesystemUsageBackend)
	return &Service{
		mutator: mutations, queries: queries, logs: logs, images: images,
		filesystemUsage: usage,
		containerLocks:  &serviceContainerLocks{locks: make(map[domain.ContainerID]*serviceContainerLock)},
		info:            cloneInfoResponse(info),
		storageInfo:     cloneStorageInfoResponse(storageInfo),
	}, nil
}

// defaultUnavailableInfo keeps legacy and test service construction explicit about absent binary metadata.
func defaultUnavailableInfo() v1.InfoResponse {
	return v1.InfoResponse{DaemonBuild: v1.DaemonBuildIdentity{
		Source:            v1.DaemonBuildIdentitySource,
		Unavailable:       true,
		UnavailableReason: v1.DaemonBuildUnavailableNotConfigured,
	}}
}

// defaultUnavailableStorageInfo keeps lifecycle-only and test construction explicit about absent managed storage.
func defaultUnavailableStorageInfo() v1.StorageInfoResponse {
	return v1.StorageInfoResponse{
		ManagedStorage: v1.ManagedStorageIdentity{
			Source:            v1.ManagedStorageIdentitySource,
			Unavailable:       true,
			UnavailableReason: v1.ManagedStorageUnavailableNotConfigured,
		},
	}
}

// cloneInfoResponse prevents pointer aliasing from changing the service's immutable build snapshot.
func cloneInfoResponse(info v1.InfoResponse) v1.InfoResponse {
	return info.Clone()
}

// cloneStorageInfoResponse prevents pointer and slice aliasing from changing the service's immutable storage snapshot.
func cloneStorageInfoResponse(info v1.StorageInfoResponse) v1.StorageInfoResponse {
	return info.Clone()
}

// lock holds one Container's API mutation and log-registry publication as one
// process-local critical section; durable Engine operations remain authoritative.
func (locks *serviceContainerLocks) lock(id domain.ContainerID) func() {
	locks.mu.Lock()
	entry := locks.locks[id]
	if entry == nil {
		entry = &serviceContainerLock{}
		locks.locks[id] = entry
	}
	entry.refs++
	locks.mu.Unlock()
	entry.mutex.Lock()
	return func() {
		entry.mutex.Unlock()
		locks.mu.Lock()
		entry.refs--
		if entry.refs == 0 && locks.locks[id] == entry {
			delete(locks.locks, id)
		}
		locks.mu.Unlock()
	}
}

// CreateSandbox validates the direct-call boundary, converts immutable input,
// and delegates the complete host-changing operation to Engine.
func (service *Service) CreateSandbox(ctx context.Context, requestContext v1.RequestContext, request v1.CreateSandboxRequest) (v1.SandboxResponse, error) {
	if err := validateMutationCall(ctx, requestContext); err != nil {
		return v1.SandboxResponse{}, err
	}
	if err := request.Validate(); err != nil {
		return v1.SandboxResponse{}, err
	}
	result, err := service.mutator.CreateSandbox(ctx, lifecycle.SandboxCreateRequest{
		OperationID: operation.OperationID(requestContext.OperationID),
		SandboxID:   domain.SandboxID(request.SandboxID),
		Spec:        sandboxSpecToDomain(request.Spec),
	})
	if err != nil {
		return v1.SandboxResponse{}, MapError(err)
	}
	return projectSandboxResult(result)
}

// StopSandbox delegates quiescence confirmation to Engine and projects the retained Sandbox.
func (service *Service) StopSandbox(ctx context.Context, requestContext v1.RequestContext, request v1.StopSandboxRequest) (v1.SandboxResponse, error) {
	if err := validateMutationResourceCall(ctx, requestContext, "sandbox_id", request.SandboxID); err != nil {
		return v1.SandboxResponse{}, err
	}
	result, err := service.mutator.StopSandbox(ctx, lifecycle.SandboxActionRequest{
		OperationID: operation.OperationID(requestContext.OperationID),
		SandboxID:   domain.SandboxID(request.SandboxID),
	})
	if err != nil {
		return v1.SandboxResponse{}, MapError(err)
	}
	return projectSandboxResult(result)
}

// DeleteSandbox delegates exact teardown to Engine and exposes only the durable operation result.
func (service *Service) DeleteSandbox(ctx context.Context, requestContext v1.RequestContext, request v1.DeleteSandboxRequest) (v1.OperationResponse, error) {
	if err := validateMutationResourceCall(ctx, requestContext, "sandbox_id", request.SandboxID); err != nil {
		return v1.OperationResponse{}, err
	}
	result, err := service.mutator.RemoveSandbox(ctx, lifecycle.SandboxActionRequest{
		OperationID: operation.OperationID(requestContext.OperationID),
		SandboxID:   domain.SandboxID(request.SandboxID),
	})
	if err != nil {
		return v1.OperationResponse{}, MapError(err)
	}
	projected, err := projectOperation(result.Operation)
	if err != nil {
		return v1.OperationResponse{}, MapError(err)
	}
	return v1.OperationResponse{Operation: projected}, nil
}

// GetSandbox reads the authoritative Coordinator snapshot without opening a mutation operation.
func (service *Service) GetSandbox(ctx context.Context, requestContext v1.RequestContext, request v1.GetSandboxRequest) (v1.SandboxResponse, error) {
	if err := validateReadResourceCall(ctx, requestContext, "sandbox_id", request.SandboxID); err != nil {
		return v1.SandboxResponse{}, err
	}
	sandbox, err := service.queries.GetSandbox(ctx, domain.SandboxID(request.SandboxID))
	if err != nil {
		return v1.SandboxResponse{}, MapError(err)
	}
	projected, err := projectSandbox(sandbox)
	if err != nil {
		return v1.SandboxResponse{}, MapError(err)
	}
	return v1.SandboxResponse{Sandbox: projected}, nil
}

// ListSandboxes returns the Coordinator's deterministic point-in-time order.
func (service *Service) ListSandboxes(ctx context.Context, requestContext v1.RequestContext, _ v1.ListSandboxesRequest) (v1.SandboxListResponse, error) {
	if err := validateReadCall(ctx, requestContext); err != nil {
		return v1.SandboxListResponse{}, err
	}
	sandboxes, err := service.queries.ListSandboxes(ctx)
	if err != nil {
		return v1.SandboxListResponse{}, MapError(err)
	}
	projected := make([]v1.Sandbox, len(sandboxes))
	for index, sandbox := range sandboxes {
		projected[index], err = projectSandbox(sandbox)
		if err != nil {
			return v1.SandboxListResponse{}, MapError(err)
		}
	}
	return v1.SandboxListResponse{Sandboxes: projected}, nil
}

// CreateContainer validates exactly one prepared-rootfs or published Image
// source, preserves structured process and rootfs-view intent, and invokes Engine.
func (service *Service) CreateContainer(ctx context.Context, requestContext v1.RequestContext, request v1.CreateContainerRequest) (v1.ContainerResponse, error) {
	if err := validateMutationCall(ctx, requestContext); err != nil {
		return v1.ContainerResponse{}, err
	}
	if err := request.Validate(); err != nil {
		return v1.ContainerResponse{}, err
	}
	if request.Workspace != nil {
		if err := service.requireWorkspaces(); err != nil {
			return v1.ContainerResponse{}, err
		}
	}
	if err := v1.ValidateResourceID("sandbox_id", request.SandboxID); err != nil {
		return v1.ContainerResponse{}, err
	}
	if request.ImageDigest != "" {
		images, imageErr := service.imageBackend()
		if imageErr != nil {
			return v1.ContainerResponse{}, imageErr
		}
		published, imageErr := images.Get(ctx, imageapi.Selector{Digest: request.ImageDigest})
		if imageErr != nil {
			return v1.ContainerResponse{}, MapError(imageErr)
		}
		if published.Digest() != request.ImageDigest {
			return v1.ContainerResponse{}, v1.NewError(v1.CodeInternal, "image_digest", "image dependency returned a different manifest identity")
		}
	} else if err := provider.OpaqueID(request.RootFS).Validate(); err != nil {
		return v1.ContainerResponse{}, v1.WrapError(v1.CodeInvalidArgument, "rootfs", "must be an opaque prepared-rootfs identifier, not a host path", false, err)
	}
	if err := validateProviderTerminationPolicy("process.termination", request.Process.Termination, false); err != nil {
		return v1.ContainerResponse{}, err
	}
	releaseContainer := service.containerLocks.lock(domain.ContainerID(request.ContainerID))
	defer releaseContainer()
	result, err := service.mutator.CreateContainer(ctx, lifecycle.ContainerCreateRequest{
		OperationID: operation.OperationID(requestContext.OperationID),
		SandboxID:   domain.SandboxID(request.SandboxID),
		ContainerID: domain.ContainerID(request.ContainerID),
		AttemptID:   domain.AttemptID(request.AttemptID),
		Process:     processSpecToDomain(request.Process),
		ImageDigest: request.ImageDigest,
		RootFS:      request.RootFS,
		RootfsView:  rootfsViewToDomain(request.RootfsView),
		Workspace:   workspaceToDomain(request.Workspace),
	})
	if err != nil {
		return v1.ContainerResponse{}, MapError(err)
	}
	if result.ContainerAttempt == nil {
		return v1.ContainerResponse{}, v1.NewError(v1.CodeInternal, "container", "mutation completed without a retained Container Attempt")
	}
	if result.ContainerAttempt.Container.ID != domain.ContainerID(request.ContainerID) ||
		result.ContainerAttempt.Attempt.ID != domain.AttemptID(request.AttemptID) {
		return v1.ContainerResponse{}, v1.NewError(v1.CodeInternal, "container", "mutation returned a different Container Attempt identity")
	}
	if result.Resolution != operation.ResolutionReplay {
		if result.HostBinding == nil {
			return v1.ContainerResponse{}, v1.NewError(v1.CodeInternal, "container", "mutation completed without a durable host-owner binding")
		}
		if err := result.HostBinding.Validate(); err != nil ||
			result.HostBinding.ContainerID != result.ContainerAttempt.Container.ID ||
			result.HostBinding.AttemptID != result.ContainerAttempt.Attempt.ID {
			return v1.ContainerResponse{}, v1.NewError(v1.CodeInternal, "container", "mutation returned an invalid host-owner binding")
		}
		identity := logstore.Identity{ContainerID: result.HostBinding.ContainerID, AttemptID: result.HostBinding.AttemptID}
		if err := service.logs.RegisterAttempt(identity, result.HostBinding.Owner); err != nil {
			return v1.ContainerResponse{}, MapError(err)
		}
	}
	return projectContainerResult(result.ContainerAttempt, result.Operation)
}

// StartContainer delegates the one-shot gate and observation sequence to Engine.
func (service *Service) StartContainer(ctx context.Context, requestContext v1.RequestContext, request v1.StartContainerRequest) (v1.ContainerResponse, error) {
	if err := validateMutationResourceCall(ctx, requestContext, "container_id", request.ContainerID); err != nil {
		return v1.ContainerResponse{}, err
	}
	result, err := service.mutator.StartContainer(ctx, lifecycle.ContainerActionRequest{
		OperationID: operation.OperationID(requestContext.OperationID),
		ContainerID: domain.ContainerID(request.ContainerID),
	})
	if err != nil {
		return v1.ContainerResponse{}, MapError(err)
	}
	return projectContainerResult(result.ContainerAttempt, result.Operation)
}

// KillContainer passes the caller's complete explicit policy to Engine without
// inventing a signal, grace period, or escalation behavior.
func (service *Service) KillContainer(ctx context.Context, requestContext v1.RequestContext, request v1.KillContainerRequest) (v1.ContainerResponse, error) {
	if err := validateMutationCall(ctx, requestContext); err != nil {
		return v1.ContainerResponse{}, err
	}
	if err := request.Validate(); err != nil {
		return v1.ContainerResponse{}, err
	}
	if err := v1.ValidateResourceID("container_id", request.ContainerID); err != nil {
		return v1.ContainerResponse{}, err
	}
	if err := validateProviderTerminationPolicy("policy", request.Policy, true); err != nil {
		return v1.ContainerResponse{}, err
	}
	result, err := service.mutator.KillContainer(ctx, lifecycle.KillRequest{
		OperationID: operation.OperationID(requestContext.OperationID),
		ContainerID: domain.ContainerID(request.ContainerID),
		Policy:      terminationPolicyToDomain(request.Policy),
	})
	if err != nil {
		return v1.ContainerResponse{}, MapError(err)
	}
	return projectContainerResult(result.ContainerAttempt, result.Operation)
}

// DeleteContainer unregisters only the immutable Attempt/owner binding carried
// by the durable delete result, so an old replay cannot erase a new incarnation.
func (service *Service) DeleteContainer(ctx context.Context, requestContext v1.RequestContext, request v1.DeleteContainerRequest) (v1.OperationResponse, error) {
	if err := validateMutationResourceCall(ctx, requestContext, "container_id", request.ContainerID); err != nil {
		return v1.OperationResponse{}, err
	}
	containerID := domain.ContainerID(request.ContainerID)
	releaseContainer := service.containerLocks.lock(containerID)
	defer releaseContainer()
	result, err := service.mutator.DeleteContainer(ctx, lifecycle.ContainerActionRequest{
		OperationID: operation.OperationID(requestContext.OperationID),
		ContainerID: containerID,
	})
	if err != nil {
		return v1.OperationResponse{}, MapError(err)
	}
	projected, err := projectOperation(result.Operation)
	if err != nil {
		return v1.OperationResponse{}, MapError(err)
	}
	if result.Operation.Type != operation.TypeDelete || result.Operation.State != operation.StateSucceeded ||
		result.Operation.Target.Kind != operation.TargetContainer || result.Operation.Target.ID != string(containerID) {
		return v1.OperationResponse{}, v1.NewError(v1.CodeInternal, "container", "delete mutation returned a different or nonterminal operation")
	}
	if result.Resolution != operation.ResolutionReplay && result.HostBinding != nil {
		if err := result.HostBinding.Validate(); err != nil || result.HostBinding.ContainerID != containerID {
			return v1.OperationResponse{}, v1.NewError(v1.CodeInternal, "container", "delete mutation returned an invalid removed host-owner binding")
		}
		identity := logstore.Identity{ContainerID: result.HostBinding.ContainerID, AttemptID: result.HostBinding.AttemptID}
		if err := service.logs.UnregisterAttempt(identity, result.HostBinding.Owner); err != nil {
			return v1.OperationResponse{}, MapError(err)
		}
	}
	return v1.OperationResponse{Operation: projected}, nil
}

// GetContainer reads one atomic Container/Attempt pair through the Coordinator.
func (service *Service) GetContainer(ctx context.Context, requestContext v1.RequestContext, request v1.GetContainerRequest) (v1.ContainerResponse, error) {
	if err := validateReadResourceCall(ctx, requestContext, "container_id", request.ContainerID); err != nil {
		return v1.ContainerResponse{}, err
	}
	pair, err := service.queries.GetContainer(ctx, domain.ContainerID(request.ContainerID))
	if err != nil {
		return v1.ContainerResponse{}, MapError(err)
	}
	projected, err := projectContainer(pair)
	if err != nil {
		return v1.ContainerResponse{}, MapError(err)
	}
	return v1.ContainerResponse{Container: projected}, nil
}

// GetContainerFilesystemUsage validates both public selectors, delegates the
// owner-bound read to Engine, and projects only path-free usage and mount shape.
func (service *Service) GetContainerFilesystemUsage(
	ctx context.Context,
	requestContext v1.RequestContext,
	request v1.GetContainerFilesystemUsageRequest,
) (v1.ContainerFilesystemUsageResponse, error) {
	if err := validateReadCall(ctx, requestContext); err != nil {
		return v1.ContainerFilesystemUsageResponse{}, err
	}
	if err := request.Validate(); err != nil {
		return v1.ContainerFilesystemUsageResponse{}, err
	}
	if service.filesystemUsage == nil {
		return v1.ContainerFilesystemUsageResponse{}, v1.NewError(v1.CodeFailedPrecondition, "filesystem_usage", "image filesystem usage is unavailable from this daemon")
	}
	result, err := service.filesystemUsage.GetContainerFilesystemUsage(
		ctx, domain.ContainerID(request.ContainerID), domain.AttemptID(request.AttemptID),
	)
	if err != nil {
		return v1.ContainerFilesystemUsageResponse{}, MapError(err)
	}
	response := v1.ContainerFilesystemUsageResponse{
		ContainerID: string(result.ContainerID), AttemptID: string(result.AttemptID),
		ImageDigest: result.ImageDigest, FilesystemInstanceID: result.Observation.FilesystemInstanceID,
		ContainerPhase: string(result.Phase),
		Usage: v1.ContainerFilesystemUsage{
			Method: result.Observation.Usage.Method, Scope: result.Observation.Usage.Scope,
			ApparentBytes: result.Observation.Usage.ApparentBytes, AllocatedBytes: result.Observation.Usage.AllocatedBytes,
			Inodes: result.Observation.Usage.Inodes,
		},
		MountProfile: v1.ContainerFilesystemMountProfile{
			Filesystem:       result.Observation.MountProfile.Filesystem,
			ReadbackVerified: result.Observation.MountProfile.ReadbackVerified,
			LowerdirCount:    result.Observation.MountProfile.LowerdirCount,
			OptionNames:      append([]string(nil), result.Observation.MountProfile.OptionNames...),
		},
	}
	if err := response.Validate(); err != nil {
		return v1.ContainerFilesystemUsageResponse{}, v1.WrapError(v1.CodeInternal, "filesystem_usage", "engine returned invalid path-free filesystem usage", false, err)
	}
	return response, nil
}

// ListContainers preserves the Coordinator's deterministic Container-ID order.
func (service *Service) ListContainers(ctx context.Context, requestContext v1.RequestContext, request v1.ListContainersRequest) (v1.ContainerListResponse, error) {
	if err := validateReadResourceCall(ctx, requestContext, "sandbox_id", request.SandboxID); err != nil {
		return v1.ContainerListResponse{}, err
	}
	if _, err := service.queries.GetSandbox(ctx, domain.SandboxID(request.SandboxID)); err != nil {
		return v1.ContainerListResponse{}, MapError(err)
	}
	pairs, err := service.queries.ListContainers(ctx, domain.SandboxID(request.SandboxID))
	if err != nil {
		return v1.ContainerListResponse{}, MapError(err)
	}
	projected := make([]v1.Container, len(pairs))
	for index, pair := range pairs {
		projected[index], err = projectContainer(pair)
		if err != nil {
			return v1.ContainerListResponse{}, MapError(err)
		}
	}
	return v1.ContainerListResponse{Containers: projected}, nil
}

// ImportImage validates the public configured-layout request, delegates the
// durable acquisition workflow, and exposes no source or content-store paths.
func (service *Service) ImportImage(ctx context.Context, requestContext v1.RequestContext, request v1.ImportImageRequest) (v1.ImageResponse, error) {
	if err := validateMutationCall(ctx, requestContext); err != nil {
		return v1.ImageResponse{}, err
	}
	if err := request.Validate(); err != nil {
		return v1.ImageResponse{}, err
	}
	images, err := service.imageBackend()
	if err != nil {
		return v1.ImageResponse{}, err
	}
	result, err := images.Import(ctx, imageapi.ImportRequest{
		OperationID:    operation.OperationID(requestContext.OperationID),
		LayoutID:       imageapi.LayoutID(request.LayoutID),
		ExpectedDigest: request.ManifestDigest,
		Reference:      request.Reference,
	})
	if err != nil {
		return v1.ImageResponse{}, MapError(err)
	}
	if result.Operation.ID != operation.OperationID(requestContext.OperationID) {
		return v1.ImageResponse{}, v1.NewError(v1.CodeInternal, "operation_id", "image mutation returned a different operation")
	}
	return projectImageResult(result)
}

// EnsureImage verifies one local immutable image without opening a mutation
// operation or changing a reference mapping.
func (service *Service) EnsureImage(ctx context.Context, requestContext v1.RequestContext, request v1.EnsureImageRequest) (v1.ImageResponse, error) {
	if err := validateReadCall(ctx, requestContext); err != nil {
		return v1.ImageResponse{}, err
	}
	if err := v1.ValidateImageDigest("digest", request.Digest); err != nil {
		return v1.ImageResponse{}, err
	}
	images, err := service.imageBackend()
	if err != nil {
		return v1.ImageResponse{}, err
	}
	value, inventory, err := images.EnsureWithInventory(ctx, request.Digest)
	if err != nil {
		return v1.ImageResponse{}, MapError(err)
	}
	projected, err := projectImage(value)
	if err != nil {
		return v1.ImageResponse{}, MapError(err)
	}
	projectedInventory := projectImageInventory(inventory)
	response := v1.ImageResponse{Image: projected, Inventory: &projectedInventory}
	if err := response.Validate(); err != nil {
		return v1.ImageResponse{}, v1.WrapError(v1.CodeInternal, "image_inventory", "verified Image produced an invalid public inventory", false, err)
	}
	return response, nil
}

// GetImage reads one available image by exactly one digest or reference and
// performs no acquisition or completeness repair.
func (service *Service) GetImage(ctx context.Context, requestContext v1.RequestContext, request v1.GetImageRequest) (v1.ImageResponse, error) {
	if err := validateReadCall(ctx, requestContext); err != nil {
		return v1.ImageResponse{}, err
	}
	selector, err := imageSelector(request.Digest, request.Reference)
	if err != nil {
		return v1.ImageResponse{}, err
	}
	images, err := service.imageBackend()
	if err != nil {
		return v1.ImageResponse{}, err
	}
	value, err := images.Get(ctx, selector)
	if err != nil {
		return v1.ImageResponse{}, MapError(err)
	}
	projected, err := projectImage(value)
	if err != nil {
		return v1.ImageResponse{}, MapError(err)
	}
	return v1.ImageResponse{Image: projected}, nil
}

// ListImages projects one deterministic digest page and derives the exclusive
// continuation key from the final returned immutable digest.
func (service *Service) ListImages(ctx context.Context, requestContext v1.RequestContext, request v1.ListImagesRequest) (v1.ImageListResponse, error) {
	if err := validateReadCall(ctx, requestContext); err != nil {
		return v1.ImageListResponse{}, err
	}
	if request.AfterDigest != "" {
		if err := v1.ValidateImageDigest("after_digest", request.AfterDigest); err != nil {
			return v1.ImageListResponse{}, err
		}
	}
	if err := validatePageLimit(request.Limit, maximumImageReadLimit); err != nil {
		return v1.ImageListResponse{}, err
	}
	images, err := service.imageBackend()
	if err != nil {
		return v1.ImageListResponse{}, err
	}
	values, hasMore, err := images.List(ctx, request.AfterDigest, request.Limit)
	if err != nil {
		return v1.ImageListResponse{}, MapError(err)
	}
	projected := make([]v1.Image, len(values))
	for index, value := range values {
		projected[index], err = projectImage(value)
		if err != nil {
			return v1.ImageListResponse{}, MapError(err)
		}
		if (index == 0 && request.AfterDigest != "" && projected[index].Digest <= request.AfterDigest) ||
			(index > 0 && projected[index].Digest <= projected[index-1].Digest) {
			return v1.ImageListResponse{}, v1.NewError(v1.CodeInternal, "images", "image dependency returned unordered data")
		}
	}
	response := v1.ImageListResponse{Images: projected, HasMore: hasMore}
	if len(projected) > 0 {
		response.NextAfterDigest = projected[len(projected)-1].Digest
	}
	if err := response.Validate(); err != nil {
		return v1.ImageListResponse{}, v1.WrapError(v1.CodeInternal, "images", "image dependency returned an invalid page", false, err)
	}
	return response, nil
}

// RemoveImage removes one reference mapping or one unreferenced image record
// through an explicitly idempotent durable operation.
func (service *Service) RemoveImage(ctx context.Context, requestContext v1.RequestContext, request v1.RemoveImageRequest) (v1.OperationResponse, error) {
	if err := validateMutationCall(ctx, requestContext); err != nil {
		return v1.OperationResponse{}, err
	}
	selector, err := imageSelector(request.Digest, request.Reference)
	if err != nil {
		return v1.OperationResponse{}, err
	}
	images, err := service.imageBackend()
	if err != nil {
		return v1.OperationResponse{}, err
	}
	result, err := images.Remove(ctx, operation.OperationID(requestContext.OperationID), selector)
	if err != nil {
		return v1.OperationResponse{}, MapError(err)
	}
	if result.Operation.ID != operation.OperationID(requestContext.OperationID) {
		return v1.OperationResponse{}, v1.NewError(v1.CodeInternal, "operation_id", "image mutation returned a different operation")
	}
	projected, err := projectOperation(result.Operation)
	if err != nil {
		return v1.OperationResponse{}, MapError(err)
	}
	if projected.Type != string(operation.TypeDelete) {
		return v1.OperationResponse{}, v1.NewError(v1.CodeInternal, "image", "remove mutation returned a different operation")
	}
	if request.Digest != "" && (projected.Target.Kind != string(operation.TargetImage) || projected.Target.ID != request.Digest) {
		return v1.OperationResponse{}, v1.NewError(v1.CodeInternal, "image", "remove mutation returned a different digest")
	}
	if request.Reference != "" && projected.Target.Kind != string(operation.TargetImage) &&
		(projected.Target.Kind != string(operation.TargetImageReference) || projected.Target.ID != request.Reference) {
		return v1.OperationResponse{}, v1.NewError(v1.CodeInternal, "image", "remove mutation returned a different reference selector")
	}
	return v1.OperationResponse{Operation: projected}, nil
}

// imageBackend returns an explicit feature-availability error for services
// constructed through the legacy M3 lifecycle-only constructors.
func (service *Service) imageBackend() (imageBackend, error) {
	if service == nil || service.images == nil {
		return nil, v1.NewError(v1.CodeImageUnavailable, "images", "image service is not configured")
	}
	return service.images, nil
}

// imageSelector validates the mutually exclusive public selector before it
// crosses into the image coordinator.
func imageSelector(digest, reference string) (imageapi.Selector, error) {
	if (digest == "") == (reference == "") {
		return imageapi.Selector{}, v1.NewError(v1.CodeInvalidArgument, "image_selector", "requires exactly one digest or reference")
	}
	if digest != "" {
		if err := v1.ValidateImageDigest("digest", digest); err != nil {
			return imageapi.Selector{}, err
		}
	} else if err := v1.ValidateImageReference("reference", reference); err != nil {
		return imageapi.Selector{}, err
	}
	return imageapi.Selector{Digest: digest, Reference: reference}, nil
}

// GetOperation exposes stable progress fields while deliberately omitting the
// coordinator's internal replay encoding from the public raw response field.
func (service *Service) GetOperation(ctx context.Context, requestContext v1.RequestContext, request v1.GetOperationRequest) (v1.OperationResponse, error) {
	if err := validateReadCall(ctx, requestContext); err != nil {
		return v1.OperationResponse{}, err
	}
	if err := v1.ValidateOperationID(request.OperationID); err != nil {
		return v1.OperationResponse{}, err
	}
	value, err := service.queries.GetOperation(ctx, operation.OperationID(request.OperationID))
	if err != nil {
		return v1.OperationResponse{}, MapError(err)
	}
	projected, err := projectOperation(value)
	if err != nil {
		return v1.OperationResponse{}, MapError(err)
	}
	return v1.OperationResponse{Operation: projected}, nil
}

// Info returns the immutable daemon binary identity without consulting mutable lifecycle state.
func (service *Service) Info(ctx context.Context, requestContext v1.RequestContext, _ v1.GetInfoRequest) (v1.InfoResponse, error) {
	if err := validateReadCall(ctx, requestContext); err != nil {
		return v1.InfoResponse{}, err
	}
	return cloneInfoResponse(service.info), nil
}

// StorageInfo returns immutable path-free managed-storage provenance without consulting mutable lifecycle state.
func (service *Service) StorageInfo(ctx context.Context, requestContext v1.RequestContext, _ v1.GetStorageInfoRequest) (v1.StorageInfoResponse, error) {
	if err := validateReadCall(ctx, requestContext); err != nil {
		return v1.StorageInfoResponse{}, err
	}
	return cloneStorageInfoResponse(service.storageInfo), nil
}

// EventsAfter returns globally ordered public event facts and omits internal provider details.
func (service *Service) EventsAfter(ctx context.Context, requestContext v1.RequestContext, request v1.ListEventsRequest) ([]v1.Event, error) {
	if err := validateReadCall(ctx, requestContext); err != nil {
		return nil, err
	}
	if err := validatePageLimit(request.Limit, maximumEventReadLimit); err != nil {
		return nil, err
	}
	events, err := service.queries.ListEvents(ctx, state.EventSequence(request.AfterSequence), request.Limit)
	if err != nil {
		return nil, MapError(err)
	}
	projected := make([]v1.Event, len(events))
	for index, event := range events {
		projected[index], err = projectEvent(event)
		if err != nil {
			return nil, MapError(err)
		}
		if projected[index].Sequence <= request.AfterSequence || (index > 0 && projected[index].Sequence <= projected[index-1].Sequence) {
			return nil, v1.NewError(v1.CodeInternal, "events", "query dependency returned unordered event data")
		}
	}
	return projected, nil
}

// validateMutationCall rejects invalid correlation and an already-canceled direct call before side effects.
func validateMutationCall(ctx context.Context, requestContext v1.RequestContext) error {
	if err := validateContext(ctx); err != nil {
		return err
	}
	return requestContext.ValidateMutation()
}

// validateReadCall rejects invalid read correlation and an already-canceled direct call.
func validateReadCall(ctx context.Context, requestContext v1.RequestContext) error {
	if err := validateContext(ctx); err != nil {
		return err
	}
	return requestContext.ValidateRead()
}

// validateContext maps nil or canceled contexts before a dependency can dereference or mutate through them.
func validateContext(ctx context.Context) error {
	if ctx == nil {
		return v1.NewError(v1.CodeInternal, "context", "request context is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return MapError(err)
	}
	return nil
}

// validateMutationResourceCall combines mutation correlation with one path-safe resource identity.
func validateMutationResourceCall(ctx context.Context, requestContext v1.RequestContext, field, value string) error {
	if err := validateMutationCall(ctx, requestContext); err != nil {
		return err
	}
	return v1.ValidateResourceID(field, value)
}

// validateReadResourceCall combines read correlation with one path-safe resource identity.
func validateReadResourceCall(ctx context.Context, requestContext v1.RequestContext, field, value string) error {
	if err := validateReadCall(ctx, requestContext); err != nil {
		return err
	}
	return v1.ValidateResourceID(field, value)
}

// validatePageLimit bounds one dependency read including the transport layer's single has-more lookahead item.
func validatePageLimit(limit, maximum int) error {
	if limit <= 0 || limit > maximum {
		return v1.NewError(v1.CodeInvalidArgument, "limit", "is outside the supported bounded page size")
	}
	return nil
}

// validateProviderTerminationPolicy rejects signal names the M3 provider cannot deliver before lifecycle intent is persisted.
func validateProviderTerminationPolicy(field string, policy v1.TerminationPolicy, required bool) error {
	empty := policy.Signal == "" && policy.GracePeriodNanoseconds == 0 && policy.EscalationSignal == ""
	if empty && !required {
		return nil
	}
	if !provider.Signal(policy.Signal).Valid() {
		return v1.NewError(v1.CodeInvalidArgument, field+".signal", "is not supported by the M3 process provider")
	}
	if !provider.Signal(policy.EscalationSignal).Valid() {
		return v1.NewError(v1.CodeInvalidArgument, field+".escalation_signal", "is not supported by the M3 process provider")
	}
	return nil
}

// terminationPolicyToDomain preserves the complete explicit API policy as one domain duration and two signal names.
func terminationPolicyToDomain(policy v1.TerminationPolicy) domain.TerminationPolicy {
	return domain.TerminationPolicy{
		Signal:           policy.Signal,
		GracePeriod:      time.Duration(policy.GracePeriodNanoseconds),
		EscalationSignal: policy.EscalationSignal,
	}
}
