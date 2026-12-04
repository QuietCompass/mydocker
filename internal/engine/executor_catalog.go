package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	executorpkg "mydocker/internal/executor"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// ValidateExecutorStartup checks the retained metadata graph against the current
// administrator catalog without reserving identities or inspecting host effects.
// Deleted Sandbox leases remain history and cannot be recycled or reapproved.
func ValidateExecutorStartup(ctx context.Context, store state.Store, catalog *executorpkg.Catalog) error {
	if ctx == nil || store == nil {
		return errors.New("Executor startup requires context and state")
	}
	return store.View(ctx, func(view state.Reader) error {
		leases, err := view.ListExecutorIdentityLeases()
		if err != nil {
			return err
		}
		if catalog == nil && len(leases) != 0 {
			return errors.New("Executor lease history requires the dedicated node catalog")
		}
		sandboxes, err := view.ListSandboxes()
		if err != nil {
			return err
		}
		for _, sandbox := range sandboxes {
			pairs, err := view.ListContainerAttempts(sandbox.Sandbox.ID)
			if err != nil {
				return err
			}
			for _, record := range pairs {
				pair := record.ContainerAttempt
				binding := record.ExecutorBinding
				if catalog == nil {
					if binding != nil || pair.Container.Spec.Process.Executor != nil {
						return errors.New("Executor pair requires the dedicated node catalog")
					}
					continue
				}
				if binding == nil {
					return errors.New("executor-dedicated-node-v1 rejects retained non-Executor Attempts")
				}
				if err := binding.ValidateFor(pair.Container.Spec.ImageDigest, pair.Container.Spec.Process); err != nil {
					return err
				}
				lease, err := view.GetExecutorIdentityLease(binding.IdentityLeaseID)
				if err != nil {
					return err
				}
				if err := lease.Validate(); err != nil {
					return err
				}
				if lease.UID != binding.UID || lease.GID != binding.GID || lease.SandboxOwner.Target != (operation.Target{Kind: operation.TargetSandbox, ID: string(sandbox.Sandbox.ID)}) || lease.SandboxOwner.Generation != sandbox.Sandbox.Status.Generation || len(sandbox.HostResources) == 0 {
					return errors.New("Executor pair differs from its original Sandbox lease")
				}
				for _, receipt := range sandbox.HostResources {
					if !receipt.Adopted || receipt.Owner != lease.SandboxOwner {
						return errors.New("Executor Sandbox incarnation differs from its permanent lease")
					}
				}
				expected, err := catalog.Resolve(pair.Container.Spec.ImageDigest, pair.Container.Spec.Process, lease.ID)
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(expected, *binding) {
					return errors.New("retained Executor binding differs from administrator approval")
				}
			}
		}
		return nil
	})
}

// ValidateExecutorRuntimeStartup prevents bound metadata from entering the old
// snapshot-first runtime on nodes that have no configured Executor actor.
func ValidateExecutorRuntimeStartup(ctx context.Context, store state.Store, catalog *executorpkg.Catalog) error {
	return ValidateExecutorActorStartup(ctx, store, catalog, nil)
}

// ValidateExecutorActorStartup permits retained actor admissions only with a
// complete runtime owner. Discovery still authenticates the same original actor
// and its entire retained graph before any resume, identity publication or write.
func ValidateExecutorActorStartup(ctx context.Context, store state.Store, catalog *executorpkg.Catalog, actor ExecutorActor) error {
	if err := ValidateExecutorStartup(ctx, store, catalog); err != nil {
		return err
	}
	return store.View(ctx, func(view state.Reader) error {
		sandboxes, err := view.ListSandboxes()
		if err != nil {
			return err
		}
		for _, sandbox := range sandboxes {
			pairs, err := view.ListContainerAttempts(sandbox.Sandbox.ID)
			if err != nil {
				return err
			}
			for _, pair := range pairs {
				if pair.ExecutorBinding != nil && actor == nil {
					return executorDispatcherUnavailable()
				}
			}
		}
		return nil
	})
}

// executorDispatcherUnavailable explains why valid admission metadata alone
// cannot authorize effects through the existing legacy acquisition pipeline.
func executorDispatcherUnavailable() error {
	return domain.NewError(domain.CodeFailedPrecondition, "process.executor", "the real Executor actor dispatcher is not installed; no create intent or host effect was performed")
}

// admitContainerRequest identifies transport replay before consulting mutable
// catalog approval. Fresh Executor requests compare the complete Process against
// verified image defaults and check the actor's static shim before reservation.
func (engine *Engine) admitContainerRequest(ctx context.Context, request lifecycle.ContainerCreateRequest) (lifecycle.ContainerCreateRequest, error) {
	if request.ExecutorBinding != nil {
		return request, domain.NewError(domain.CodeInvalidArgument, "executor_binding", "resolved binding is internal engine authority")
	}
	binding, err := request.Binding()
	if err != nil {
		return request, err
	}
	var old *state.OperationRecord
	err = engine.store.View(ctx, func(view state.Reader) error {
		record, err := view.GetOperation(request.OperationID)
		if errors.Is(err, state.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		old = &record
		return nil
	})
	if err != nil {
		return request, err
	}
	if old != nil {
		if _, err := operation.Resolve(&old.Operation, binding); err != nil {
			return request, err
		}
		request.ExecutorBinding = old.ExecutorBinding.Clone()
		if old.Operation.State.Terminal() {
			return request, nil
		}
		if request.ExecutorBinding != nil {
			return request, engine.requireExecutorRuntime(ctx, request)
		}
		if engine.executorCatalog != nil {
			return request, domain.NewError(domain.CodeFailedPrecondition, "process.executor", "dedicated node rejects an unbound active Attempt")
		}
		return request, nil
	}
	if request.Process.Executor == nil {
		if engine.executorCatalog != nil {
			return request, domain.NewError(domain.CodeFailedPrecondition, "process.executor", "executor-dedicated-node-v1 requires an explicit approved Executor")
		}
		return request, nil
	}
	resolved, err := engine.resolveFreshExecutor(ctx, request)
	if err != nil {
		return request, err
	}
	request.ExecutorBinding = resolved
	if err := engine.requireExecutorRuntime(ctx, request); err != nil {
		return request, err
	}
	return request, engine.providers.Executor.RequireExecutorStaticShim(ctx)
}

// resolveFreshExecutor performs read-only image and catalog admission. It does
// not allocate a lease; the lifecycle transaction remains its sole allocator.
func (engine *Engine) resolveFreshExecutor(ctx context.Context, request lifecycle.ContainerCreateRequest) (*domain.ExecutorBinding, error) {
	resolver, resolveErr := engine.executorImageResolver()
	if engine.executorCatalog == nil || resolveErr != nil {
		return nil, domain.NewError(domain.CodeFailedPrecondition, "process.executor", "requires a dedicated catalog and verified OCI filesystem provider")
	}
	if request.RootFS != "" || request.ImageDigest == "" || request.RootfsView == nil || request.RootfsView.Profile != "private-devpts-v1" {
		return nil, domain.NewError(domain.CodeInvalidArgument, "process.executor", "requires an immutable OCI image")
	}
	if err := request.Process.Validate(); err != nil {
		return nil, err
	}
	resolved, err := resolver.ResolveProcess(ctx, provider.ImageProcessRequest{ImageDigest: request.ImageDigest, Process: request.Process, RootfsView: request.RootfsView.Clone()})
	if err != nil {
		return nil, err
	}
	actual, err := json.Marshal(resolved)
	if err != nil {
		return nil, err
	}
	explicit, err := json.Marshal(request.Process)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(actual, explicit) {
		return nil, domain.NewError(domain.CodeFailedPrecondition, "process.executor", "verified image defaults change the explicit launch; administrator approval must include the final environment and its order")
	}
	var lease state.ExecutorIdentityLease
	err = engine.store.View(ctx, func(view state.Reader) error {
		sandbox, err := view.GetSandbox(request.SandboxID)
		if err != nil {
			return err
		}
		owner, err := state.ExecutorSandboxOwner(sandbox)
		if err != nil {
			return err
		}
		if request.Process.Security == nil {
			return errors.New("Executor requires restricted identity")
		}
		lease, err = state.NewExecutorIdentityLease(owner, request.Process.Security.UID, request.Process.Security.GID)
		return err
	})
	if err != nil {
		return nil, err
	}
	admitted, err := engine.executorCatalog.Resolve(request.ImageDigest, request.Process, lease.ID)
	if err != nil {
		return nil, fmt.Errorf("Executor catalog admission: %w", err)
	}
	return &admitted, nil
}

// ValidateExecutorRecovery runs before storage activation as well as ordinary
// engine discovery, so a retained bound pair cannot reach legacy recovery.
func (engine *Engine) ValidateExecutorRecovery(ctx context.Context) error {
	if engine == nil {
		return errors.New("Executor recovery requires engine")
	}
	return ValidateExecutorActorStartup(ctx, engine.store, engine.executorCatalog, engine.providers.Executor)
}

// executorImageResolver selects only real immutable image verification. The
// optional old provider can supply this read-only subset without granting its
// Snapshot or Bundle methods authority over an Executor Attempt.
func (engine *Engine) executorImageResolver() (provider.ImageResolver, error) {
	if engine.providers.Images != nil {
		return engine.providers.Images, nil
	}
	if resolver, ok := engine.providers.Filesystem.(provider.ImageResolver); ok {
		return resolver, nil
	}
	return nil, errors.New("Executor requires verified immutable image resolution")
}

// requireExecutorRuntime rejects an incomplete production path before Begin can
// reserve an identity or persist intent. Storage remains the original Sandbox
// authority; reconnect and transport retry never obtain a new catalog approval.
func (engine *Engine) requireExecutorRuntime(ctx context.Context, request lifecycle.ContainerCreateRequest) error {
	if engine.providers.Executor == nil {
		return executorDispatcherUnavailable()
	}
	if request.ExecutorBinding == nil || request.RootfsView == nil || request.RootfsView.Profile != "private-devpts-v1" {
		return errors.New("Executor runtime requires complete private-view admission")
	}
	if err := request.ExecutorBinding.ValidateFor(request.ImageDigest, request.Process); err != nil {
		return err
	}
	return engine.store.View(ctx, func(reader state.Reader) error {
		sandbox, err := reader.GetSandbox(request.SandboxID)
		if err != nil {
			return err
		}
		limits, err := domain.ResolveResourceLimits(sandbox.Sandbox.Spec.Resources)
		if err != nil {
			return err
		}
		if err := domain.ValidateWallTimeProcess(limits.WallTimeLimitMilliseconds, request.Process); err != nil {
			return err
		}
		if limits.Storage == nil {
			return domain.NewError(domain.CodeFailedPrecondition, "sandbox.resources.limits.storage", "Executor requires explicit Attempt upper/work disk and inode limits")
		}
		if limits.IO != nil {
			if _, ok := engine.providers.Executor.(provider.IOAdmission); !ok {
				return errors.New("Executor actor I/O admission is unavailable")
			}
			if _, ok := engine.providers.Executor.(provider.IOCgroupOwner); !ok {
				return errors.New("Executor actor I/O cgroup lifetime owner is unavailable")
			}
		}
		if request.Workspace != nil {
			if _, ok := engine.providers.Executor.(provider.WorkspaceAttachmentProvider); !ok {
				return errors.New("Executor actor Workspace attachment owner is unavailable")
			}
			if owner, ok := engine.providers.Executor.(interface{ RequireWorkspaceAttachment(context.Context) error }); ok {
				if err := owner.RequireWorkspaceAttachment(ctx); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
