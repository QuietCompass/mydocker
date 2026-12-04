package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	v1 "mydocker/api/runtime/v1"
	clientapi "mydocker/pkg/client"
)

// m5OutputCleanupClient exposes only the public lifecycle methods needed to
// settle a partially successful log fixture before deleting its owned resource.
type m5OutputCleanupClient interface {
	GetContainer(context.Context, string) (v1.ContainerResponse, error)
	StartContainer(context.Context, string, string) (v1.ContainerResponse, error)
	KillContainer(context.Context, string, string, v1.TerminationPolicy) (v1.ContainerResponse, error)
	WaitContainer(context.Context, string, string, int) (v1.WaitContainerResponse, error)
	DeleteContainer(context.Context, string, string) (v1.OperationResponse, error)
}

// cleanupM5OutputContainer preserves failures while resuming the original Start
// of a starting Container. Cleanup owns a separate caller-supplied total budget;
// it is not an extension or success replacement for the already failed native
// assertion. Only a final created/stopped/deleting state permits deletion.
func cleanupM5OutputContainer(ctx context.Context, client m5OutputCleanupClient, containerID, attemptID, startOperation, killOperation, deleteOperation string, logf func(string, ...any), pause func(context.Context, time.Duration) error) error {
	response, err := client.GetContainer(ctx, containerID)
	if clientapi.CodeOf(err) == v1.CodeNotFound {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cleanup read Container: %w", err)
	}
	if err := validateM5OutputCleanupIdentity(response, containerID, attemptID); err != nil {
		return err
	}
	var failures error
	if response.Container.Status.Phase == "starting" {
		_, err := startM5ContainerWithPause(ctx, client.StartContainer, startOperation, containerID, logf, pause)
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("cleanup replay original Start: %w", err))
		}
		response, err = client.GetContainer(ctx, containerID)
		if err != nil {
			return errors.Join(failures, fmt.Errorf("cleanup read after Start: %w", err))
		}
		if err := validateM5OutputCleanupIdentity(response, containerID, attemptID); err != nil {
			return errors.Join(failures, err)
		}
	}
	if response.Container.Status.Phase == "running" || response.Container.Status.Phase == "stopping" {
		_, err := killM5Container(ctx, client.KillContainer, client.WaitContainer, killOperation, containerID, attemptID, v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}, logf)
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("cleanup Kill: %w", err))
		}
		response, err = client.GetContainer(ctx, containerID)
		if err != nil {
			return errors.Join(failures, fmt.Errorf("cleanup read after Kill: %w", err))
		}
		if err := validateM5OutputCleanupIdentity(response, containerID, attemptID); err != nil {
			return errors.Join(failures, err)
		}
	}
	switch response.Container.Status.Phase {
	case "created", "stopped", "deleting":
		if _, err := client.DeleteContainer(ctx, deleteOperation, containerID); err != nil {
			failures = errors.Join(failures, fmt.Errorf("cleanup DeleteContainer: %w", err))
		}
	default:
		failures = errors.Join(failures, fmt.Errorf("cleanup refuses Container in unresolved phase %q", response.Container.Status.Phase))
	}
	return failures
}

// validateM5OutputCleanupIdentity rejects public projection drift before another
// mutation can use a replacement Container or Attempt as cleanup authority.
func validateM5OutputCleanupIdentity(response v1.ContainerResponse, containerID, attemptID string) error {
	if response.Container.ID != containerID || response.Container.AttemptID != attemptID {
		return fmt.Errorf("cleanup Container/Attempt identity mismatch: got %q/%q, want %q/%q", response.Container.ID, response.Container.AttemptID, containerID, attemptID)
	}
	return nil
}
