//go:build !linux || !amd64

package main

import (
	"context"
	"errors"

	"mydocker/internal/engine"
)

// openProductionExecutor preserves ordinary node startup on platforms where
// the private Executor actor ABI and its kernel peer checks are unavailable.
func openProductionExecutor(_ context.Context, config daemonConfig) (engine.ExecutorActor, error) {
	if config.executorActorConfigPath != "" || config.executorActorConfigSHA256 != "" {
		return nil, errors.New("the configured Executor actor requires Linux amd64")
	}
	return nil, nil
}
