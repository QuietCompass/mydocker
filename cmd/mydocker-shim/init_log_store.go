package main

import (
	"fmt"

	"mydocker/internal/logstore"
	"mydocker/internal/shim"
)

// openInitLogStore selects the format solely from validated config authority.
// Open synchronizes the quota header before the caller may expose a rootfs or
// release gate; a partial bounded header is never retried as a legacy log.
func openInitLogStore(config shim.RuntimeConfig) (*logstore.Store, error) {
	binding, err := shim.RuntimeOutputQuotaBinding(config)
	if err != nil {
		return nil, err
	}
	var options []logstore.Option
	if binding != nil {
		options = append(options, logstore.WithOutputQuota(*binding))
	}
	logs, err := logstore.Open(config.LogPath, logstore.Identity{ContainerID: config.ContainerID, AttemptID: config.AttemptID}, options...)
	if err != nil {
		return nil, fmt.Errorf("open workload log: %w", err)
	}
	return logs, nil
}
