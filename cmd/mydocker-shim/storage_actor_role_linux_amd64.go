//go:build linux && amd64

package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"

	"mydocker/internal/slim"
)

// runStorageActorCommand dispatches only the operator filesystem actor and
// the exact argv issued by that actor for the gated original PID1.
func runStorageActorCommand(args []string) error {
	if len(args) == 3 && args[0] == "storage-actor" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return slim.RunStorageActor(ctx, args[1], args[2])
	}
	if len(args) >= 3 && args[0] == "bootstrap-storage-init" && args[1] == "--birth-sha256" {
		if len(args) == 3 || len(args) == 4 && args[3] == "--joined" {
			return slim.RunStorageActorNewborn(context.Background(), args[2], len(args) == 4)
		}
	}
	return errors.New("invalid storage actor role arguments")
}
