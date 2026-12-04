//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"time"
)

// RunStorageActorNewborn runs only on the locked PID1 bootstrap thread of the
// static shim. Its first stage reexecutes after the namespace join. Its joined
// stage retains the verified originals until an authenticated control frame.
func RunStorageActorNewborn(ctx context.Context, binding string, joined bool) error {
	role, err := runStorageActorNewbornStage(ctx, binding, joined)
	if err != nil {
		return err
	}
	return role.serveGated(ctx)
}

// serveGated removes the short birth-handshake deadline after readiness.
// Only a matching original cancellation or one complete Finalize frame may
// move this gated child. A malformed or lost exchange cannot authorize replay.
func (role *storageActorNewbornRuntime) serveGated(ctx context.Context) error {
	if role == nil || ctx == nil || ctx.Err() != nil || role.reader == nil || role.writer == nil || role.sequence != 1 {
		return errors.New("storage actor gated role unavailable")
	}
	if err := role.reader.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	frame, err := readStorageActorFrame(role.reader)
	if err != nil {
		return err
	}
	if frame.Action == "finalize" {
		return role.finalize(ctx, frame)
	}
	return role.runNewbornCancellation(ctx, frame)
}
