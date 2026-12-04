//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"mydocker/internal/isolation"
	"mydocker/internal/snapshot"
	"mydocker/internal/strictjson"
)

// cancelNewborn consumes only the known pre-finalization PID1. The actor must
// retain this same object and serialize its outer phase: this method does not
// release pins, mounts, quota or AppArmor policy. Its closed result proves only
// this original program's cancellation ACK, EOF, unique wait and owned FD Close.
// An uncertain attempt cannot be retried, even if the process later disappears.
func (child *storageActorChild) cancelNewborn(ctx context.Context) error {
	return child.cancelGated(ctx, nil)
}

// cancelGated retires an original child before finalization. A completed
// overlay stays on the frozen host pin while PID1 closes all of its FDs.
func (child *storageActorChild) cancelGated(ctx context.Context, overlay *snapshot.QuotaNamespaceCompletion) (resultErr error) {
	if child == nil {
		return errors.New("missing storage actor newborn owner")
	}
	child.mu.Lock()
	defer child.mu.Unlock()
	if child.closed {
		if (overlay == nil) != (child.gatedOverlay == nil) || overlay != nil && *overlay != *child.gatedOverlay {
			return errors.New("gated cleanup origin changed")
		}
		return child.uncertain
	}
	if (child.birth.ApplicationSpool != nil) != (child.applicationSpool != nil) {
		return errors.New("storage actor cancellation lacks the original application spool binding")
	}
	if child.cancelAttempted || child.finalized || child.uncertain != nil || child.ready.Action != "newborn" || child.sequence != 1 || child.process == nil || child.pidfd < 0 || child.closeFile == nil || child.releaseProcess == nil {
		return errors.New("storage actor newborn cancellation unavailable")
	}
	child.cancelAttempted = true
	defer func() {
		if resultErr != nil {
			child.uncertain = errors.Join(child.uncertain, resultErr)
		}
	}()
	action, reply := "cancel", "cancelled"
	var payload any
	if overlay != nil {
		value := *overlay
		child.gatedOverlay = &value
		payload = value
		action, reply = "cancel-mounted", "cancelled-mounted"
	}
	frame, err := child.exchangeLocked(ctx, action, reply, payload)
	if err != nil {
		return err
	}
	if err := storageActorReplyMatches(frame, child.binding, 1, reply, payload); err != nil {
		return err
	}
	child.cancelled = frame
	if err := child.reapNormal(ctx, func() error {
		if child.finalized || !child.cancelAttempted {
			return errors.New("storage actor newborn cancellation changed")
		}
		return child.verifyGatedCancellation()
	}); err != nil {
		return err
	}
	if child.applicationSpool != nil {
		return child.applicationSpool.removeAfterNewbornCancel(ctx, child)
	}
	return nil
}

// verifyGatedCancellation checks the private ACK for the exact pre-finalization
// branch chosen by the actor, including the mounted source when present.
func (child *storageActorChild) verifyGatedCancellation() error {
	if child.gatedOverlay != nil {
		return storageActorReplyMatches(child.cancelled, child.binding, 1, "cancelled-mounted", *child.gatedOverlay)
	}
	return storageActorReplyMatches(child.cancelled, child.binding, 1, "cancelled", nil)
}

// waitStorageActorExitReady waits on the clone-time pidfd under the child owner's
// lock. Readiness only orders the subsequent identity and waitid checks after
// exit. It cannot authorize resource removal or consume the original child.
func waitStorageActorExitReady(ctx context.Context, pidfd int) error {
	if pidfd < 0 {
		return errors.New("storage actor normal reap lost original pidfd")
	}
	fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		// Bound cancellation latency even if the original child never exits.
		n, err := unix.Poll(fds, 25)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if fds[0].Revents != unix.POLLIN {
			return fmt.Errorf("storage actor original pidfd has unexpected poll events %#x", fds[0].Revents)
		}
		return ctx.Err()
	}
	return ctx.Err()
}

// reapNormal closes the actual original pipes and requires exact EOF, a normal
// exit, and the holder's one consuming wait. Each protocol supplies its own
// predecessor check and retains its separate resource retirement authority.
func (child *storageActorChild) reapNormal(ctx context.Context, checkPredecessor func() error) (resultErr error) {
	if ctx == nil || ctx.Err() != nil || child.anchor == nil || child.input == nil || child.closeFile == nil || child.releaseProcess == nil || checkPredecessor == nil {
		return errors.New("actor normal reap lacks original")
	}
	input := child.input
	child.input = nil
	if err := child.closeFile(input); err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if child.output == nil || child.diagnostic == nil {
		return errors.New("storage actor cancellation lost original output")
	}
	if err := errors.Join(child.output.SetReadDeadline(deadline), child.diagnostic.SetReadDeadline(deadline)); err != nil {
		return err
	}
	// The original protocol must end exactly after its final ACK.
	var extra [1]byte
	n, readErr := child.output.Read(extra[:])
	child.outputEOF = n == 0 && errors.Is(readErr, io.EOF)
	if !child.outputEOF {
		return errors.Join(errors.New("storage actor cancellation output lacks exact EOF"), readErr)
	}
	raw, readErr := io.ReadAll(io.LimitReader(child.diagnostic, (64<<10)+1))
	child.diagnosticPrefix = append([]byte(nil), raw...)
	if len(raw) > 64<<10 {
		child.diagnosticPrefix = child.diagnosticPrefix[:64<<10]
		readErr = errors.Join(readErr, errors.New("storage actor diagnostic exceeds bound"))
	}
	child.diagnosticEOF = readErr == nil
	if len(raw) != 0 {
		readErr = errors.Join(readErr, errors.New("storage actor newborn wrote diagnostic bytes"))
	}
	if readErr != nil {
		child.diagnosticError = readErr.Error()
		return readErr
	}
	original := child.anchor.Identity()
	exitCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err := waitStorageActorExitReady(exitCtx, child.pidfd); err != nil {
		return err
	}
	terminal, ended, err := child.anchor.ObserveExit(exitCtx)
	if err != nil {
		return err
	}
	if !ended {
		return errors.New("storage actor original pidfd became readable without a waitable exit")
	}
	child.terminal = terminal
	if terminal.PID != original.PID || terminal.UID != 0 || terminal.Code != 1 || terminal.Status != 0 {
		return errors.New("storage actor newborn did not terminate normally")
	}
	if err := child.anchor.ReapAfter(exitCtx, func(identity isolation.CommandAnchorIdentity, exit isolation.CommandAnchorExit) error {
		if identity != original || exit != child.terminal || !child.outputEOF || !child.diagnosticEOF || child.diagnosticError != "" || len(child.diagnosticPrefix) != 0 || child.input != nil {
			return errors.New("storage actor original cancellation predecessor changed")
		}
		return checkPredecessor()
	}); err != nil {
		return err
	}
	if !child.anchor.Released() {
		return errors.New("storage actor original pidfd Close unconfirmed")
	}
	child.pidfd = -1
	for _, slot := range []**os.File{&child.output, &child.diagnostic} {
		file := *slot
		*slot = nil
		if file != nil {
			resultErr = errors.Join(resultErr, child.closeFile(file))
		}
	}
	if child.process != nil {
		process := child.process
		child.process = nil
		resultErr = errors.Join(resultErr, child.releaseProcess(process))
	}
	if resultErr != nil {
		return resultErr
	}
	child.closed = true
	return nil
}

// runNewbornCancellation handles the exact pre-finalization branch in the
// actual PID1 loop. It closes every inherited root-only original before ACK and
// returns only after closing both protocol endpoints; the mode dispatcher then
// exits PID1 normally. It never starts E, forks, or performs quota cleanup.
func (role *storageActorNewbornRuntime) runNewbornCancellation(ctx context.Context, frame storageActorFrame) (resultErr error) {
	if role == nil || ctx == nil || ctx.Err() != nil || role.sequence != 1 || role.reader == nil || role.writer == nil || role.closeFile == nil {
		return errors.New("storage actor newborn cancellation role unavailable")
	}
	var overlay *snapshot.QuotaNamespaceCompletion
	if frame.Action == "cancel-mounted" {
		var actual snapshot.QuotaNamespaceCompletion
		if err := strictjson.Decode(frame.Payload, &actual); err != nil {
			return err
		}
		if err := storageActorReplyMatches(frame, role.binding, role.sequence, "cancel-mounted", actual); err != nil {
			return err
		}
		overlay = &actual
	} else if err := storageActorReplyMatches(frame, role.binding, role.sequence, "cancel", nil); err != nil {
		return err
	}
	role.sequence++
	if role.bareTarget == nil {
		return errors.New("actor newborn lost original bare target")
	}
	actual, err := role.scratchOps.identity(role.bareTarget)
	if err != nil || actual != role.observation.Scratch.Target {
		return errors.Join(errors.New("actor newborn bare target changed"), err)
	}
	bare := role.bareTarget
	role.bareTarget = nil
	if err := role.closeFile(bare); err != nil {
		return err
	}
	if role.proc == nil {
		return errors.New("storage actor cancellation lost original proc owner")
	}
	if overlay == nil {
		if err := removeStorageActorScratch(ctx, role.observation.Namespaces["mnt"], role.observation.Scratch, role.scratchOps); err != nil {
			return err
		}
		if err := role.proc.remove(ctx); err != nil {
			return err
		}
	} else {
		if role.finalRuntime != nil || !validDigest(overlay.PreparedSHA256) || !validDigest(overlay.Checksum) {
			return errors.New("gated overlay completion unavailable")
		}
		raw, err := role.scratchOps.mounts()
		if err != nil {
			return err
		}
		if err := validateStorageActorBundleInventory(raw, role.observation.Scratch, *overlay); err != nil {
			return err
		}
		file, err := role.scratchOps.open(storageActorRootfsTarget)
		if err != nil {
			return err
		}
		id, err := role.scratchOps.identity(file)
		if err = errors.Join(err, role.closeFile(file)); err != nil || id != storageActorSnapshotIdentity(overlay.Mount.Identity) {
			return errors.Join(errors.New("gated overlay target changed"), err)
		}
		if err := role.proc.verifyInventory(ctx, string(raw)); err != nil {
			return err
		}
		if err := role.proc.closeOriginals(); err != nil {
			return err
		}
	}
	resultErr = errors.Join(resultErr, role.closeProjectionTrees())
	slots := []**os.File{&role.staticShim, &role.aaChild, &role.aaParent}
	if role.input.SchemaVersion == 4 || role.cgroup != nil {
		slots = append(slots, &role.cgroup)
	}
	if role.input.ApplicationSpool != nil || role.applicationSpool != nil {
		slots = append(slots, &role.applicationSpool)
	}
	for _, slot := range slots {
		file := *slot
		*slot = nil
		if file == nil {
			resultErr = errors.Join(resultErr, errors.New("storage actor inherited cancellation original missing"))
		} else {
			resultErr = errors.Join(resultErr, role.closeFile(file))
		}
	}
	if resultErr != nil {
		return resultErr
	}
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := role.writer.SetWriteDeadline(deadline); err != nil {
		return err
	}
	ack := storageActorFrame{SchemaVersion: 1, Binding: role.binding, Sequence: frame.Sequence, Action: "cancelled"}
	if overlay != nil {
		ack.Action = "cancelled-mounted"
		ack.Payload, err = json.Marshal(*overlay)
		if err != nil {
			return err
		}
	}
	if err := writeStorageActorFrame(role.writer, ack); err != nil {
		return err
	}
	for _, slot := range []**os.File{&role.writer, &role.reader} {
		file := *slot
		*slot = nil
		resultErr = errors.Join(resultErr, role.closeFile(file))
	}
	return resultErr
}
