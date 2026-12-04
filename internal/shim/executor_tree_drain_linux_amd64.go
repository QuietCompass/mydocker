//go:build linux && amd64

package shim

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"time"
)

// executorTreeDrainOps is the concrete full-lifecycle fault seam. Every method
// in the real implementation operates on retained root/A originals, not claims.
type executorTreeDrainOps interface {
	freeze(context.Context, bool) error
	captureOriginals() error
	signalOriginals(unix.Signal) error
	grace(context.Context) error
	drainMembers(context.Context) error
	observeDrain(context.Context) error
	empty() error
}

// drainExecutorTree keeps both freezer/capture rounds, signals, actual waits,
// stream EOF and final empty observation ordered. No failed phase is skipped,
// retried or collapsed into a successful terminal boolean.
func drainExecutorTree(ctx context.Context, ops executorTreeDrainOps, evidence *ExecutorCommandTreeEvidence) (result error) {
	if evidence.Unknown || evidence.MembersDrained {
		return errors.New("tree drainage phase unavailable")
	}
	defer func() {
		if result != nil {
			evidence.Unknown = true
			evidence.Error = result.Error()
		}
	}()
	if err := drainExecutorTreeMembers(ctx, ops, evidence); err != nil {
		return err
	}
	if err := ops.observeDrain(ctx); err != nil {
		return err
	}
	if err := ops.empty(); err != nil {
		return err
	}
	evidence.MembersDrained = true
	return nil
}

// drainExecutorTreeMembers closes the fork race and waits every retained
// descendant without consuming main C or pretending its streams reached EOF.
// External spool ACKs may progress after this bounded member-only phase.
func drainExecutorTreeMembers(ctx context.Context, ops executorTreeDrainOps, evidence *ExecutorCommandTreeEvidence) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ops.freeze(ctx, true); err != nil {
		return err
	}
	if err := ops.captureOriginals(); err != nil {
		return err
	}
	if err := ops.signalOriginals(unix.SIGTERM); err != nil {
		return err
	}
	if err := ops.freeze(ctx, false); err != nil {
		return err
	}
	if err := ops.grace(ctx); err != nil {
		return err
	}
	evidence.GraceCompleted = true
	if err := ops.freeze(ctx, true); err != nil {
		return err
	}
	if err := ops.captureOriginals(); err != nil {
		return err
	}
	if err := ops.signalOriginals(unix.SIGKILL); err != nil {
		return err
	}
	if err := ops.drainMembers(ctx); err != nil {
		return err
	}
	return nil
}

// freeze delegates to the actual retained cgroup and waits for frozen readback.
func (tree *executorCommandTree) freeze(ctx context.Context, value bool) error {
	return tree.group.setFrozen(ctx, value)
}

// captureOriginals binds every member and refuses guard loss in the normal
// path; abnormal adoption has its separately verified next-parent protocol.
func (tree *executorCommandTree) captureOriginals() error {
	if err := tree.inventory.capture(); err != nil {
		return err
	}
	if tree.inventory.guardLost {
		return errors.New("original guard died during normal tree drainage")
	}
	return nil
}

// signalOriginals uses only the frozen inventory's retained pidfds.
func (tree *executorCommandTree) signalOriginals(signal unix.Signal) error {
	return tree.inventory.signal(signal)
}

// grace provides a bounded compatibility interval; duration is not a measured
// latency requirement and cannot itself prove process/output completion.
func (tree *executorCommandTree) grace(ctx context.Context) error {
	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// drainMembers delegates each adopted descendant to its actual original A.
func (tree *executorCommandTree) drainMembers(ctx context.Context) error {
	return tree.drainOriginalMembers(ctx)
}

// observeDrain requires the main C's original WNOWAIT and two actual pipe EOFs
// only after all retained descendants have completed their respective waits.
func (tree *executorCommandTree) observeDrain(ctx context.Context) error {
	command := tree.command
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		reply, err := command.exchange(newExecutorSessionFrame(command.key, "observe"))
		if err != nil {
			return err
		}
		if err := command.acceptObservation(reply, false); err != nil {
			return err
		}
		if command.evidence.Exit.PID != 0 && command.evidence.Output.StdoutEOF && command.evidence.Output.StderrEOF {
			return nil
		}
		if err := tree.group.ops.pause(ctx); err != nil {
			return err
		}
	}
}

// empty adds actual final frozen membership evidence after separate waits and
// stream closure; it is never used as a substitute for these earlier effects.
func (tree *executorCommandTree) empty() error {
	members, _, err := tree.group.members()
	if err != nil || len(members) != 0 {
		return errors.Join(errors.New("drained command domain still contains live members"), err)
	}
	return nil
}
