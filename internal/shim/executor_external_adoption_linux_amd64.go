//go:build linux && amd64

package shim

import (
	"context"
	"errors"

	"golang.org/x/sys/unix"
)

// adoptedGuardStat verifies A's retained pidfd/start/group and actual PID1
// adoption after E's terminal. It never acquires a new numeric-PID authority.
func (command *ExecutorSessionCommand) adoptedGuardStat(ctx context.Context) (executorTreeProcessStat, error) {
	if _, terminal, err := command.session.anchor.ObserveExit(ctx); err != nil || !terminal {
		return executorTreeProcessStat{}, errors.Join(errors.New("A adoption lacks E terminal"), err)
	}
	if err := command.guard.verifyPIDFD(true); err != nil {
		return executorTreeProcessStat{}, err
	}
	raw, err := command.tree.proc.read(command.guard.pid, "stat")
	if err != nil {
		return executorTreeProcessStat{}, err
	}
	stat, err := parseExecutorTreeStat(raw)
	if err != nil || stat.PID != command.guard.pid || stat.Start != command.guard.start || stat.Parent != 1 || stat.Group != command.guard.pid || stat.Session != command.guard.pid {
		return stat, errors.Join(errors.New("adopted A original differs"), err)
	}
	if stat.State == 'Z' {
		command.guard.evidence.TerminalStat = string(raw)
	}
	return stat, nil
}

// terminateAdoptedExternalTree freezes C's original domain, kills only original
// A and captured members, then obtains PID1's actual unique waits. Output loss
// remains distinct from passive EOF, object closure and cgroup removal.
func (command *ExecutorSessionCommand) terminateAdoptedExternalTree(ctx context.Context) (result error) {
	tree := command.tree
	defer func() {
		if result != nil {
			tree.fail(result)
		}
	}()
	if err := tree.group.setFrozen(ctx, true); err != nil {
		return err
	}
	if err := command.terminateAdoptedGuard(ctx); err != nil {
		return err
	}
	if err := command.reapAdoptedExternalMembers(ctx); err != nil {
		return err
	}
	if err := command.passiveOutput.bindAdoption(command); err != nil {
		return err
	}
	if err := command.closeAdoptedOriginal(command.child); err != nil {
		return err
	}
	command.evidence.CommandClosed = true
	if _, err := command.adoptedGuardStat(ctx); err != nil {
		return err
	}
	command.guard.evidence.RootWaitAttempted = true
	reaped, err := fixedCommandWait(command.guard.pidfd, true)
	if err != nil || reaped != *command.guard.evidence.RootExit {
		return errors.Join(errors.New("root A consuming wait differs"), err)
	}
	command.guard.evidence.RootReaped = true
	if err := command.closeAdoptedOriginal(command.guard); err != nil {
		return err
	}
	return nil
}

// closeAdoptedExternalOutput drains the original pipes after namespace ECHILD.
// Slow output and diagnostic consumers cannot extend measured execution time.
func (command *ExecutorSessionCommand) closeAdoptedExternalOutput(ctx context.Context) (result error) {
	defer func() { command.tree.fail(result) }()
	if err := command.passiveOutput.drainAfterReap(ctx, command); err != nil {
		return err
	}
	if err := command.closeAdoptedControls(ctx); err != nil {
		return err
	}
	command.tree.evidence.MembersDrained = true
	return command.tree.closeAfterCommand()
}

// closeAdoptedOriginal checks kernel reap on the already held copy and consumes
// it once without fabricating the E/A protocol acknowledgement lost on death.
func (command *ExecutorSessionCommand) closeAdoptedOriginal(original *executorSessionOriginal) error {
	if (original != command.child && original != command.guard) || original.evidence.OriginalCloseAttempted || !original.evidence.RootReaped {
		return errors.New("adopted original close unavailable")
	}
	pid, err := readFixedPIDFD(original.pidfd)
	if err != nil || pid != -1 {
		return errors.Join(errors.New("adopted original not kernel-reaped"), err)
	}
	return original.closeReapedFiles()
}

// terminateAdoptedGuard stops only the original A after E exits and keeps A
// waitable until C and all captured descendants have been reaped.
func (command *ExecutorSessionCommand) terminateAdoptedGuard(ctx context.Context) error {
	stat, err := command.adoptedGuardStat(ctx)
	if err != nil {
		return err
	}
	if stat.State != 'Z' {
		command.guard.evidence.RootKillAttempted = true
		if err := unix.PidfdSendSignal(command.guard.pidfd, unix.SIGKILL, nil, 0); err != nil {
			return err
		}
	}
	for stat.State != 'Z' {
		if err := command.tree.group.ops.pause(ctx); err != nil {
			return err
		}
		stat, err = command.adoptedGuardStat(ctx)
		if err != nil {
			return err
		}
	}
	guardExit, err := fixedCommandWait(command.guard.pidfd, false)
	uid := command.session.anchor.payload.ResourceBinding.Config.EffectiveSecurity.UID
	if err != nil || !validExecutorSessionTerminal(guardExit, command.guard.pid, uid, true) {
		return errors.Join(errors.New("root A WNOWAIT differs"), err)
	}
	command.guard.evidence.RootExit = &guardExit
	return nil
}

// reapAdoptedExternalMembers captures the frozen command group, waits each
// original, and records the kernel exit of C separately from its lost output.
func (command *ExecutorSessionCommand) reapAdoptedExternalMembers(ctx context.Context) error {
	tree := command.tree
	if err := tree.inventory.capture(); err != nil {
		return err
	}
	if !tree.inventory.guardLost || tree.evidence.AdoptionParentPID != 1 {
		return errors.New("external adoption changed")
	}
	if err := tree.inventory.signal(unix.SIGKILL); err != nil {
		return err
	}
	for _, member := range tree.orderedMembers() {
		if !member.evidence.KernelReaped {
			for {
				stat, err := tree.memberStat(member, 1)
				if err != nil {
					return err
				}
				if stat.State == 'Z' && stat.Parent == 1 {
					break
				}
				if err := tree.group.ops.pause(ctx); err != nil {
					return err
				}
			}
			if err := tree.reapRootAdoptedMember(member); err != nil {
				return err
			}
			if member.evidence.Identity.PID == command.child.pid && member.evidence.Identity.Start == command.child.start {
				command.child.evidence.RootWaitAttempted = true
				command.child.evidence.RootReaped = true
				command.child.evidence.RootExit = &member.evidence.Exit
				command.evidence.Exit = member.evidence.Exit
			}
		}
		if err := tree.inventory.closeMember(member); err != nil {
			return err
		}
	}
	return nil
}

// closeAdoptedControls joins the original A control readers to EOF and retains
// their bounded diagnostics before consuming each owned descriptor once.
func (command *ExecutorSessionCommand) closeAdoptedControls(ctx context.Context) error {
	if err := command.files.close(command.controls[0]); err != nil {
		return err
	}
	command.evidence.ControlCopiesClosed++
	for i := 1; i < 3; i++ {
		raw, err := drainExternalDeadPipe(ctx, command.controls[i])
		if i == 1 {
			command.evidence.LostControlPrefix = raw
		} else {
			command.evidence.Diagnostic = string(raw)
		}
		if err != nil {
			return err
		}
		if err := command.files.close(command.controls[i]); err != nil {
			return err
		}
		command.evidence.ControlCopiesClosed++
	}
	command.evidence.ControlEOFObserved = true
	command.evidence.DiagnosticEOFObserved = true
	command.evidence.GuardClosed = true
	return nil
}
