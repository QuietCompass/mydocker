//go:build linux && amd64

package shim

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
)

// ExecutorCommandTreeSpec explicitly binds the implemented internal tree role
// to the existing v2 family. Version 1 has no arbitrary executable/argv or PTY;
// nil in the old spec preserves its childless semantics and canonical bytes.
type ExecutorCommandTreeSpec struct {
	Version  uint32 `json:"version"`
	Profile  string `json:"profile"`
	Scenario string `json:"scenario"`
}

// Validate rejects legacy policy intent and unimplemented workload contracts.
func (spec ExecutorCommandTreeSpec) Validate() error {
	if spec.Version == 2 && spec.Profile == security.ExecutorECV2 && spec.Scenario == "workload" {
		return nil
	}
	if spec.Version != 1 || spec.Profile != security.ExecutorECV2 {
		return errors.New("command tree requires explicit version 1 and executor-ec-v2")
	}
	switch spec.Scenario {
	case "nested", "orphan", "stubborn":
		return nil
	}
	return errors.New("unknown fixed command tree scenario")
}

// validExecutorSessionTerminal keeps the old childless success predicates
// intact while retaining any real bounded terminal for an admitted tree.
func validExecutorSessionTerminal(exit isolation.CommandAnchorExit, pid int, uid uint32, tree bool) bool {
	if exit.PID != pid || exit.UID != uid {
		return false
	}
	if !tree {
		return exit.Code == 1 && exit.Status == 0 || exit.Code == 2 && exit.Status == int32(unix.SIGTERM)
	}
	return exit.Code == 1 && exit.Status >= 0 && exit.Status <= 255 || (exit.Code == 2 || exit.Code == 3) && exit.Status > 0 && exit.Status <= 64
}

// executorTreeParentWait journals a real direct/adopted child only after its
// original start/parent/group was checked. A failed consuming wait is never retried.
type executorTreeParentWait struct {
	identity  ExecutorTreeMemberIdentity
	exit      isolation.CommandAnchorExit
	attempted bool
	reaped    bool
	unknown   bool
}

// executorTreeParentWaitOps separates original-parent checks from destructive
// wait effects. Production never supplies a callback that asserts whole closure.
type executorTreeParentWaitOps interface {
	stat(int) (executorTreeProcessStat, error)
	wait(int, bool) (isolation.CommandAnchorExit, error)
}

// observeExecutorTreeParentWait refuses foreign children and checks the same
// original around WNOWAIT; a numeric PID cannot select an unrelated wait target.
func observeExecutorTreeParentWait(ops executorTreeParentWaitOps, identity ExecutorTreeMemberIdentity, parent, group, main int, uid uint32) (*executorTreeParentWait, error) {
	owner := &executorTreeParentWait{identity: identity}
	if identity.Version != 1 || identity.PID <= 1 || identity.PID == main || identity.PID == parent || identity.Start == 0 {
		return owner, errors.New("command descendant wait identity invalid")
	}
	before, err := ops.stat(identity.PID)
	if err != nil || before.PID != identity.PID || before.Parent != parent || before.Group != group || before.Session != group || before.Start != identity.Start || before.State != 'Z' {
		owner.unknown = true
		return owner, errors.Join(errors.New("command descendant is not this original guard's zombie"), err)
	}
	actual, err := ops.wait(identity.PID, false)
	if err != nil || !validExecutorSessionTerminal(actual, identity.PID, uid, true) {
		owner.unknown = true
		return owner, errors.Join(errors.New("command descendant WNOWAIT differs"), err)
	}
	after, err := ops.stat(identity.PID)
	if err != nil || after != before {
		owner.unknown = true
		return owner, errors.Join(errors.New("command descendant changed around WNOWAIT"), err)
	}
	owner.exit = actual
	return owner, nil
}

// reapExecutorTreeParentWait consumes the one final wait only for the original
// retained zombie and exact prior terminal; ambiguity permanently poisons it.
func reapExecutorTreeParentWait(ops executorTreeParentWaitOps, owner *executorTreeParentWait, parent, group int, expected isolation.CommandAnchorExit) (result error) {
	if owner == nil || owner.unknown || owner.attempted || owner.exit != expected || owner.exit.PID == 0 {
		return errors.New("command descendant final wait unavailable")
	}
	defer func() {
		if result != nil {
			owner.unknown = true
		}
	}()
	actual, err := ops.stat(owner.identity.PID)
	if err != nil || actual.PID != owner.identity.PID || actual.Start != owner.identity.Start || actual.Parent != parent || actual.Group != group || actual.Session != group || actual.State != 'Z' {
		return errors.Join(errors.New("command descendant changed before reap"), err)
	}
	owner.attempted = true
	exit, err := ops.wait(owner.identity.PID, true)
	if err != nil || exit != owner.exit {
		return errors.Join(errors.New("command descendant consuming wait differs"), err)
	}
	owner.reaped = true
	return nil
}

// controlTree extends only a sealed tree guard's original private pipe. The
// childless role cannot invoke these actions and root retains each target pidfd.
func (command *executorGuardCommand) controlTree(frame executorSessionFrame) (executorSessionFrame, error) {
	reply := newExecutorSessionFrame(command.key, "tree-terminal")
	if command.input.Spec.Tree == nil || command.owner.unknown || command.owner.stage != "running" && command.owner.stage != "terminal" || frame.TreeMember == nil {
		return reply, errors.New("guard has no admitted tree wait owner")
	}
	if err := command.input.Spec.Tree.Validate(); err != nil {
		return reply, err
	}
	want := newExecutorSessionFrame(command.key, frame.Action)
	want.TreeMember = frame.TreeMember
	if frame.Action == "tree-reap" {
		want.Exit = frame.Exit
	}
	if err := executorSessionExact(frame, want); err != nil {
		return reply, err
	}
	if command.treeWaits == nil {
		command.treeWaits = map[string]*executorTreeParentWait{}
	}
	key := executorTreeIdentityKey(*frame.TreeMember)
	owner := command.treeWaits[key]
	if frame.Action == "tree-observe" {
		if owner != nil {
			return reply, errors.New("descendant WNOWAIT already recorded")
		}
		if len(command.treeWaits) >= 64 {
			return reply, errors.New("guard descendant lifetime budget exceeded")
		}
		var err error
		owner, err = observeExecutorTreeParentWait(systemExecutorTreeParent{}, *frame.TreeMember, unix.Getpid(), unix.Getpid(), command.pid, uint32(os.Geteuid()))
		command.treeWaits[key] = owner
		if err != nil {
			return reply, err
		}
	} else {
		if frame.Exit == nil || owner == nil || owner.identity != *frame.TreeMember {
			return reply, errors.New("descendant reap lacks retained observation")
		}
		if err := reapExecutorTreeParentWait(systemExecutorTreeParent{}, owner, unix.Getpid(), unix.Getpid(), *frame.Exit); err != nil {
			return reply, err
		}
		reply.Action = "tree-reaped"
	}
	reply.TreeMember = &owner.identity
	reply.Exit = &owner.exit
	return reply, nil
}

// systemExecutorTreeParent uses A's existing E-profile proc-stat permission;
// it never opens pidfds or widens the fixed parent policy.
type systemExecutorTreeParent struct{}

// stat reads only the requested PID's bounded proc stat; ancestry checks in the
// actual parent precede every non-consuming or consuming wait operation.
func (systemExecutorTreeParent) stat(pid int) (executorTreeProcessStat, error) {
	raw, err := anchorKernelFile(fmt.Sprintf("/proc/%d/stat", pid), unix.PROC_SUPER_MAGIC, 8192)
	if err != nil {
		return executorTreeProcessStat{}, err
	}
	return parseExecutorTreeStat(raw)
}

// wait is available only behind an exact direct-child identity check. __WALL
// includes non-SIGCHLD clone descendants; WNOHANG never waits on a foreign owner.
func (systemExecutorTreeParent) wait(pid int, reap bool) (isolation.CommandAnchorExit, error) {
	var info fixedCommandSiginfo
	flags := unix.WEXITED | unix.WNOHANG | unix.WALL
	if !reap {
		flags |= unix.WNOWAIT
	}
	if err := unix.Waitid(unix.P_PID, pid, (*unix.Siginfo)(unsafe.Pointer(&info)), flags, nil); err != nil {
		return isolation.CommandAnchorExit{}, err
	}
	if info.Signo == 0 && info.Errno == 0 && info.Code == 0 && info.PID == 0 && info.UID == 0 && info.Status == 0 {
		return isolation.CommandAnchorExit{}, nil
	}
	if info.Signo != int32(unix.SIGCHLD) || info.Errno != 0 || info.PID != int32(pid) || info.Code < 1 || info.Code > 3 {
		return isolation.CommandAnchorExit{}, errors.New("invalid descendant SIGCHLD observation")
	}
	return isolation.CommandAnchorExit{PID: int(info.PID), UID: info.UID, Code: info.Code, Status: info.Status}, nil
}

// controlAdoptedTree is E's real subreaper path after original A death. It
// confirms A's retained WNOWAIT terminal before waiting an actual E child with
// A's unchanged SID/PGID. Root still holds the target's independent original.
func (guard *executorSessionGuard) controlAdoptedTree(key executorSessionKey, frame executorSessionFrame) (executorSessionFrame, error) {
	reply := newExecutorSessionFrame(key, "tree-terminal")
	reply.Request = &guard.request
	if guard.input.Spec.Tree == nil || guard.owner.unknown || guard.owner.stage != "terminal" || guard.exit.PID != guard.pid || frame.TreeMember == nil {
		return reply, errors.New("E adoption lacks original guard terminal")
	}
	actual, err := fixedCommandWait(guard.pidfd, false)
	if err != nil || actual != guard.exit {
		return reply, errors.Join(errors.New("original A terminal changed before E adoption"), err)
	}
	want := newExecutorSessionFrame(key, frame.Action)
	want.Request = &guard.request
	want.TreeMember = frame.TreeMember
	if frame.Action == "tree-reap" {
		want.Exit = frame.Exit
	}
	if err := executorSessionExact(frame, want); err != nil {
		return reply, err
	}
	if frame.TreeMember.PID == guard.pid || frame.TreeMember.PID == unix.Getpid() {
		return reply, errors.New("E cannot reap command owners through adopted protocol")
	}
	if guard.treeWaits == nil {
		guard.treeWaits = map[string]*executorTreeParentWait{}
	}
	identity := executorTreeIdentityKey(*frame.TreeMember)
	owner := guard.treeWaits[identity]
	if frame.Action == "tree-observe" {
		if owner != nil || len(guard.treeWaits) >= 64 {
			return reply, errors.New("E adopted identity already used or exceeds lifetime bound")
		}
		owner, err = observeExecutorTreeParentWait(systemExecutorTreeParent{}, *frame.TreeMember, unix.Getpid(), guard.pid, guard.pid, uint32(os.Geteuid()))
		guard.treeWaits[identity] = owner
		if err != nil {
			return reply, err
		}
	} else {
		if owner == nil || owner.identity != *frame.TreeMember || frame.Exit == nil {
			return reply, errors.New("E adopted reap has no original observation")
		}
		if err := reapExecutorTreeParentWait(systemExecutorTreeParent{}, owner, unix.Getpid(), guard.pid, *frame.Exit); err != nil {
			return reply, err
		}
		reply.Action = "tree-reaped"
	}
	reply.TreeMember = &owner.identity
	reply.Exit = &owner.exit
	return reply, nil
}
