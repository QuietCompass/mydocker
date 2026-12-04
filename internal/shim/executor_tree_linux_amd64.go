//go:build linux && amd64

package shim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
)

// ExecutorCommandTreeEvidence preserves the real frozen domain and original
// members separately from parent waits, output EOF and final object closure.
// It is never a durable authority or a closed-reference-domain assertion.
type ExecutorCommandTreeEvidence struct {
	Version            uint32                       `json:"version"`
	Profile            string                       `json:"profile"`
	Core               ExecutorTreeCoreEvidence     `json:"core_environment"`
	Group              ExecutorTreeGroupEvidence    `json:"group"`
	Members            []ExecutorTreeMemberEvidence `json:"members"`
	CancelRequested    bool                         `json:"cancel_requested"`
	GraceCompleted     bool                         `json:"grace_completed"`
	AdoptionParentPID  int                          `json:"adoption_parent_pid"`
	ExecutorTerminal   *isolation.CommandAnchorExit `json:"executor_terminal,omitempty"`
	GuardLost          bool                         `json:"guard_lost"`
	MembersDrained     bool                         `json:"members_drained"`
	ProcCloseAttempted bool                         `json:"proc_close_attempted"`
	ProcClosed         bool                         `json:"proc_closed"`
	Closed             bool                         `json:"closed"`
	Unknown            bool                         `json:"unknown"`
	Error              string                       `json:"error,omitempty"`
}

type executorCommandTree struct {
	command               *ExecutorSessionCommand
	group                 *executorTreeGroup
	proc                  *systemExecutorTreeProc
	inventory             *executorTreeInventory
	evidence              ExecutorCommandTreeEvidence
	finalAttempted        bool
	finalErr              error
	externalMembersWaited bool
}

// StartCommandTree runs the concrete fixed tree role using the same persistent
// E and original A/C admission path. It has no arbitrary command/public selector.
func (session *ExecutorSession) StartCommandTree(spec ExecutorCommandTreeSpec) (*ExecutorSessionCommand, error) {
	if spec.Version != 1 {
		return nil, errors.New("fixed tree caller refuses external command intent")
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return session.startCommand(ExecutorCommandSpec{IOMode: "pipe", Tree: &spec})
}

// prepareExecutorCommandTree acquires original proc and fresh root-only cgroup
// before any A/C fork. Partial owners remain visible and unknown on errors.
func prepareExecutorCommandTree(command *ExecutorSessionCommand) (tree *executorCommandTree, result error) {
	tree = &executorCommandTree{command: command, evidence: ExecutorCommandTreeEvidence{Version: 1, Profile: security.ExecutorECV2}}
	defer func() { tree.fail(result) }()
	if command.input.Spec.Tree == nil || command.session.anchor.payload.ExecutionProfile.Filters.Profile != security.ExecutorECV2 {
		return tree, errors.New("tree birth lacks actual v2 session intent")
	}
	if err := command.input.Spec.Tree.Validate(); err != nil {
		return tree, err
	}
	var err error
	tree.evidence.Core, err = captureExecutorTreeCore()
	if err != nil {
		return tree, err
	}
	tree.proc, err = openExecutorTreeProc(command.session)
	if tree.proc != nil {
		tree.proc.command = command
	}
	if err != nil {
		return tree, err
	}
	tree.group, err = createExecutorTreeGroup(systemExecutorTreeGroup{session: command.session}, int(command.session.anchor.cgroup.Fd()), command.session.anchor.payload.ResourceBinding.Cgroup, "command-"+command.key.Nonce)
	if err != nil {
		return tree, err
	}
	tree.inventory = &executorTreeInventory{ops: tree.proc, command: command, group: tree.group}
	return tree, nil
}

// fail preserves the earliest and subsequent actual errors without allowing an
// unknown tree to signal, reap or turn an empty domain into successful release.
func (tree *executorCommandTree) fail(err error) {
	if err == nil {
		return
	}
	tree.evidence.Unknown = true
	if tree.evidence.Error == "" {
		tree.evidence.Error = err.Error()
	} else {
		tree.evidence.Error = errors.Join(errors.New(tree.evidence.Error), err).Error()
	}
}

// placeStopped moves only the bound final-exec tracee, then changes its expected
// cgroup to the newly read-back original. E/A remain in the retained parent.
func (tree *executorCommandTree) placeStopped(original *executorSessionOriginal) error {
	if tree.evidence.Unknown || original != tree.command.child || !original.command || !original.evidence.Attached || original.evidence.Detached || !original.evidence.FinalExecObserved {
		return errors.New("command placement lacks original final-exec stop")
	}
	if err := tree.readCoreLimits(); err != nil {
		return err
	}
	return tree.group.placeStopped(original.pid, tree.command.guard.pid, tree.command.session.anchor.command.Process.Pid,
		func() error { return original.verify(true, true, false) },
		func() error {
			original.commandCgroup = tree.group.evidence.Path
			return original.verify(true, true, false)
		})
}

// treeContext bounds asynchronous freezer/drain work by both the existing
// session deadline and five seconds; no caller can supply an unbounded wait.
func (tree *executorCommandTree) treeContext() (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(5 * time.Second)
	if tree.command.session.deadline.Before(deadline) {
		deadline = tree.command.session.deadline
	}
	return context.WithDeadline(tree.command.session.ctx, deadline)
}

// DrainTree closes the command's fork race, retains each original pidfd, applies
// TERM then bounded grace/KILL to members only, and obtains actual A WNOWAIT and
// consuming waits for adopted descendants. C itself stays WNOWAIT until Finish.
// Natural completion still drains remaining background descendants. A loss is
// never upgraded to complete output or normal closure by this operation.
func (command *ExecutorSessionCommand) DrainTree(cancel bool) (result error) {
	session := command.session
	session.mu.Lock()
	defer session.mu.Unlock()
	tree := command.tree
	if tree == nil {
		return errors.New("command lacks a tree owner")
	}
	defer func() {
		if result != nil {
			tree.fail(result)
			command.evidence.Unknown = true
			command.evidence.Error = result.Error()
			session.fail(result)
		}
	}()
	if tree.evidence.Unknown || command.evidence.Unknown || session.evidence.Unknown {
		return errors.New("tree original owner unknown")
	}
	if tree.evidence.MembersDrained {
		return nil
	}
	if !cancel {
		reply, err := command.exchange(newExecutorSessionFrame(command.key, "observe"))
		if err != nil {
			return err
		}
		if err := command.acceptObservation(reply, false); err != nil {
			return err
		}
		if command.evidence.Exit.PID == 0 {
			return errors.New("natural tree drainage requires original C terminal")
		}
	}
	if err := tree.verifyCore(); err != nil {
		return err
	}
	tree.evidence.CancelRequested = cancel
	ctx, done := tree.treeContext()
	defer done()
	if command.key.External {
		if tree.externalMembersWaited {
			return nil
		}
		if err := drainExecutorTreeMembers(ctx, tree, &tree.evidence); err != nil {
			return err
		}
		tree.externalMembersWaited = true
		return nil
	}
	return drainExecutorTree(ctx, tree, &tree.evidence)
}

// memberStat binds terminal parent/group/start back to the still-held original
// pidfd. It accepts root adoption only in the separate guard-loss operation.
func (tree *executorCommandTree) memberStat(member *executorTreeMember, reaper int) (executorTreeProcessStat, error) {
	id := member.evidence.Identity
	pid, raw, err := tree.inventory.ops.bound(member.fd)
	member.evidence.PIDFDInfo = raw
	if err != nil || pid != id.PID {
		return executorTreeProcessStat{}, errors.Join(errors.New("tree member original no longer waitable"), err)
	}
	rawStat, err := tree.inventory.ops.read(id.PID, "stat")
	if err != nil {
		return executorTreeProcessStat{}, err
	}
	stat, err := parseExecutorTreeStat(rawStat)
	if err != nil || stat.PID != id.PID || stat.Start != id.Start || stat.Group != tree.command.guard.pid || stat.Session != tree.command.guard.pid {
		return stat, errors.Join(errors.New("tree member terminal identity differs"), err)
	}
	parent := reaper
	if stat.State == 'Z' && stat.Parent != parent {
		known := false
		for _, candidate := range tree.inventory.members {
			if candidate.evidence.Identity.PID == stat.Parent && !candidate.evidence.KernelReaped {
				known = true
			}
		}
		if !known {
			return stat, errors.New("terminal member has foreign reaper")
		}
	}
	if stat.State == 'Z' {
		member.evidence.TerminalStat = string(rawStat)
	}
	return stat, nil
}

// orderedMembers makes signal/wait/evidence ordering deterministic without
// conflating reused PIDs from distinct retained start identities.
func (tree *executorCommandTree) orderedMembers() []*executorTreeMember {
	keys := make([]string, 0, len(tree.inventory.members))
	for key := range tree.inventory.members {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]*executorTreeMember, 0, len(keys))
	for _, key := range keys {
		out = append(out, tree.inventory.members[key])
	}
	return out
}

// drainOriginalMembers requests only direct/adopted zombie waits from A. It
// excludes the main C because its existing one-shot stream-close contract owns it.
func (tree *executorCommandTree) drainOriginalMembers(ctx context.Context) error {
	command := tree.command
	for _, member := range tree.orderedMembers() {
		if member.evidence.Identity.PID == command.child.pid && member.evidence.Identity.Start == command.child.start {
			continue
		}
		if member.evidence.KernelReaped {
			if err := tree.inventory.closeMember(member); err != nil {
				return err
			}
			continue
		}
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			stat, err := tree.memberStat(member, command.guard.pid)
			if err != nil {
				return err
			}
			if stat.State == 'Z' && stat.Parent == command.guard.pid {
				break
			}
			if err := tree.group.ops.pause(ctx); err != nil {
				return err
			}
		}
		frame := newExecutorSessionFrame(command.key, "tree-observe")
		frame.TreeMember = &member.evidence.Identity
		reply, err := command.exchange(frame)
		member.evidence.ParentWaitFrame = retainExecutorSessionFrame(reply, command.key, "tree-terminal")
		if err != nil {
			return err
		}
		want := newExecutorSessionFrame(command.key, "tree-terminal")
		want.TreeMember = &member.evidence.Identity
		want.Exit = reply.Exit
		if reply.Exit == nil || !validExecutorSessionTerminal(*reply.Exit, member.evidence.Identity.PID, command.session.anchor.payload.ResourceBinding.Config.EffectiveSecurity.UID, true) {
			return errors.New("tree descendant terminal fields differ")
		}
		if err := executorSessionExact(reply, want); err != nil {
			return err
		}
		member.evidence.Exit = *reply.Exit
		if _, err := tree.memberStat(member, command.guard.pid); err != nil {
			return err
		}
		frame = newExecutorSessionFrame(command.key, "tree-reap")
		frame.TreeMember = &member.evidence.Identity
		frame.Exit = &member.evidence.Exit
		reply, err = command.exchange(frame)
		member.evidence.ParentReapFrame = retainExecutorSessionFrame(reply, command.key, "tree-reaped")
		if err != nil {
			return err
		}
		want = newExecutorSessionFrame(command.key, "tree-reaped")
		want.TreeMember = &member.evidence.Identity
		want.Exit = &member.evidence.Exit
		if err := executorSessionExact(reply, want); err != nil {
			return err
		}
		member.evidence.ReapedByOriginalParent = true
		if err := tree.inventory.closeMember(member); err != nil {
			return err
		}
	}
	return nil
}

// closeAfterCommand runs after existing C/A one-shot waits and all control/stdio
// closures. It closes the extra originals and normally removes the empty domain;
// neither step is a claim about references outside this command component.
func (tree *executorCommandTree) closeAfterCommand() (result error) {
	if tree.finalAttempted {
		return tree.finalErr
	}
	tree.finalAttempted = true
	defer func() { tree.finalErr = result; tree.fail(result) }()
	if tree.evidence.Unknown {
		return errors.New("tree closure owner unknown")
	}
	if !tree.evidence.MembersDrained || !tree.command.evidence.GuardClosed {
		return errors.New("tree lifetime is not drained")
	}
	for _, member := range tree.orderedMembers() {
		if err := tree.inventory.closeMember(member); err != nil {
			return err
		}
	}
	if err := tree.verifyCore(); err != nil {
		return err
	}
	if err := tree.group.removeEmpty(); err != nil {
		return err
	}
	if err := tree.group.close(); err != nil {
		return err
	}
	tree.evidence.ProcCloseAttempted = true
	file := tree.proc.root
	tree.proc.root = nil
	if err := file.Close(); err != nil {
		return err
	}
	tree.evidence.ProcClosed = true
	tree.evidence.Closed = true
	return nil
}

// snapshot returns detached actual evidence and does not expose original FDs.
func (tree *executorCommandTree) snapshot() ExecutorCommandTreeEvidence {
	value := tree.evidence
	if tree.group != nil {
		value.Group = tree.group.evidence
	}
	if tree.inventory != nil {
		value.GuardLost = tree.inventory.guardLost
		for _, member := range tree.orderedMembers() {
			value.Members = append(value.Members, member.evidence)
		}
		value.Unknown = value.Unknown || tree.inventory.unknown
	}
	raw, _ := json.Marshal(value)
	var result ExecutorCommandTreeEvidence
	_ = json.Unmarshal(raw, &result)
	return result
}

// adoptionParent follows the actual nested subreaper chain. E receives A's
// orphans while E lives; only original E terminal permits actual root adoption.
func (tree *executorCommandTree) adoptionParent(guardLost bool) (int, error) {
	command := tree.command
	session := command.session
	if !guardLost {
		return 0, command.guard.verify(false, false, false)
	}
	exit, terminal, err := session.anchor.anchor.ObserveExit(session.ctx)
	if err != nil {
		return 0, err
	}
	if !terminal {
		if err := command.guard.verify(false, false, true); err != nil {
			return 0, err
		}
		tree.evidence.AdoptionParentPID = session.anchor.command.Process.Pid
		return tree.evidence.AdoptionParentPID, nil
	}
	tree.evidence.ExecutorTerminal = &exit
	if err := command.guard.verifyPIDFD(true); err != nil {
		return 0, err
	}
	raw, err := tree.inventory.ops.read(command.guard.pid, "stat")
	if err != nil {
		return 0, err
	}
	stat, err := parseExecutorTreeStat(raw)
	if err != nil || stat.PID != command.guard.pid || stat.Start != command.guard.start || stat.Group != command.guard.pid || stat.Session != command.guard.pid || stat.Parent != 1 || stat.State != 'Z' {
		return 0, errors.Join(errors.New("root adoption lacks original A zombie under PID1"), err)
	}
	command.guard.evidence.TerminalStat = string(raw)
	tree.evidence.AdoptionParentPID = 1
	return 1, nil
}

// ReapAdoptedTree uses the actual next subreaper: original E while live, root
// PID1 only after original E terminal. Lost A output remains unknown even after
// individually proven parent waits, so this method never declares normal release.
func (command *ExecutorSessionCommand) ReapAdoptedTree() (result error) {
	session := command.session
	session.mu.Lock()
	defer session.mu.Unlock()
	tree := command.tree
	if tree == nil {
		return errors.New("no original tree for adoption")
	}
	defer func() { tree.fail(result); command.evidence.Unknown = true; session.fail(result) }()
	if tree.evidence.Unknown || session.evidence.Unknown {
		return errors.New("tree adoption owner already unknown")
	}
	adopter, err := tree.adoptionParent(true)
	if err != nil {
		return err
	}
	if adopter != 1 {
		request := newExecutorSessionFrame(session.key, "observe")
		request.Request = &command.request
		reply, err := session.exchangeE(request)
		command.evidence.GuardTerminalFrame = retainExecutorSessionFrame(reply, session.key, "terminal")
		if err != nil {
			return err
		}
		want := newExecutorSessionFrame(session.key, "terminal")
		want.Request = &command.request
		want.Exit = reply.Exit
		if reply.Exit == nil || !validExecutorSessionTerminal(*reply.Exit, command.guard.pid, session.anchor.payload.ResourceBinding.Config.EffectiveSecurity.UID, true) {
			return errors.New("E adoption lacks original A terminal")
		}
		if err := executorSessionExact(reply, want); err != nil {
			return err
		}
	}
	ctx, done := tree.treeContext()
	defer done()
	if err := tree.group.setFrozen(ctx, true); err != nil {
		return err
	}
	if err := tree.inventory.capture(); err != nil {
		return err
	}
	if !tree.inventory.guardLost || tree.evidence.AdoptionParentPID != adopter {
		return errors.New("adoption chain changed during capture")
	}
	if err := tree.inventory.signal(unix.SIGKILL); err != nil {
		return err
	}
	for _, member := range tree.orderedMembers() {
		if member.evidence.KernelReaped {
			if err := tree.inventory.closeMember(member); err != nil {
				return err
			}
			continue
		}
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			stat, err := tree.memberStat(member, adopter)
			if err != nil {
				return err
			}
			if stat.State == 'Z' && stat.Parent == adopter {
				break
			}
			if err := tree.group.ops.pause(ctx); err != nil {
				return err
			}
		}
		if adopter == 1 {
			if err := tree.reapRootAdoptedMember(member); err != nil {
				return err
			}
		} else {
			member.evidence.ExecutorAdopted = true
			frame := newExecutorSessionFrame(session.key, "tree-observe")
			frame.Request = &command.request
			frame.TreeMember = &member.evidence.Identity
			reply, err := session.exchangeE(frame)
			member.evidence.ParentWaitFrame = retainExecutorSessionFrame(reply, session.key, "tree-terminal")
			if err != nil {
				return err
			}
			want := newExecutorSessionFrame(session.key, "tree-terminal")
			want.Request = &command.request
			want.TreeMember = &member.evidence.Identity
			want.Exit = reply.Exit
			if reply.Exit == nil || !validExecutorSessionTerminal(*reply.Exit, member.evidence.Identity.PID, session.anchor.payload.ResourceBinding.Config.EffectiveSecurity.UID, true) {
				return errors.New("E adopted terminal differs")
			}
			if err := executorSessionExact(reply, want); err != nil {
				return err
			}
			member.evidence.Exit = *reply.Exit
			if _, err := tree.memberStat(member, adopter); err != nil {
				return err
			}
			frame = newExecutorSessionFrame(session.key, "tree-reap")
			frame.Request = &command.request
			frame.TreeMember = &member.evidence.Identity
			frame.Exit = &member.evidence.Exit
			reply, err = session.exchangeE(frame)
			member.evidence.ParentReapFrame = retainExecutorSessionFrame(reply, session.key, "tree-reaped")
			if err != nil {
				return err
			}
			want.Action = "tree-reaped"
			want.Exit = &member.evidence.Exit
			if err := executorSessionExact(reply, want); err != nil {
				return err
			}
			member.evidence.ReapedByOriginalParent = true
		}
		if err := tree.inventory.closeMember(member); err != nil {
			return err
		}
	}
	return fmt.Errorf("original A died: bound adopted processes reaped by %d but output/owner closure remains unknown", adopter)
}

// recordTreeCallerFailure preserves an error observed by the real caller between
// owner operations (for example after original E death but before adoption).
// It never signals, waits or closes; previously unknown errors and actual closed
// owners retain their original evidence instead of inventing a successful drain.
func (session *ExecutorSession) recordTreeCallerFailure(err error) {
	if session == nil || err == nil {
		return
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	for _, command := range session.commands {
		if command.evidence.GuardClosed {
			continue
		}
		if !command.evidence.Unknown {
			command.evidence.Unknown = true
			command.evidence.Error = err.Error()
		}
		if command.tree != nil && !command.tree.evidence.Closed && !command.tree.evidence.Unknown {
			command.tree.fail(err)
		}
	}
	if !session.evidence.Unknown {
		session.fail(err)
	}
}

// reapRootAdoptedMember consumes one retained pidfd after the member is a
// PID 1 child. WNOWAIT, parent revalidation and the consuming wait must agree.
func (tree *executorCommandTree) reapRootAdoptedMember(member *executorTreeMember) error {
	member.evidence.RootAdopted = true
	actual, err := fixedCommandWait(member.fd, false)
	if err != nil || !validExecutorSessionTerminal(actual, member.evidence.Identity.PID, tree.command.session.anchor.payload.ResourceBinding.Config.EffectiveSecurity.UID, true) {
		return errors.Join(errors.New("root adopted WNOWAIT differs"), err)
	}
	member.evidence.Exit = actual
	if _, err := tree.memberStat(member, 1); err != nil {
		return err
	}
	if parent, err := tree.adoptionParent(true); err != nil || parent != 1 {
		return errors.Join(errors.New("root adoption terminal authority changed"), err)
	}
	member.evidence.RootWaitAttempted = true
	reaped, err := fixedCommandWait(member.fd, true)
	if err != nil || reaped != actual {
		return errors.Join(errors.New("root adopted consuming wait differs"), err)
	}
	member.evidence.RootReaped = true
	return nil
}
