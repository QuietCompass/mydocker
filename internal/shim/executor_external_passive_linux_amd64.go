//go:build linux && amd64

package shim

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// ExecutorPassiveOutputEvidence separates real read-end closure from output
// delivery. A's lost userspace buffers remain a gap even after actual kernel EOF.
type ExecutorPassiveOutputEvidence struct {
	Offer          []executorSessionHandle `json:"offer"`
	Copied         int                     `json:"copied"`
	Bound          bool                    `json:"bound"`
	Takeover       bool                    `json:"takeover"`
	OutputGap      bool                    `json:"output_gap"`
	ReadCalls      int                     `json:"read_calls"`
	StdoutBytes    uint64                  `json:"stdout_bytes"`
	StderrBytes    uint64                  `json:"stderr_bytes"`
	StdoutPrefix   []byte                  `json:"stdout_prefix"`
	StderrPrefix   []byte                  `json:"stderr_prefix"`
	StdoutEOF      bool                    `json:"stdout_eof"`
	StderrEOF      bool                    `json:"stderr_eof"`
	CloseAttempted bool                    `json:"close_attempted"`
	ClosedCount    int                     `json:"closed_count"`
	Closed         bool                    `json:"closed"`
	Unknown        bool                    `json:"unknown"`
	Error          string                  `json:"error,omitempty"`
}

// executorPassiveOutput retains no stdin writer. Read ends stay dormant while A
// owns IO; only its verified death and a frozen, drained original tree allow reads.
type executorPassiveOutput struct {
	ops      executorPassiveOps
	mode     string
	files    []int
	closes   []executorCloseOnce
	adopted  *ExecutorSessionCommand
	evidence ExecutorPassiveOutputEvidence
	err      error
}

// executorPassiveOps isolates syscall faults; real copies always bracket both
// bound A and still-gated C instead of accepting a numeric descriptor as authority.
type executorPassiveOps interface {
	verify() error
	copy(int) (int, error)
	describe(int, int) (CommandAnchorDescriptor, error)
	flags(int) (int, error)
	peer(int, CommandAnchorDescriptor) error
	read(int, []byte) (int, error)
	close(int) error
}

// passiveHandles offers only output readers before the initial C gate. A keeps
// these originals through root's ACK; it never exports the stdin write end.
func (streams *executorCommandIO) passiveHandles() ([]executorSessionHandle, error) {
	if !streams.streaming || streams.unknown {
		return nil, errors.New("passive output requires external streams")
	}
	files, purposes := []*os.File{streams.stdout, streams.stderr}, []string{"stdout-read", "stderr-read"}
	if streams.mode == "pty" {
		files, purposes = []*os.File{streams.terminal}, []string{"pty-master"}
	}
	var result []executorSessionHandle
	for i, file := range files {
		d, err := executorDescriptor(file, i+1)
		if err != nil {
			return nil, err
		}
		h := executorSessionHandle{Purpose: purposes[i], Descriptor: d}
		if h.FD, err = executorFileDescriptor(file); err != nil {
			return nil, err
		}
		result = append(result, h)
	}
	return result, nil
}

// retainExecutorPassiveOutput returns the partial owner even on copy failure;
// no failed binding silently loses a new kernel reference.
func retainExecutorPassiveOutput(command *ExecutorSessionCommand, offer executorSessionFrame) (*executorPassiveOutput, error) {
	owner := &executorPassiveOutput{ops: systemExecutorPassiveOps{command}, mode: command.input.Spec.IOMode}
	return owner, owner.retain(offer)
}

// retain rejects malformed complete shapes before the first getfd. Late errors
// retain successful copies, permanently refuse release, and never read bytes.
func (owner *executorPassiveOutput) retain(offer executorSessionFrame) (result error) {
	defer func() { owner.fail(result) }()
	if owner.ops == nil || owner.evidence.Bound || len(owner.files) != 0 || !offer.Key.External || offer.Action != "offer" || len(offer.Stdio) != 3 {
		return errors.New("passive output offer phase differs")
	}
	purposes := []string{"stdout-read", "stderr-read"}
	if owner.mode == "pty" {
		purposes = []string{"pty-master"}
	} else if owner.mode != "pipe" {
		return errors.New("passive mode differs")
	}
	if len(offer.Handles) != len(purposes) {
		return errors.New("passive output offer incomplete")
	}
	seen := map[int]bool{offer.FD: true}
	for i, h := range offer.Handles {
		if h.FD < 3 || seen[h.FD] || h.Purpose != purposes[i] || h.Descriptor.Number != i+1 {
			return errors.New("passive source slot differs")
		}
		seen[h.FD] = true
		if owner.mode == "pipe" && (h.Descriptor != offer.Stdio[i+1] || h.Descriptor.Mode&unix.S_IFMT != unix.S_IFIFO) {
			return errors.New("passive pipe does not join C stdio")
		}
		if owner.mode == "pty" && (h.Descriptor.Mode&unix.S_IFMT != unix.S_IFCHR || offer.Stdio[0].Mode&unix.S_IFMT != unix.S_IFCHR || !sameExecutorDescriptorObject(offer.Stdio[0], offer.Stdio[1]) || !sameExecutorDescriptorObject(offer.Stdio[0], offer.Stdio[2])) {
			return errors.New("passive PTY does not join C slave")
		}
	}
	owner.evidence.Offer = append([]executorSessionHandle(nil), offer.Handles...)
	for i, h := range offer.Handles {
		if err := owner.ops.verify(); err != nil {
			return err
		}
		fd, err := owner.ops.copy(h.FD)
		if err != nil {
			return err
		}
		owner.files = append(owner.files, fd)
		owner.closes = append(owner.closes, executorCloseOnce{})
		owner.evidence.Copied++
		actual, err := owner.ops.describe(fd, i+1)
		if err != nil || actual != h.Descriptor {
			return errors.Join(errors.New("passive copied object differs"), err)
		}
		flags, err := owner.ops.flags(fd)
		access := unix.O_RDONLY
		if owner.mode == "pty" {
			access = unix.O_RDWR
		}
		if err != nil || flags&unix.O_ACCMODE != access || flags&unix.O_NONBLOCK == 0 {
			return errors.Join(errors.New("passive output access/nonblocking differs"), err)
		}
		if owner.mode == "pty" {
			if err := owner.ops.peer(fd, offer.Stdio[0]); err != nil {
				return err
			}
		}
		if err := owner.ops.verify(); err != nil {
			return err
		}
	}
	owner.evidence.Bound = true
	return nil
}

// sameExecutorDescriptorObject ignores only a child's inherited slot number.
func sameExecutorDescriptorObject(a, b CommandAnchorDescriptor) bool {
	a.Number, b.Number = 0, 0
	return a == b
}

// fail preserves all errors and prevents an ambiguous effect becoming closure.
func (owner *executorPassiveOutput) fail(err error) {
	if err == nil {
		return
	}
	owner.err = errors.Join(owner.err, err)
	owner.evidence.Unknown = true
	owner.evidence.Error = owner.err.Error()
}

// closeNormal never reads. It requires the same completed C/A owner and actual
// output EOF before dropping passive references; an extra stdin writer is absent.
func (owner *executorPassiveOutput) closeNormal(command *ExecutorSessionCommand) error {
	if command == nil || command.passiveOutput != owner || !command.key.External || command.evidence.Unknown || !command.evidence.CommandClosed || !command.evidence.GuardClosed || !command.evidence.Output.StdoutEOF || !command.evidence.Output.StderrEOF || owner.evidence.Takeover || owner.evidence.ReadCalls != 0 {
		return errors.New("passive normal close lacks original terminal owner")
	}
	return owner.close()
}

// bindAdoption requires the original A zombie and every frozen member reaped.
// A retained PTY master changes last-master HUP, so only this whole-tree terminal
// proof, never HUP timing, permits interpreting its EIO as terminal EOF.
func (owner *executorPassiveOutput) bindAdoption(command *ExecutorSessionCommand) error {
	if owner.adopted != nil || command == nil || command.passiveOutput != owner || command.tree == nil || command.tree.inventory == nil || !command.tree.inventory.guardLost || !command.tree.group.frozen || command.tree.inventory.unknown || command.tree.evidence.Unknown {
		return errors.New("passive takeover lacks original frozen tree")
	}
	if parent, err := command.tree.adoptionParent(true); err != nil || parent != 1 {
		return errors.Join(errors.New("passive takeover requires PID1 adoption"), err)
	}
	for _, member := range command.tree.orderedMembers() {
		if !member.evidence.KernelReaped || !member.evidence.Closed || member.evidence.Unknown {
			return errors.New("passive takeover has unclosed members")
		}
	}
	owner.adopted = command
	return nil
}

// drainAfterReap consumes the streams only after the same guard/command
// originals joined by bindAdoption are proven reaped and their pidfds closed.
func (owner *executorPassiveOutput) drainAfterReap(ctx context.Context, command *ExecutorSessionCommand) error {
	if command == nil || owner.adopted != command || command.passiveOutput != owner || !command.guard.evidence.RootReaped || !command.guard.evidence.OriginalClosed || !command.child.evidence.RootReaped || !command.child.evidence.OriginalClosed {
		return errors.New("passive output still lacks confirmed original waits")
	}
	return owner.drain(ctx)
}

// drain uses bounded raw nonblocking reads only after takeover authority. Prefix
// truncation does not erase totals, lost A buffers, read errors or missing EOF.
func (owner *executorPassiveOutput) drain(ctx context.Context) (result error) {
	defer func() { owner.fail(result) }()
	if ctx == nil || owner.evidence.Unknown || !owner.evidence.Bound || owner.evidence.CloseAttempted || owner.evidence.Takeover {
		return errors.New("passive takeover phase differs")
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("passive takeover requires deadline")
	}
	owner.evidence.Takeover, owner.evidence.OutputGap = true, true
	if owner.mode == "pty" {
		owner.evidence.StderrEOF = true
	}
	for !owner.evidence.StdoutEOF || !owner.evidence.StderrEOF {
		if err := ctx.Err(); err != nil {
			return err
		}
		for i, fd := range owner.files {
			prefix, total, eof := &owner.evidence.StdoutPrefix, &owner.evidence.StdoutBytes, &owner.evidence.StdoutEOF
			if i == 1 {
				prefix, total, eof = &owner.evidence.StderrPrefix, &owner.evidence.StderrBytes, &owner.evidence.StderrEOF
			}
			if *eof {
				continue
			}
			flags, err := owner.ops.flags(fd)
			if err != nil || flags&unix.O_NONBLOCK == 0 {
				return errors.Join(errors.New("passive drain lost nonblocking"), err)
			}
			var buffer [4096]byte
			owner.evidence.ReadCalls++
			n, err := owner.ops.read(fd, buffer[:])
			if n < 0 || n > len(buffer) {
				return errors.New("passive drain count invalid")
			}
			if n > 0 {
				if ^uint64(0)-*total < uint64(n) {
					return errors.New("passive drain total overflow")
				}
				*total += uint64(n)
				keep := executorSessionOutputLimit - len(*prefix)
				if keep > n {
					keep = n
				}
				*prefix = append(*prefix, buffer[:keep]...)
			}
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			if owner.mode == "pty" && errors.Is(err, unix.EIO) {
				*eof = true
				continue
			}
			if err != nil {
				return err
			}
			if n == 0 {
				*eof = true
			}
		}
		if !owner.evidence.StdoutEOF || !owner.evidence.StderrEOF {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(descendantCleanupPollInterval):
			}
		}
	}
	return owner.close()
}

// close consumes each held FD once; late errors never permit a second close of
// a reused number or turn a partial owner into known closure.
func (owner *executorPassiveOutput) close() (result error) {
	if owner.evidence.CloseAttempted {
		return owner.err
	}
	if owner.evidence.Unknown || !owner.evidence.Bound {
		return errors.Join(errors.New("passive originals remain unknown"), owner.err)
	}
	owner.evidence.CloseAttempted = true
	for i := len(owner.files) - 1; i >= 0; i-- {
		fd := owner.files[i]
		err := owner.closes[i].close(func() error { return owner.ops.close(fd) })
		if err == nil {
			owner.evidence.ClosedCount++
		}
		result = errors.Join(result, err)
	}
	owner.fail(result)
	owner.evidence.Closed = result == nil
	return result
}

// systemExecutorPassiveOps copies exclusively from the retained A pidfd.
type systemExecutorPassiveOps struct{ command *ExecutorSessionCommand }

// verify brackets copies with the real gated child and its retained ancestry.
func (ops systemExecutorPassiveOps) verify() error {
	return ops.command.child.verify(false, false, false)
}

// copy obtains a CLOEXEC duplicate through the original parent's kernel handle.
func (ops systemExecutorPassiveOps) copy(fd int) (int, error) {
	return unix.PidfdGetfd(ops.command.guard.pidfd, fd, 0)
}

// describe reads the held object without a proc pathname reopen.
func (ops systemExecutorPassiveOps) describe(fd, number int) (CommandAnchorDescriptor, error) {
	var st unix.Stat_t
	err := unix.Fstat(fd, &st)
	return CommandAnchorDescriptor{Number: number, Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid}, err
}

// flags verifies duplicate CLOEXEC and returns unchanged shared access flags.
func (ops systemExecutorPassiveOps) flags(fd int) (int, error) {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		return 0, errors.Join(errors.New("passive copy lacks CLOEXEC"), err)
	}
	return unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
}

// peer joins the original master to C's real slave and private devpts, then
// closes the temporary peer once; any Close error refuses admission.
func (ops systemExecutorPassiveOps) peer(fd int, slave CommandAnchorDescriptor) (result error) {
	value, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCGPTPEER, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC)
	if errno != 0 {
		return errno
	}
	peer := int(value)
	defer func() { result = errors.Join(result, unix.Close(peer)) }()
	actual, err := ops.describe(peer, slave.Number)
	if err != nil || actual != slave {
		return errors.Join(errors.New("passive master peer differs"), err)
	}
	terminal := ops.command.session.terminal
	if terminal == nil {
		return errors.New("passive master lacks private devpts")
	}
	if err := terminal.verify(); err != nil {
		return err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(peer, &fs); err != nil {
		return err
	}
	if fs.Type != unix.DEVPTS_SUPER_MAGIC {
		return errors.New("passive peer not devpts")
	}
	if unix.Major(slave.Device) != terminal.evidence.Devpts.DeviceMajor || unix.Minor(slave.Device) != terminal.evidence.Devpts.DeviceMinor {
		return errors.New("passive peer private device differs")
	}
	return nil
}

// read preserves raw nonblocking semantics and is never used on normal closure.
func (ops systemExecutorPassiveOps) read(fd int, buffer []byte) (int, error) {
	n, err := unix.Read(fd, buffer)
	if n < 0 && err != nil {
		n = 0
	}
	return n, err
}

// close consumes only a descriptor returned by the original parent's getfd.
func (ops systemExecutorPassiveOps) close(fd int) error { return unix.Close(fd) }
