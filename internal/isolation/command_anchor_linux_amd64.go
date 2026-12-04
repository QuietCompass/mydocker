//go:build linux && amd64

package isolation

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// CommandAnchor exclusively owns one clone-time pidfd and the direct-child wait
// right. Callers must prohibit competing Wait/Wait4, SIGCHLD auto-reap and ptrace
// reapers for the entire lifetime. No numeric PID/PGID signal method is provided.
// This component does not launch a bootstrap, enforce an LSM, or authorize C exec.
type CommandAnchor struct {
	mu            sync.Mutex
	ops           commandAnchorOps
	fd            int
	identity      CommandAnchorIdentity
	exit          *CommandAnchorExit
	reapAttempted bool
	released      bool
	finalErr      error
}

// commandAnchorOps permits deterministic fault tests without real process syscalls.
type commandAnchorOps interface {
	ReadFile(string) ([]byte, error)
	Readlink(string) (string, error)
	ProcessID() int
	anchorExecutable(int) (FileInfo, error)
	anchorWait(int, bool) (CommandAnchorExit, error)
	Close(int) error
}

// AdoptCommandAnchor transfers the supplied clone-time pidfd only on success.
// The caller must retain the original exec.Cmd child without calling Wait, and
// supply the immutable executable's trusted stat identity. Capture requires a
// live, direct session/group leader; all failures leave descriptor/wait ownership
// with the caller. This is a Linux/amd64 reference primitive, not launch admission.
func AdoptCommandAnchor(ctx context.Context, pid, pidfd int, executable FileInfo) (*CommandAnchor, error) {
	return adoptCommandAnchor(ctx, systemCommandAnchorOps{}, pid, pidfd, executable)
}

// adoptCommandAnchor binds two identical live reads around a non-reaping child
// wait probe; a caller assertion alone cannot substitute for kernel child ownership.
func adoptCommandAnchor(ctx context.Context, ops commandAnchorOps, pid, pidfd int, executable FileInfo) (*CommandAnchor, error) {
	if err := validateContext(ctx); err != nil {
		return nil, err
	}
	if ops == nil || pid <= 1 || pidfd < 0 || !executable.IsRegular() || executable.Ino == 0 {
		return nil, fmt.Errorf("%w: incomplete command anchor birth intent", ErrUnsafeIdentity)
	}
	anchor := &CommandAnchor{ops: ops, fd: pidfd}
	identity, state, err := anchor.readIdentity(pid)
	if err != nil {
		return nil, err
	}
	if state == 'Z' || state == 'X' {
		return nil, fmt.Errorf("%w: anchor must be captured live", ErrUnsafeIdentity)
	}
	actual, err := ops.anchorExecutable(pid)
	if err != nil {
		return nil, err
	}
	if !actual.IsRegular() || actual.Dev != executable.Dev || actual.Ino != executable.Ino {
		return nil, fmt.Errorf("%w: anchor executable differs", ErrUnsafeIdentity)
	}
	identity.ExecutableDev, identity.ExecutableIno = actual.Dev, actual.Ino
	anchor.identity = identity
	observed, err := ops.anchorWait(pidfd, false)
	if err != nil {
		return nil, err
	}
	if observed != (CommandAnchorExit{}) {
		return nil, fmt.Errorf("%w: anchor exited before capture", ErrUnsafeIdentity)
	}
	state, err = anchor.verify(ctx)
	if err != nil {
		return nil, err
	}
	if state == 'Z' {
		return nil, fmt.Errorf("%w: anchor exited during capture", ErrUnsafeIdentity)
	}
	return anchor, nil
}

// Identity returns a copy of original evidence without granting reusable numeric
// process authority. It remains readable after release for evidence publication.
func (anchor *CommandAnchor) Identity() CommandAnchorIdentity {
	anchor.mu.Lock()
	defer anchor.mu.Unlock()
	return anchor.identity
}

// ObserveExit uses P_PIDFD with WNOHANG|WNOWAIT, leaving the original child
// unreaped. Repeated observations must agree; read errors never mean exit.
func (anchor *CommandAnchor) ObserveExit(ctx context.Context) (CommandAnchorExit, bool, error) {
	anchor.mu.Lock()
	defer anchor.mu.Unlock()
	if anchor.reapAttempted {
		return CommandAnchorExit{}, false, errors.Join(ErrClosed, anchor.finalErr)
	}
	if _, err := anchor.verify(ctx); err != nil {
		return CommandAnchorExit{}, false, err
	}
	value, err := anchor.ops.anchorWait(anchor.fd, false)
	if err != nil {
		return CommandAnchorExit{}, false, err
	}
	if _, err := anchor.verify(ctx); err != nil {
		return CommandAnchorExit{}, false, err
	}
	if value == (CommandAnchorExit{}) && anchor.exit == nil {
		return value, false, nil
	}
	if err := anchor.validateExit(value); err != nil {
		return CommandAnchorExit{}, false, err
	}
	anchor.exit = &value
	return value, true, nil
}

// ReapAfter serializes the final owner release after an observed exit and a
// caller-owned retirement check. The callback must itself prove every required
// descendant/reference prerequisite and must not reenter or reap this anchor;
// this component does not interpret nil as a tree-empty/closed-domain proof.
// Identity is rechecked after the callback. A destructive wait is attempted at
// most once; ambiguous results quarantine the retained pidfd. Linux close errors
// are remembered and never retried against a potentially reused descriptor.
func (anchor *CommandAnchor) ReapAfter(ctx context.Context, check func(CommandAnchorIdentity, CommandAnchorExit) error) error {
	anchor.mu.Lock()
	defer anchor.mu.Unlock()
	if anchor.reapAttempted {
		return anchor.finalErr
	}
	if check == nil || anchor.exit == nil {
		return errors.New("anchor requires an observed exit and an explicit retirement check")
	}
	if _, err := anchor.verify(ctx); err != nil {
		return err
	}
	if err := check(anchor.identity, *anchor.exit); err != nil {
		return err
	}
	if _, err := anchor.verify(ctx); err != nil {
		return err
	}
	anchor.reapAttempted = true
	value, err := anchor.ops.anchorWait(anchor.fd, true)
	if err == nil {
		err = anchor.validateExit(value)
	}
	if err != nil {
		anchor.finalErr = fmt.Errorf("anchor final reap is unknown; retain owner: %w", err)
		return anchor.finalErr
	}
	anchor.released = true
	anchor.finalErr = anchor.ops.Close(anchor.fd)
	anchor.fd = -1
	return anchor.finalErr
}

// Released reports successful exact-child reap plus successful descriptor close;
// it never reports descendant quiescence, native policy enforcement or recovery.
func (anchor *CommandAnchor) Released() bool {
	anchor.mu.Lock()
	defer anchor.mu.Unlock()
	return anchor.released && anchor.finalErr == nil
}

// validateExit accepts only the original child's terminal result and refuses
// signal stops, malformed codes/statuses, and mutation of an earlier observation.
func (anchor *CommandAnchor) validateExit(value CommandAnchorExit) error {
	valid := value.Code == 1 && value.Status >= 0 && value.Status <= 255 || (value.Code == 2 || value.Code == 3) && value.Status > 0 && value.Status <= 64
	if value.PID != anchor.identity.PID || !valid || anchor.exit != nil && value != *anchor.exit {
		return fmt.Errorf("%w: anchor wait result differs or is not terminal", ErrUnsafeIdentity)
	}
	return nil
}

// verify checks original parent, namespace, boot, start time and group/session
// identity before each action. A zombie remains verifiable without /proc/PID/exe;
// disappearance after a live stat requires another complete original-Z check.
func (anchor *CommandAnchor) verify(ctx context.Context) (byte, error) {
	if err := validateContext(ctx); err != nil {
		return 0, err
	}
	current, state, err := anchor.readIdentity(anchor.identity.PID)
	if err != nil {
		return 0, err
	}
	current.ExecutableDev, current.ExecutableIno = anchor.identity.ExecutableDev, anchor.identity.ExecutableIno
	if current != anchor.identity {
		return 0, fmt.Errorf("%w: original anchor identity changed", ErrUnsafeIdentity)
	}
	if state != 'Z' {
		actual, err := anchor.ops.anchorExecutable(current.PID)
		if err != nil {
			// A terminal task loses /proc/PID/exe between the live stat read
			// above and this lookup. Only ENOENT permits one bounded reread,
			// and it must prove the same retained pidfd/full original now Z.
			// An absent path by itself never authorizes a wait or a replacement.
			if err != unix.ENOENT {
				return 0, fmt.Errorf("anchor executable read after live stat: %w", err)
			}
			after, afterState, readErr := anchor.readIdentity(anchor.identity.PID)
			after.ExecutableDev, after.ExecutableIno = anchor.identity.ExecutableDev, anchor.identity.ExecutableIno
			if readErr != nil || afterState != 'Z' || after != anchor.identity {
				return 0, errors.Join(ErrUnsafeIdentity, fmt.Errorf("anchor executable vanished without exact original zombie: %w", err), readErr)
			}
			return afterState, validateContext(ctx)
		}
		if !actual.IsRegular() || actual.Dev != current.ExecutableDev || actual.Ino != current.ExecutableIno {
			return 0, ErrUnsafeIdentity
		}
	}
	return state, validateContext(ctx)
}

// readIdentity reads only caller procfs and the retained pidfd; it cannot open a
// replacement process. Parent lifetime and PID namespace constrain numeric fields.
func (anchor *CommandAnchor) readIdentity(pid int) (CommandAnchorIdentity, byte, error) {
	var value CommandAnchorIdentity
	fail := func(err error) (CommandAnchorIdentity, byte, error) {
		return value, 0, errors.Join(ErrUnsafeIdentity, err)
	}
	boot, err := anchor.ops.ReadFile(bootIDPath)
	if err != nil {
		return fail(err)
	}
	value.BootID = strings.TrimSpace(string(boot))
	if err := validateBootID(value.BootID); err != nil {
		return fail(err)
	}
	link, err := anchor.ops.Readlink("/proc/self/ns/pid")
	if err != nil {
		return fail(err)
	}
	kind, inode, err := parseNamespaceLink(link)
	if err != nil || kind != NamespacePID {
		return fail(errors.New("caller PID namespace is invalid"))
	}
	value.SchemaVersion, value.PIDNamespace = 1, inode
	value.ParentPID = anchor.ops.ProcessID()
	parent, err := anchor.ops.ReadFile(fmt.Sprintf("/proc/%d/stat", value.ParentPID))
	if err != nil {
		return fail(err)
	}
	p, err := parseCommandAnchorStat(parent)
	if err != nil || p.pid != value.ParentPID {
		return fail(errors.New("parent stat is invalid"))
	}
	value.ParentStart = p.start
	info, err := anchor.ops.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", anchor.fd))
	if err != nil {
		return fail(err)
	}
	bound, err := parsePIDFDInfo(info)
	if err != nil || bound != pid {
		return fail(errors.New("clone-time pidfd differs"))
	}
	stat, err := anchor.ops.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return fail(err)
	}
	s, err := parseCommandAnchorStat(stat)
	if err != nil || s.pid != pid || s.parent != value.ParentPID || s.pgid != pid || s.sid != pid || s.state == 'X' {
		return fail(errors.New("anchor is not the original direct session/group leader"))
	}
	value.PID, value.Start, value.PGID, value.SID = pid, s.start, s.pgid, s.sid
	return value, s.state, nil
}

// commandAnchorStat contains the numeric identity fields used for live and zombie checks.
type commandAnchorStat struct {
	pid, parent, pgid, sid int
	start                  uint64
	state                  byte
}

// parseCommandAnchorStat parses both caller and child observations, retaining
// zero parent/group/session IDs that are outside the caller's PID namespace.
// PID and start time remain positive; readIdentity separately requires the child
// to be the original direct session/group leader with PGID=SID=PID.
func parseCommandAnchorStat(data []byte) (commandAnchorStat, error) {
	var result commandAnchorStat
	text := strings.TrimSpace(string(data))
	open, close := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if open < 2 || close <= open {
		return result, errors.New("invalid anchor stat")
	}
	fields := strings.Fields(text[close+1:])
	if len(fields) < 20 || len(fields[0]) != 1 || !strings.ContainsRune("RSDTtZIXP", rune(fields[0][0])) {
		return result, errors.New("invalid anchor stat fields")
	}
	result.state = fields[0][0]
	for i, field := range []string{strings.TrimSpace(text[:open]), fields[1], fields[2], fields[3]} {
		n, err := strconv.Atoi(field)
		if err != nil || n < 0 || i == 0 && n == 0 {
			return result, errors.New("invalid anchor stat identity")
		}
		switch i {
		case 0:
			result.pid = n
		case 1:
			result.parent = n
		case 2:
			result.pgid = n
		case 3:
			result.sid = n
		}
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 {
		return result, errors.New("invalid anchor start time")
	}
	result.start = start
	return result, nil
}

// systemCommandAnchorOps supplies actual procfs and P_PIDFD wait operations.
type systemCommandAnchorOps struct{ systemOps }

// anchorExecutable checks the executed inode without trusting /proc/PID/exe text.
func (systemCommandAnchorOps) anchorExecutable(pid int) (FileInfo, error) {
	var stat unix.Stat_t
	err := unix.Stat(fmt.Sprintf("/proc/%d/exe", pid), &stat)
	return FileInfo{Mode: stat.Mode, Dev: uint64(stat.Dev), Ino: stat.Ino}, err
}

// commandAnchorSiginfo is Linux amd64's 128-byte SIGCHLD union layout, used only
// with waitid; this file's architecture constraint prevents silent ABI guessing.
type commandAnchorSiginfo struct {
	Signo, Errno, Code int32
	_                  int32
	PID                int32
	UID                uint32
	Status             int32
	_                  [100]byte
}

// anchorWait never blocks and uses the original pidfd even for the final reap.
// WNOWAIT is omitted only by the single final release attempt.
func (systemCommandAnchorOps) anchorWait(fd int, reap bool) (CommandAnchorExit, error) {
	var info commandAnchorSiginfo
	flags := unix.WEXITED | unix.WNOHANG
	if !reap {
		flags |= unix.WNOWAIT
	}
	err := unix.Waitid(unix.P_PIDFD, fd, (*unix.Siginfo)(unsafe.Pointer(&info)), flags, nil)
	if err != nil {
		return CommandAnchorExit{}, err
	}
	if info.Signo == 0 && info.Errno == 0 && info.Code == 0 && info.PID == 0 && info.UID == 0 && info.Status == 0 {
		return CommandAnchorExit{}, nil
	}
	if info.Signo != int32(unix.SIGCHLD) || info.Errno != 0 {
		return CommandAnchorExit{}, errors.New("invalid anchor SIGCHLD result")
	}
	return CommandAnchorExit{PID: int(info.PID), UID: info.UID, Code: info.Code, Status: info.Status}, nil
}
