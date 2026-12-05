//go:build linux && amd64

package executorabi

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const guardExecutable = "/run/mydocker-executor/bin/executor"

// Parent owns the external application's real guard children. All application
// RPCs share one ordered original pipe pair; nested birth/wait messages are
// handled here, never by HTTP handlers or by a root process pretending to be E.
// A transport or kernel ambiguity permanently refuses new work. The application
// must terminate on that error; no restart reconstructs these live originals.
type Parent struct {
	mu       sync.Mutex
	conn     *Conn
	binding  Binding
	scope    Scope
	sequence uint64
	guards   map[uint64]*parentGuard
	ops      parentOperations
	frozen   bool
	finished bool
	failure  error
}

type parentGuard struct {
	command       uint64
	nonce, digest string
	stage         string
	forkAttempted bool
	pid, pidfd    int
	start         uint64
	uid           uint32
	gate          *os.File
	controls      [3]*os.File
	files         map[*os.File]bool
	terminal      Terminal
	failure       error
}

// parentOperations is private so pure fault tests can observe consuming effects
// without exporting an authority callback to applications or runtime callers.
type parentOperations interface {
	birth(*parentGuard, Payload) (Offer, error)
	copied(*parentGuard) error
	bootstrap(*parentGuard) error
	verify(*parentGuard) error
	observe(*parentGuard, bool) (Terminal, error)
	closePIDFD(*parentGuard) error
}

type systemParentOperations struct{}

// Scope returns a value copy of root's original runtime scope. Applications
// cannot replace it through another request or mutate the retained hello.
func (parent *Parent) Scope() Scope { return parent.scope }

// ConnectParent consumes the already released external E control handshake.
// It borrows exactly stdin/stdout and neither reopens paths nor imports runtime
// configuration. Root's final exec verifier remains the authorization source.
func ConnectParent(input, output *os.File) (*Parent, error) {
	if input == nil || output == nil || os.Geteuid() == 0 || os.Getpid() <= 1 || syscall.Getpgrp() != os.Getpid() {
		return nil, errors.New("external Executor lacks its original nonroot session")
	}
	n, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, 39, 0, 0, 0, 0, 0)
	if errno != 0 || n != 1 {
		return nil, errors.New("external Executor lacks no-new-privileges")
	}
	seen := map[[2]uint64]bool{}
	for index, file := range []*os.File{input, output, os.Stderr} {
		number, err := parentFileNumber(file)
		if err != nil || number != index {
			return nil, errors.Join(errors.New("external Executor control slot differs"), err)
		}
		d, err := parentDescriptor(file, index)
		if err != nil {
			return nil, err
		}
		key := [2]uint64{d.Device, d.Inode}
		if d.Mode&syscall.S_IFMT != syscall.S_IFIFO || seen[key] {
			return nil, errors.New("external Executor control objects differ")
		}
		seen[key] = true
	}
	if n, err := output.Write([]byte{'A'}); err != nil || n != 1 {
		return nil, errors.Join(io.ErrShortWrite, err)
	}
	conn, err := NewConn(input, output)
	if err != nil {
		return nil, err
	}
	hello, err := conn.Receive()
	if err != nil {
		return nil, err
	}
	expected := NewFrame(hello.Binding, 1, 0, "hello")
	expected.Scope = hello.Scope
	if !reflect.DeepEqual(hello, expected) {
		return nil, errors.New("external Executor handshake differs")
	}
	if err = conn.Send(NewFrame(hello.Binding, 1, 0, "ready")); err != nil {
		return nil, err
	}
	return &Parent{conn: conn, binding: hello.Binding, scope: *hello.Scope, sequence: 2, guards: map[uint64]*parentGuard{}, ops: systemParentOperations{}}, nil
}

// Exchange serializes one application request with root's nested original
// parent operations. Replies cannot silently acknowledge another command or
// sequence. A PID1 failure names the rejected action and closes the exchange
// to further requests. Nested failures retain their validated binding for root.
// Output remains an acknowledged delta; applications own the spool.
func (parent *Parent) Exchange(command uint64, action string, intent *Command, data []byte, rows, columns uint16) (Frame, error) {
	parent.mu.Lock()
	defer parent.mu.Unlock()
	if parent.failure != nil {
		return Frame{}, parent.failure
	}
	if parent.finished {
		return Frame{}, errors.New("external Executor parent finished")
	}
	request := NewFrame(parent.binding, parent.sequence, command, action)
	request.Command = intent
	request.Data = append([]byte(nil), data...)
	request.Rows, request.Columns = rows, columns
	if intent != nil {
		copy := intent.Clone()
		request.Command = &copy
	}
	if !applicationAction(action) {
		return Frame{}, errors.New("application attempted a parent ownership action")
	}
	if (action == "start" && parent.frozen) || (action == "finish" && !parent.frozen) {
		return Frame{}, errors.New("external Executor admission phase differs")
	}
	if err := request.Validate(); err != nil {
		return Frame{}, err
	}
	if err := parent.conn.Send(request); err != nil {
		return Frame{}, parent.fail(err)
	}
	for {
		reply, err := parent.conn.Receive()
		if err != nil {
			return Frame{}, parent.fail(err)
		}
		if reply.Binding != parent.binding || reply.Sequence != request.Sequence || reply.CommandID != command {
			return Frame{}, parent.fail(errors.New("external Executor reply envelope differs"))
		}
		if reply.Action == "unknown" {
			err := fmt.Errorf("PID1 command %s: %s", action, reply.Error)
			return Frame{}, parent.fail(err)
		}
		if parentAction(reply.Action) {
			answer, err := parent.handle(reply)
			if err != nil {
				failure := NewFrame(parent.binding, request.Sequence, command, "unknown")
				if guard := parent.guards[command]; guard != nil && guard.nonce == reply.Nonce && guard.digest == reply.Digest {
					failure.Nonce, failure.Digest = guard.nonce, guard.digest
					failure.ForkAttempted = guard.forkAttempted
				}
				err = fmt.Errorf("external Executor parent %s: %w", reply.Action, err)
				failure.Error = boundedParentError(err)
				return Frame{}, parent.fail(errors.Join(err, parent.conn.Send(failure)))
			}
			if err := parent.conn.Send(answer); err != nil {
				return Frame{}, parent.fail(err)
			}
			continue
		}
		want := "ack"
		if action == "poll" {
			want = "output"
		}
		if action == "input" {
			want = "input-result"
		}
		if action == "resize" {
			want = "resize-result"
		}
		if action == "cancel" {
			want = "cancel-result"
		}
		if reply.Action != want || reply.Nonce != "" || reply.Digest != "" {
			return Frame{}, parent.fail(errors.New("external Executor application reply differs"))
		}
		if want == "ack" && !reflect.DeepEqual(reply, NewFrame(parent.binding, request.Sequence, command, want)) {
			return Frame{}, parent.fail(errors.New("external Executor ACK contains unexpected fields"))
		}
		if want == "input-result" && int(reply.Input.Written) > len(request.Data) {
			return Frame{}, parent.fail(errors.New("input readback exceeds submitted bytes"))
		}
		if want == "resize-result" && (reply.Rows != rows || reply.Columns != columns) {
			return Frame{}, parent.fail(errors.New("resize readback differs"))
		}
		if action == "freeze" {
			parent.frozen = true
		}
		if action == "finish" {
			for _, guard := range parent.guards {
				if guard.stage != "closed" || guard.failure != nil {
					return Frame{}, parent.fail(errors.New("external Executor still owns an unfinished guard"))
				}
			}
			parent.finished = true
		}
		parent.sequence++
		return reply, nil
	}
}

// applicationAction limits the public adapter to structured command/stream
// requests. Kernel wait and descriptor-copy authorization is root-only traffic.
func applicationAction(action string) bool {
	switch action {
	case "start", "input", "resize", "close-stdin", "cancel", "poll", "output-ack", "application-ready", "freeze", "finish":
		return true
	}
	return false
}

// parentAction identifies nested root requests, never application requests.
func parentAction(action string) bool {
	switch action {
	case "birth", "copy-ack", "bootstrap", "wait-handoff", "observe", "reap":
		return true
	}
	return false
}

// fail retains the first ambiguity without closing, reaping or guessing that a
// rejected request had no effect. Root separately owns its retained handles.
func (parent *Parent) fail(err error) error {
	if parent.failure == nil {
		parent.failure = err
	}
	return parent.failure
}

// handle advances one guard's original parent ownership at most once. A root
// frame is still validated against the retained nonce/digest and phase; a copied
// FD number by itself cannot grant a second wait or close.
func (parent *Parent) handle(request Frame) (reply Frame, result error) {
	reply = NewFrame(parent.binding, request.Sequence, request.CommandID, "ack")
	reply.Nonce, reply.Digest = request.Nonce, request.Digest
	if request.Validate() != nil || request.Binding != parent.binding || request.CommandID == 0 || request.Nonce == "" || request.Digest == "" {
		return reply, errors.New("nested guard request lacks complete binding")
	}
	guard := parent.guards[request.CommandID]
	if request.Action == "birth" {
		if parent.frozen || guard != nil {
			return reply, errors.New("guard birth cannot reuse a command")
		}
		for _, other := range parent.guards {
			if other.nonce == request.Nonce {
				return reply, errors.New("guard nonce cannot be reused")
			}
		}
		guard = &parentGuard{command: request.CommandID, nonce: request.Nonce, digest: request.Digest, pidfd: -1, files: map[*os.File]bool{}}
		parent.guards[request.CommandID] = guard
		defer func() {
			if result != nil {
				guard.failure = result
				guard.stage = "unknown"
			}
		}()
		offer, err := parent.ops.birth(guard, *request.Payload)
		if err != nil {
			return reply, err
		}
		guard.stage = "offered"
		reply.Action, reply.Offer = "offer", &offer
		return reply, nil
	}
	if guard == nil || guard.nonce != request.Nonce || guard.digest != request.Digest || guard.failure != nil {
		return reply, errors.New("nested guard original differs")
	}
	defer func() {
		if result != nil {
			guard.failure = result
			guard.stage = "unknown"
		}
	}()
	switch request.Action {
	case "copy-ack":
		if guard.stage != "offered" {
			return reply, errors.New("guard copy phase differs")
		}
		guard.stage = "copy-attempted"
		if err := parent.ops.copied(guard); err != nil {
			return reply, err
		}
		guard.stage = "copied"
	case "bootstrap":
		if guard.stage != "copied" {
			return reply, errors.New("guard bootstrap phase differs")
		}
		guard.stage = "bootstrap-attempted"
		if err := parent.ops.bootstrap(guard); err != nil {
			return reply, err
		}
		guard.stage = "bootstrap"
	case "wait-handoff":
		if guard.stage != "bootstrap" {
			return reply, errors.New("guard trace handoff phase differs")
		}
		if err := parent.ops.verify(guard); err != nil {
			return reply, err
		}
		guard.stage = "running"
	case "observe":
		if guard.stage != "running" && guard.stage != "terminal" {
			return reply, errors.New("guard wait ownership unavailable")
		}
		if guard.stage == "running" {
			actual, err := parent.ops.observe(guard, false)
			if err != nil {
				return reply, err
			}
			if actual.PID != 0 {
				if err := parentTerminal(actual, guard.pid, guard.uid); err != nil {
					return reply, err
				}
				guard.terminal = actual
				guard.stage = "terminal"
			}
		}
		reply.Action = "running"
		if guard.stage == "terminal" {
			reply.Action, reply.Terminal = "terminal", &guard.terminal
		}
	case "reap":
		if guard.stage != "terminal" || request.Terminal == nil || *request.Terminal != guard.terminal {
			return reply, errors.New("guard consuming wait lacks retained terminal")
		}
		guard.stage = "reap-attempted"
		actual, err := parent.ops.observe(guard, true)
		if err != nil || actual != guard.terminal {
			return reply, errors.Join(errors.New("guard consuming wait differs"), err)
		}
		guard.stage = "close-attempted"
		if err := parent.ops.closePIDFD(guard); err != nil {
			return reply, err
		}
		guard.stage = "closed"
		reply.Action, reply.Terminal = "closed", &guard.terminal
	default:
		return reply, errors.New("unsupported original-parent action")
	}
	return reply, nil
}

// parentTerminal accepts only a terminal observation for this parent's exact
// child/UID; no synthetic zero value can qualify a consuming wait.
func parentTerminal(value Terminal, pid int, uid uint32) error {
	if value.PID != pid || uid == 0 || value.UID != uid || !(value.Code == 1 && value.Status >= 0 && value.Status <= 255 || (value.Code == 2 || value.Code == 3) && value.Status > 0 && value.Status <= 64) {
		return errors.New("guard terminal original differs")
	}
	return nil
}

// birth seals root's unchanged opaque bytes, then forks the fixed trusted shim
// as E's real direct child. All offered originals survive until the copy ACK.
// An exec failure retains fork_attempted/Unknown rather than claiming cleanup.
func (systemParentOperations) birth(guard *parentGuard, payload Payload) (Offer, error) {
	var offer Offer
	if err := payload.Validate(); err != nil {
		return offer, err
	}
	config, err := parentSealedPayload(payload.Bytes)
	if config != nil {
		guard.files[config] = true
	}
	if err != nil {
		return offer, err
	}
	pipe := func() (*os.File, *os.File, error) {
		a, b, e := os.Pipe()
		if a != nil {
			guard.files[a] = true
		}
		if b != nil {
			guard.files[b] = true
		}
		return a, b, e
	}
	var child [3]*os.File
	child[0], guard.controls[0], err = pipe()
	if err != nil {
		return offer, err
	}
	guard.controls[1], child[1], err = pipe()
	if err != nil {
		return offer, err
	}
	guard.controls[2], child[2], err = pipe()
	if err != nil {
		return offer, err
	}
	gateRead, gateWrite, err := pipe()
	if err != nil {
		return offer, err
	}
	guard.gate = gateWrite
	for i, file := range child {
		d, e := parentDescriptor(file, i)
		if e != nil {
			return offer, e
		}
		offer.Stdio = append(offer.Stdio, d)
	}
	command := exec.Command(guardExecutable, "bootstrap-external-executor-guard", payload.SHA256)
	command.Env = []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=1", "GOTRACEBACK=none"}
	command.Stdin, command.Stdout, command.Stderr = child[0], child[1], child[2]
	command.ExtraFiles = []*os.File{config, gateRead}
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, PidFD: &guard.pidfd}
	guard.uid = uint32(os.Geteuid())
	guard.forkAttempted = true
	if err := command.Start(); err != nil {
		return offer, err
	}
	guard.pid = command.Process.Pid
	releaseErr := command.Process.Release()
	if guard.pid <= 1 || guard.pidfd < 3 {
		return offer, errors.Join(errors.New("guard birth lacks clone-time original"), releaseErr)
	}
	start, err := parentGuardStat(guard.pid, 0)
	if err != nil {
		return offer, errors.Join(fmt.Errorf("read original guard stat: %w", err), releaseErr)
	}
	guard.start = start
	if exited, err := parentGuardExitReady(guard); err != nil || exited {
		return offer, errors.Join(errors.New("new guard lacks a live clone pidfd"), err, releaseErr)
	}
	closeErr := errors.Join(releaseErr, parentCloseFile(guard, config), parentCloseFile(guard, gateRead))
	for _, file := range child {
		closeErr = errors.Join(closeErr, parentCloseFile(guard, file))
	}
	if closeErr != nil {
		return offer, closeErr
	}
	offer.PID, offer.PIDFD, offer.ForkAttempted = guard.pid, guard.pidfd, true
	for i, file := range guard.controls {
		d, err := parentDescriptor(file, i)
		if err != nil {
			return offer, err
		}
		fd, err := parentFileNumber(file)
		if err != nil {
			return offer, err
		}
		offer.Handles = append(offer.Handles, Handle{Purpose: []string{"control", "observations", "diagnostic"}[i], FD: fd, Descriptor: d})
	}
	return offer, offer.validate()
}

// copied closes only the three parent escrow copies after root's exact ACK.
func (systemParentOperations) copied(guard *parentGuard) (result error) {
	for _, file := range guard.controls {
		result = errors.Join(result, parentCloseFile(guard, file))
	}
	return result
}

// bootstrap releases one byte plus EOF on the original gate, consuming its
// owner slot even when the write or Close reports an error.
func (systemParentOperations) bootstrap(guard *parentGuard) error {
	n, err := guard.gate.Write([]byte{0xa5})
	if n != 1 {
		err = errors.Join(io.ErrShortWrite, err)
	}
	return errors.Join(err, parentCloseFile(guard, guard.gate))
}

// verify requires a still-live original at the bootstrap-to-wait handoff.
// A waitable guard cannot acknowledge a fresh release.
func (systemParentOperations) verify(guard *parentGuard) error {
	ready, err := parentGuardIdentity(guard)
	if err == nil && ready {
		return errors.New("original guard exited before wait handoff")
	}
	return err
}

// parentGuardIdentity brackets the original child's stat with nonconsuming
// probes of the parent's retained clone pidfd. Exit readiness can appear
// across the stat read but cannot recede before this parent consumes its wait.
func parentGuardIdentity(guard *parentGuard) (bool, error) {
	before, err := parentGuardExitReady(guard)
	if err != nil {
		return false, err
	}
	if _, err := parentGuardStat(guard.pid, guard.start); err != nil {
		return false, fmt.Errorf("read original guard stat: %w", err)
	}
	after, err := parentGuardExitReady(guard)
	if err == nil && before && !after {
		return false, errors.New("original guard lost exit readiness")
	}
	return after, err
}

// observe uses the parent-only original pidfd wait. Nonconsuming observations
// retain WNOWAIT; the caller marks consuming attempts before invoking it.
func (systemParentOperations) observe(guard *parentGuard, reap bool) (Terminal, error) {
	ready, err := parentGuardIdentity(guard)
	if err != nil {
		return Terminal{}, err
	}
	if reap && !ready {
		return Terminal{}, errors.New("original terminal guard lost exit readiness before reap")
	}
	var raw [128]byte
	flags := uintptr(4 | 1)
	if !reap {
		flags |= 0x01000000
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_WAITID, 3, uintptr(guard.pidfd), uintptr(unsafe.Pointer(&raw[0])), flags, 0, 0)
	if errno != 0 {
		return Terminal{}, errno
	}
	signal := *(*int32)(unsafe.Pointer(&raw[0]))
	code := *(*int32)(unsafe.Pointer(&raw[8]))
	pid := *(*int32)(unsafe.Pointer(&raw[16]))
	uid := *(*uint32)(unsafe.Pointer(&raw[20]))
	status := *(*int32)(unsafe.Pointer(&raw[24]))
	if pid == 0 {
		if ready || reap || raw != [128]byte{} {
			return Terminal{}, errors.New("guard wait omitted terminal")
		}
		_, err := parentGuardIdentity(guard)
		return Terminal{}, err
	}
	value := Terminal{int(pid), uid, code, status}
	if signal != int32(syscall.SIGCHLD) {
		return Terminal{}, errors.New("guard wait signal differs")
	}
	if err := parentTerminal(value, guard.pid, guard.uid); err != nil {
		return Terminal{}, err
	}
	if !reap {
		ready, err := parentGuardIdentity(guard)
		if err != nil || !ready {
			return Terminal{}, errors.Join(errors.New("observed terminal lacks original pidfd exit readiness"), err)
		}
	}
	return value, nil
}

// closePIDFD consumes exactly the retained slot after the one successful reap.
func (systemParentOperations) closePIDFD(guard *parentGuard) error {
	fd := guard.pidfd
	guard.pidfd = -1
	if fd < 3 {
		return errors.New("guard pidfd already consumed")
	}
	return syscall.Close(fd)
}

// parentCloseFile clears known ownership before Close and refuses unknown or
// previously consumed files, preventing a retry from touching a reused number.
func parentCloseFile(guard *parentGuard, file *os.File) error {
	if file == nil || !guard.files[file] {
		return errors.New("guard file is not owned")
	}
	delete(guard.files, file)
	return file.Close()
}

// parentFileNumber borrows a live descriptor through SyscallConn, preserving
// the os.File poller's flags and lifetime while the caller retains ownership.
func parentFileNumber(file *os.File) (int, error) {
	if file == nil {
		return -1, errors.New("missing original file")
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd := -1
	err = raw.Control(func(n uintptr) { fd = int(n) })
	return fd, err
}

// parentDescriptor samples only an owned original and does not change flags.
func parentDescriptor(file *os.File, number int) (Descriptor, error) {
	fd, err := parentFileNumber(file)
	if err != nil {
		return Descriptor{}, err
	}
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err != nil {
		return Descriptor{}, err
	}
	return Descriptor{number, uint64(st.Dev), st.Ino, st.Mode, st.Uid, st.Gid}, nil
}

// parentSealedPayload uses a fresh memfd and exact seals; E never interprets the
// root-owned canonical runtime bytes or accepts a path as a substitute.
func parentSealedPayload(raw []byte) (*os.File, error) {
	name := append([]byte("executor-birth-v1"), 0)
	fd, _, errno := syscall.Syscall(319, uintptr(unsafe.Pointer(&name[0])), 11, 0)
	if errno != 0 {
		return nil, errno
	}
	file := os.NewFile(fd, "executor-birth-v1")
	if err := syscall.Fchmod(int(fd), 0600); err != nil {
		return file, err
	}
	n, err := file.Write(raw)
	if err != nil || n != len(raw) {
		return file, errors.Join(io.ErrShortWrite, err)
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return file, err
	}
	if _, _, errno = syscall.Syscall(syscall.SYS_FCNTL, fd, 1033, 47); errno != 0 {
		return file, errno
	}
	seals, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, 1034, 0)
	if errno != 0 || seals != 47 {
		return file, errors.Join(errors.New("opaque birth seals differ"), errno)
	}
	return file, nil
}

// parentProcRead bounds trusted procfs observations and preserves Close errors.
func parentProcRead(path string) (raw []byte, result error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	var st syscall.Statfs_t
	fd, err := parentFileNumber(file)
	if err != nil {
		return nil, err
	}
	if err = syscall.Fstatfs(fd, &st); err != nil || uint64(st.Type) != 0x9fa0 {
		return nil, errors.Join(errors.New("guard observation is not procfs"), err)
	}
	raw, err = io.ReadAll(io.LimitReader(file, 8193))
	if err != nil || len(raw) == 0 || len(raw) > 8192 {
		return nil, errors.Join(errors.New("guard proc observation incomplete"), err)
	}
	return raw, nil
}

// parentGuardExitReady polls only the clone-time descriptor held continuously
// by this parent. POLLIN permits a subsequent identity-bound wait. Other events
// cannot distinguish a waitable direct child from a lost or consumed original.
func parentGuardExitReady(guard *parentGuard) (bool, error) {
	if guard.pidfd < 3 || int(int32(guard.pidfd)) != guard.pidfd || guard.pid <= 1 {
		return false, errors.New("guard clone pidfd missing")
	}
	// Linux/amd64 struct pollfd. executorabi only imports the standard library.
	const pollIn = 0x0001
	fd := struct {
		fd      int32
		events  int16
		revents int16
	}{fd: int32(guard.pidfd), events: pollIn}
	n, _, errno := syscall.Syscall(syscall.SYS_POLL, uintptr(unsafe.Pointer(&fd)), 1, 0)
	if errno != 0 {
		return false, os.NewSyscallError("poll original guard pidfd", errno)
	}
	if n == 0 && fd.revents == 0 {
		return false, nil
	}
	if n == 1 && fd.revents == pollIn {
		return true, nil
	}
	return false, fmt.Errorf("original guard pidfd poll returned count %d events %#x", n, fd.revents)
}

// parentGuardStat requires a direct original child in its own fixed SID/PGID;
// a later zombie remains identifiable without reopening /proc/PID/exe.
func parentGuardStat(pid int, want uint64) (uint64, error) {
	raw, err := parentProcRead(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	end := strings.LastIndex(string(raw), ") ")
	if end < 0 || !strings.HasPrefix(string(raw), strconv.Itoa(pid)+" (") {
		return 0, errors.New("guard stat header differs")
	}
	fields := strings.Fields(string(raw[end+2:]))
	if len(fields) < 20 || len(fields[0]) != 1 || !strings.Contains("RSDTtZXIPW", fields[0]) || fields[1] != strconv.Itoa(os.Getpid()) || fields[2] != strconv.Itoa(pid) || fields[3] != strconv.Itoa(pid) {
		return 0, errors.New("guard original parent/session differs")
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 || strconv.FormatUint(start, 10) != fields[19] || want != 0 && start != want {
		return 0, errors.New("guard original start differs")
	}
	return start, nil
}

// boundedParentError exposes bounded diagnostics without changing authority.
func boundedParentError(err error) string {
	value := fmt.Sprint(err)
	if len(value) > 2048 {
		value = value[:2048]
	}
	return strings.ToValidUTF8(value, "?")
}
