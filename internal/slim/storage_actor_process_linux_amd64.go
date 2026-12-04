//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/security"
	"mydocker/internal/shim"
	"mydocker/internal/snapshot"
)

// storageActorInherited retains borrowed constructor inputs. The filesystem
// actor keeps their underlying owners alive; the child factory passes only
// private CLOEXEC duplicates and never accepts descriptor numbers from JSON.
type storageActorInherited struct {
	Sandbox          [3]*os.File
	AAParent         *os.File
	AAChild          *os.File
	StaticShim       *os.File
	Cgroup           *os.File
	ApplicationSpool *os.File
}

// storageActorChild owns the actual clone pidfd, sole consuming wait and three
// original pipes. It has no restore constructor. A partial factory returns this
// same object with an error so the actor retains unknown capabilities instead
// of dropping os.File references or reconstructing them from persistent PIDs.
type storageActorChild struct {
	mu                        sync.Mutex
	journal                   *storageActorJournal
	scope                     providerapi.ExecutorActorReference
	applicationSpool          *storageActorApplicationSpool
	anchor                    quotaChildlessAnchor
	pidfd                     int
	process                   *os.Process
	input, output, diagnostic *os.File
	binding                   string
	birth                     storageActorBirthInput
	sequence                  uint64
	ready                     storageActorFrame
	terminal                  isolation.CommandAnchorExit
	diagnosticPrefix          []byte
	diagnosticEOF             bool
	outputEOF                 bool
	diagnosticError           string
	gatedOverlay              *snapshot.QuotaNamespaceCompletion
	cancelled                 storageActorFrame
	cancelAttempted           bool
	finalized                 bool
	closed                    bool
	uncertain                 error
	closeFile                 func(*os.File) error
	releaseProcess            func(*os.Process) error
}

// storageActorChildRecord is diagnostic process evidence. The receipt consumer
// must additionally retain the actual storageActorChild; these bytes cannot
// recreate a wait owner or turn a failed birth into a same-instance replay.
type storageActorChildRecord struct {
	Identity         isolation.CommandAnchorIdentity `json:"identity"`
	Ready            storageActorFrame               `json:"ready"`
	Terminal         isolation.CommandAnchorExit     `json:"terminal"`
	DiagnosticPrefix []byte                          `json:"diagnostic_prefix,omitempty"`
	DiagnosticEOF    bool                            `json:"diagnostic_eof"`
	DiagnosticError  string                          `json:"diagnostic_error,omitempty"`
	OutputEOF        bool                            `json:"output_eof"`
	Cancelled        storageActorFrame               `json:"cancelled"`
	Closed           bool                            `json:"closed"`
	Unknown          string                          `json:"unknown,omitempty"`
}

// record snapshots the live owner's diagnostics without promoting failures to
// readiness or leaking a live descriptor number as reusable remote authority.
func (child *storageActorChild) record() storageActorChildRecord {
	child.mu.Lock()
	defer child.mu.Unlock()
	return child.recordLocked()
}

// recordLocked snapshots the same original while the lifecycle holder owns
// the child mutex across its sole wait or transport acknowledgement.
func (child *storageActorChild) recordLocked() storageActorChildRecord {
	record := storageActorChildRecord{Ready: child.ready, Terminal: child.terminal, DiagnosticPrefix: append([]byte(nil), child.diagnosticPrefix...), DiagnosticEOF: child.diagnosticEOF, DiagnosticError: child.diagnosticError, OutputEOF: child.outputEOF, Cancelled: child.cancelled, Closed: child.closed}
	record.Ready.Payload = append(json.RawMessage(nil), child.ready.Payload...)
	record.Cancelled.Payload = append(json.RawMessage(nil), child.cancelled.Payload...)
	if child.anchor != nil {
		record.Identity = child.anchor.Identity()
	}
	if child.uncertain != nil {
		record.Unknown = child.uncertain.Error()
	}
	return record
}

// duplicateStorageActorFile transfers one new CLOEXEC descriptor into the child
// constructor. A failed duplicate has no side effect on the actor's original.
func duplicateStorageActorFile(file *os.File) (*os.File, error) {
	if file == nil {
		return nil, errors.New("missing storage actor inherited original")
	}
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "storage-actor-child-duplicate"), nil
}

// createStorageActorBirthFile creates immutable root-owned non-executable bytes;
// the child reads at offset zero even though this writer's shared cursor is EOF.
func createStorageActorBirthFile(raw []byte) (_ *os.File, resultErr error) {
	if os.Geteuid() != 0 || os.Getegid() != 0 || len(raw) == 0 || len(raw) > storageActorFrameLimit {
		return nil, errors.New("storage actor birth sealing requires bounded root input")
	}
	fd, err := unix.MemfdCreate("mydocker-storage-birth", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "storage-actor-birth")
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, file.Close())
		}
	}()
	if err := file.Chmod(0600); err != nil {
		return nil, err
	}
	if n, err := file.Write(raw); err != nil || n != len(raw) {
		return nil, errors.Join(io.ErrShortWrite, err)
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, storageActorInputSeals); err != nil {
		return nil, err
	}
	return file, nil
}

// startStorageActorChild performs the real clone-time cgroup/pidfd birth after
// a durable prepared record. It never starts a background exec.Cmd.Wait. All
// post-fork failures return the partially owned child for permanent retention;
// cleanup or process wait is a later explicit operation on that same object.
func startStorageActorChild(ctx context.Context, journal *storageActorJournal, scope providerapi.ExecutorActorReference, input storageActorBirthInput, originals storageActorInherited, apparmor *security.ExecutorAppArmorNamespaceOwner) (_ *storageActorChild, resultErr error) {
	if ctx == nil || ctx.Err() != nil || journal == nil || apparmor == nil {
		return nil, errors.New("storage actor birth context unavailable")
	}
	if err := scope.ValidateFor(journal.origin.Incarnation, input.Request); err != nil {
		return nil, err
	}
	if err := input.validate(); err != nil {
		return nil, err
	}
	if input.Incarnation != journal.origin.Incarnation || input.BootID != journal.origin.BootID {
		return nil, errors.New("storage actor birth belongs to another actor")
	}
	if err := verifyStorageActorInherited(input, originals); err != nil {
		return nil, err
	}
	var trees [2]shim.ExecutorProjectionTree
	defer func() {
		for i := len(trees) - 1; i >= 0; i-- {
			if trees[i].File != nil {
				resultErr = errors.Join(resultErr, trees[i].File.Close())
			}
		}
	}()
	if input.ApplicationSpool != nil {
		var ids [2]uint64
		for i, source := range []*os.File{originals.StaticShim, originals.ApplicationSpool} {
			tree, err := shim.CloneExecutorProjectionTree(source, i == 1)
			if err != nil {
				return nil, fmt.Errorf("prepare projection tree %d: %w", i, err)
			}
			trees[i] = tree
			ids[i] = tree.UniqueMountID
		}
		input.SchemaVersion = 4
		input.ProjectionMounts = &ids
	}
	raw, digest, err := encodeStorageActorBirth(input)
	if err != nil {
		return nil, err
	}
	// Decode the exact sealed representation to detach mutable request maps and
	// slices from the transport's caller before retaining live ownership.
	input, err = decodeStorageActorBirth(raw, digest)
	if err != nil {
		return nil, err
	}
	sealed, err := createStorageActorBirthFile(raw)
	if err != nil {
		return nil, err
	}
	extra := []*os.File{sealed}
	defer func() {
		for i := len(extra) - 1; i >= 0; i-- {
			resultErr = errors.Join(resultErr, extra[i].Close())
		}
	}()
	files := []*os.File{originals.Sandbox[0], originals.Sandbox[1], originals.Sandbox[2], originals.AAParent, originals.AAChild, originals.StaticShim}
	if input.ApplicationSpool != nil {
		files = append(files, originals.ApplicationSpool)
	}
	for _, file := range files {
		duplicate, err := duplicateStorageActorFile(file)
		if err != nil {
			return nil, err
		}
		extra = append(extra, duplicate)
	}
	if input.ProjectionMounts != nil {
		for i := range trees {
			extra = append(extra, trees[i].File)
			trees[i].File = nil // The ExtraFiles ledger now closes this parent copy.
		}
		group, err := duplicateStorageActorFile(originals.Cgroup)
		if err != nil {
			return nil, err
		}
		extra = append(extra, group)
	}
	stdin, inputWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outputRead, stdout, err := os.Pipe()
	if err != nil {
		return nil, errors.Join(err, stdin.Close(), inputWrite.Close())
	}
	diagnostic, stderr, err := os.Pipe()
	if err != nil {
		return nil, errors.Join(err, stdin.Close(), inputWrite.Close(), outputRead.Close(), stdout.Close())
	}
	child := &storageActorChild{journal: journal, scope: scope, pidfd: -1, input: inputWrite, output: outputRead, diagnostic: diagnostic, binding: digest, birth: input, closeFile: func(file *os.File) error { return file.Close() }, releaseProcess: func(process *os.Process) error { return process.Release() }}
	// Publish intent only after all parent objects are complete, before fork.
	if err := journal.append(ctx, &scope, "newborn-prepared", input); err != nil {
		return nil, errors.Join(err, stdin.Close(), stdout.Close(), stderr.Close(), inputWrite.Close(), outputRead.Close(), diagnostic.Close())
	}
	defer func() {
		if resultErr != nil {
			child.uncertain = errors.Join(child.uncertain, resultErr)
		}
	}()
	command := exec.Command("/proc/self/fd/9", "bootstrap-storage-init", "--birth-sha256", digest)
	command.Env = []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=1"}
	command.Stdin = stdin
	command.Stdout = stdout
	command.Stderr = stderr
	command.ExtraFiles = extra
	command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWPID | unix.CLONE_NEWNS, Setsid: true, UseCgroupFD: true, CgroupFD: int(originals.Cgroup.Fd()), PidFD: &child.pidfd}
	startErr := command.Start()
	if command.Process != nil {
		child.process = command.Process
	}
	closeErr := errors.Join(stdin.Close(), stdout.Close(), stderr.Close())
	// Parent copies are consumed before any child release. Unknown Close does not
	// permit the child to enter namespace preparation or a second factory call.
	for i := len(extra) - 1; i >= 0; i-- {
		closeErr = errors.Join(closeErr, extra[i].Close())
	}
	extra = nil
	if startErr != nil || closeErr != nil || child.process == nil || child.pidfd < 0 {
		return child, errors.Join(errors.New("storage actor clone ownership incomplete"), startErr, closeErr)
	}
	child.anchor, err = isolation.AdoptCommandAnchor(ctx, child.process.Pid, child.pidfd, isolation.FileInfo{Dev: input.StaticShim.Device, Ino: input.StaticShim.Inode, Mode: input.StaticShim.Mode})
	if err != nil {
		return child, err
	}
	// Bind the actual policy owner to the original clone pidfd while PID1 is
	// still blocked on begin and holds the fixed root-only birth descriptors.
	if err := apparmor.BindRuntimePIDFD(child.process.Pid, child.pidfd); err != nil {
		return child, err
	}
	if err := journal.append(ctx, &scope, "newborn-cloned", child.anchor.Identity()); err != nil {
		return child, err
	}
	frame, err := child.exchange(ctx, "begin", "newborn", nil)
	if err != nil {
		return child, child.newbornFailure(ctx, frame, err)
	}
	if err := validateStorageActorNewbornFrame(frame, input, child.anchor.Identity()); err != nil {
		return child, err
	}
	child.ready = frame
	if err := journal.append(ctx, &scope, "newborn-observed", child.record()); err != nil {
		return child, err
	}
	return child, nil
}

// newbornFailure preserves the original begin failure in the private actor journal.
// Only the fixed bootstrap has the diagnostic writer at this point. Reading its
// bounded prefix on protocol EOF never reaps PID1 or authorizes another birth.
func (child *storageActorChild) newbornFailure(ctx context.Context, frame storageActorFrame, cause error) error {
	if frame.SchemaVersion == storageActorProtocolVersion && frame.Sequence == 0 &&
		frame.Binding == child.binding && frame.Action == "newborn-failed" && frame.Failure != "" {
		return fmt.Errorf("storage actor newborn bootstrap: %s: %w", frame.Failure, cause)
	}
	if child.diagnostic == nil || !errors.Is(cause, io.EOF) && !errors.Is(cause, io.ErrUnexpectedEOF) {
		return cause
	}
	readErr := child.readFailureDiagnostic(ctx)
	if len(child.diagnosticPrefix) == 0 {
		return errors.Join(cause, readErr)
	}
	return errors.Join(fmt.Errorf("storage actor newborn stderr %q: %w", child.diagnosticPrefix, cause), readErr)
}

// readFailureDiagnostic reads only the owned fixed shim's separate stderr pipe
// after an irreversible transport failure. A timeout or truncation is recorded
// explicitly. It consumes neither the process wait nor any runtime stream.
func (child *storageActorChild) readFailureDiagnostic(ctx context.Context) error {
	deadline := time.Now().Add(time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := child.diagnostic.SetReadDeadline(deadline); err != nil {
		child.diagnosticError = err.Error()
		return err
	}
	const limit = 2048
	raw, readErr := io.ReadAll(io.LimitReader(child.diagnostic, limit+1))
	child.diagnosticEOF = readErr == nil && len(raw) <= limit
	if len(raw) > limit {
		raw = raw[:limit]
		readErr = errors.Join(readErr, errors.New("PID1 diagnostic truncated"))
	}
	child.diagnosticPrefix = raw
	if readErr != nil {
		child.diagnosticError = readErr.Error()
	}
	return readErr
}

type storageActorPipeFailure struct {
	storageActorStageFailure
	Action           string `json:"action"`
	Sequence         uint64 `json:"sequence"`
	DiagnosticRead   bool   `json:"diagnostic_read"`
	DiagnosticPrefix []byte `json:"diagnostic_prefix,omitempty"`
	DiagnosticEOF    bool   `json:"diagnostic_eof"`
	DiagnosticError  string `json:"diagnostic_error,omitempty"`
}

// pipeFailure retains the exact failed exchange and any bounded private
// diagnostics for the Attempt journal. Stderr is never a public RPC value or
// a runtime ACK. A broken or closed pipe cannot start another request.
func (child *storageActorChild) pipeFailure(ctx context.Context, action, step string, sequence uint64, cause error) (storageActorPipeFailure, error) {
	failure := storageActorPipeFailure{storageActorStageFailure: storageActorStageIncident(step, cause), Action: action, Sequence: sequence}
	if child.diagnostic == nil || !(errors.Is(cause, io.EOF) || errors.Is(cause, io.ErrUnexpectedEOF) || errors.Is(cause, syscall.EPIPE)) {
		return failure, nil
	}
	readErr := child.readFailureDiagnostic(ctx)
	failure.DiagnosticRead = true
	failure.DiagnosticPrefix = append([]byte(nil), child.diagnosticPrefix...)
	failure.DiagnosticEOF = child.diagnosticEOF
	failure.DiagnosticError = child.diagnosticError
	return failure, readErr
}

// exchange performs one irreversible original-pipe request under the child
// lock. Timeout, partial response, liveness loss or malformed ACK taints forever;
// a public transport retry may only return a journaled completed observation.
func (child *storageActorChild) exchange(ctx context.Context, action, reply string, payload any) (frame storageActorFrame, resultErr error) {
	if child == nil {
		return frame, errors.New("missing storage actor child")
	}
	child.mu.Lock()
	defer child.mu.Unlock()
	return child.exchangeLocked(ctx, action, reply, payload)
}

// exchangeLocked is the whole-effect primitive shared by normal stages and the
// one newborn cancellation. The caller holds child.mu across its phase changes;
// failed observations permanently prohibit further requests on these pipes.
func (child *storageActorChild) exchangeLocked(ctx context.Context, action, reply string, payload any) (frame storageActorFrame, resultErr error) {
	defer func() {
		if resultErr != nil {
			child.uncertain = errors.Join(child.uncertain, resultErr)
		}
	}()
	if ctx == nil || ctx.Err() != nil || child.uncertain != nil || child.anchor == nil || child.closed || child.input == nil || child.output == nil {
		return frame, errors.New("storage actor child unavailable or unknown")
	}
	_, ended, err := child.anchor.ObserveExit(ctx)
	if err != nil || ended {
		return frame, errors.Join(errors.New("storage actor child is not original live PID1"), err)
	}
	var raw json.RawMessage
	if payload != nil {
		raw, err = json.Marshal(payload)
		if err != nil {
			return frame, err
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := errors.Join(child.input.SetWriteDeadline(deadline), child.output.SetReadDeadline(deadline)); err != nil {
		return frame, err
	}
	sequence := child.sequence
	child.sequence++
	step := "write-request"
	defer func() {
		if resultErr == nil || action == "begin" {
			return
		}
		failure, readErr := child.pipeFailure(ctx, action, step, sequence, resultErr)
		resultErr = errors.Join(fmt.Errorf("storage actor PID1 %s %s: %w", action, step, resultErr), readErr)
		if child.journal != nil {
			resultErr = errors.Join(resultErr, child.journal.append(context.Background(), &child.scope, "pid1-exchange-unknown", failure))
		}
	}()
	if err := writeStorageActorFrame(child.input, storageActorFrame{SchemaVersion: 1, Binding: child.binding, Sequence: sequence, Action: action, Payload: raw}); err != nil {
		return frame, err
	}
	step = "read-reply"
	frame, err = readStorageActorFrame(child.output)
	if err != nil {
		return frame, err
	}
	step = "authenticate-reply"
	if frame.SchemaVersion != 1 || frame.Binding != child.binding || frame.Sequence != sequence || frame.Action != reply || frame.Failure != "" {
		return frame, fmt.Errorf("storage actor child ACK differs for %s", action)
	}
	return frame, nil
}
