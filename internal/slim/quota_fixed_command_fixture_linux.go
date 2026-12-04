//go:build mydocker_rootful && linux && amd64

package slim

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"mydocker/internal/content"
	"mydocker/internal/isolation"
	"mydocker/internal/mount"
	"mydocker/internal/operation"
	"mydocker/internal/shim"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
	"mydocker/internal/unpack"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const quotaFixedNativePinRoot = "/m5-quota-namespace-pin"
const quotaFixedNativeDataRoot = "/m5-quota-namespace-data"

// NativeQuotaExecutorRecord retains actual fixed-session, write, teardown and
// retirement observations. It grants no public or recovery capability.
type NativeQuotaExecutorRecord struct {
	Passed                  bool                                 `json:"passed"`
	Error                   string                               `json:"error,omitempty"`
	PID1                    isolation.CommandAnchorIdentity      `json:"pid1"`
	PID1Stderr              string                               `json:"pid1_stderr_prefix"`
	PID1StderrEOF           bool                                 `json:"pid1_stderr_eof"`
	PID1StderrError         string                               `json:"pid1_stderr_error,omitempty"`
	PID1Terminal            isolation.CommandAnchorExit          `json:"pid1_terminal"`
	OriginalPID1Closed      bool                                 `json:"original_pid1_closed"`
	Reservation             storagequota.Reservation             `json:"reservation"`
	Allocation              storagequota.Allocation              `json:"allocation"`
	Authority               storagequota.RetirementAuthority     `json:"authority"`
	Rootfs                  snapshot.QuotaNamespaceRuntimeRootfs `json:"rootfs"`
	Charge                  quotaFixedCharge                     `json:"charge_after_write"`
	Factory                 quotaFixedFactoryRecord              `json:"factory"`
	Write                   *mount.QuotaFixedWriteObservation    `json:"write,omitempty"`
	Records                 []quotaFixedCommandRecord            `json:"records"`
	PinRecords              []quotaPinRecord                     `json:"pin_records"`
	Session                 *shim.ExecutorSessionEvidence        `json:"session,omitempty"`
	FailureFrame            json.RawMessage                      `json:"failure_frame,omitempty"`
	Inventory               snapshot.QuotaInventory              `json:"inventory"`
	M5Complete              bool                                 `json:"m5_complete"`
	GeneralReferenceRelease bool                                 `json:"general_reference_release"`
}

// RunNativeQuotaExecutorLifecycle is the real default-off caller for one fixed
// E/A/C and fresh quota filesystem. The outer fixture must establish the exact
// UUID, private mounts, original loaded AppArmor and cgroup before invoking it.
// All source and effect capabilities are born here, never reconstructed on reopen.
func RunNativeQuotaExecutorLifecycle(ctx context.Context, input shim.NativeAnchorInput) (record NativeQuotaExecutorRecord, resultErr error) {
	defer func() {
		if resultErr != nil {
			record.Error = resultErr.Error()
		}
		record.Passed = resultErr == nil && record.OriginalPID1Closed && record.Allocation.State == storagequota.AllocationRetired && len(record.Records) == 13
	}()
	if os.Getenv("MYDOCKER_QUOTA_EXECUTOR_NATIVE") != "disposable-kvm-fixed-executor-quota-v1" || ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || input.Validate() != nil || input.Case != "release" {
		return record, errors.New("quota executor requires exact explicit native input")
	}
	uuid, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil || strings.TrimSpace(strings.ToLower(string(uuid))) != input.VMUUID {
		return record, errors.Join(errors.New("quota native VM identity differs"), err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return record, err
	}
	const chainRoot = "/m5-quota-fixed-chain"
	const blobRoot = "/m5-quota-fixed-blobs"
	for _, path := range []string{chainRoot, blobRoot, "/workspace"} {
		if err := os.Mkdir(path, 0700); err != nil {
			return record, err
		}
	}
	blobs, err := content.NewFileStore(blobRoot)
	if err != nil {
		return record, err
	}
	var payload bytes.Buffer
	writer := tar.NewWriter(&payload)
	if err := writer.Close(); err != nil {
		return record, err
	}
	raw := payload.Bytes()
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	descriptor := content.Descriptor{Digest: content.Digest(digest), Size: int64(len(raw)), MediaType: unpack.MediaTypeOCILayerTar}
	if _, err := blobs.Put(ctx, descriptor, bytes.NewReader(raw)); err != nil {
		return record, err
	}
	chains, err := unpack.NewFileUnpacker(chainRoot, blobs)
	if err != nil {
		return record, err
	}
	chain, err := chains.Unpack(ctx, "", descriptor, digest)
	if err != nil {
		return record, err
	}
	manager, err := storagequota.InitializeManager(ctx, quotaFixedNativeDataRoot, storagequota.ManagerConfig{ManagerID: fmt.Sprintf("%x", sha256.Sum256([]byte("fixed-executor-quota-"+strings.TrimSpace(string(boot))))), FirstProjectID: 8192, LastProjectID: 8207})
	if err != nil {
		return record, err
	}
	defer func() { resultErr = errors.Join(resultErr, manager.Close()) }()
	snapshotPath := quotaFixedNativeDataRoot + "/snapshotter"
	if err := os.Mkdir(snapshotPath, 0700); err != nil {
		return record, err
	}
	store, err := snapshot.NewFileSnapshotterWithQuota(snapshotPath, chains, manager)
	if err != nil {
		return record, err
	}
	defer func() { resultErr = errors.Join(resultErr, store.Close()) }()
	owner, err := nativeQuotaFixedOwner(ctx, input, &record.Factory)
	if owner != nil {
		defer func() {
			if resultErr != nil && owner.child.stderr != nil && !owner.child.diagnosticEOF && owner.child.diagnosticError == "" {
				probe, done := context.WithTimeout(context.Background(), 250*time.Millisecond)
				resultErr = errors.Join(resultErr, owner.child.readDiagnostic(probe))
				done()
			}
			record.PID1 = owner.child.anchor.Identity()
			record.PID1Terminal = owner.child.terminal
			record.PID1Stderr = string(owner.child.diagnostic)
			record.PID1StderrEOF = owner.child.diagnosticEOF
			record.PID1StderrError = owner.child.diagnosticError
			record.OriginalPID1Closed = owner.child.stopped && owner.child.uncertain == nil && owner.child.anchor.Released() && owner.child.diagnosticEOF && owner.child.diagnosticError == "" && owner.child.process == nil && owner.child.input == nil && owner.child.output == nil && owner.child.stderr == nil
			record.Session = owner.child.last.Session
			record.FailureFrame = append(json.RawMessage(nil), owner.child.failureFrame...)
			record.Records = append([]quotaFixedCommandRecord(nil), owner.journal.records...)
			record.PinRecords = append([]quotaPinRecord(nil), owner.pin.records...)
			resultErr = errors.Join(resultErr, owner.close())
		}()
	}
	if err != nil {
		return record, err
	}
	original, err := manager.ObserveOriginal(ctx)
	if err != nil {
		return record, err
	}
	reservation, err := manager.ReserveFresh(ctx, owner.pin.intent.Quota, original)
	record.Reservation = reservation
	if err != nil {
		return record, err
	}
	request := snapshot.QuotaRequest{Key: reservation.Intent.OwnerToken, ParentChainID: chain.ID, AttemptID: owner.pin.intent.AttemptID, Reservation: reservation}
	if _, err := owner.createOverlay(ctx, store, request, "/workspace"); err != nil {
		return record, err
	}
	if err := owner.prepareRootfs(ctx); err != nil {
		return record, err
	}
	record.Rootfs = owner.rootfs
	if err := owner.runCommand(ctx); err != nil {
		return record, err
	}
	record.Write = &owner.write
	record.Charge, err = observeQuotaFixedCharge(ctx, manager, reservation)
	if err != nil {
		return record, err
	}
	cleanup, err := quotaFixedCommandCleanupRequest(request, operation.OperationID("quota-fixed-delete-"+input.VMUUID))
	if err != nil {
		return record, err
	}
	record.Authority, err = owner.cleanupQuota(ctx, cleanup)
	if err != nil {
		return record, err
	}
	record.Allocation, err = manager.InspectAllocation(ctx, reservation)
	if err != nil {
		return record, err
	}
	record.Inventory, err = store.QuotaInventory(ctx)
	if err != nil {
		return record, err
	}
	if record.Allocation.State != storagequota.AllocationRetired || len(record.Inventory.Entries) != 1 || record.Inventory.Entries[0].NamespaceRetired == nil || record.Inventory.Entries[0].StagingPresent {
		return record, errors.New("fixed command quota original did not fully retire")
	}
	return record, nil
}

// nativeQuotaFixedOwner creates the actual PID1 with explicit pipes and the
// clone-time pidfd. It never delegates wait ownership to exec.Cmd after adoption.
func nativeQuotaFixedOwner(ctx context.Context, input shim.NativeAnchorInput, facts *quotaFixedFactoryRecord) (_ *quotaFixedCommandOwner, resultErr error) {
	entries, err := os.ReadDir(quotaFixedNativePinRoot)
	if err != nil || len(entries) != 0 {
		return nil, errors.Join(errors.New("fixed quota pin root not fresh"), err)
	}
	group, err := openQuotaPinRoot(filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(input.Resource.Cgroup, "/")))
	if err != nil {
		return nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			resultErr = errors.Join(resultErr, group.Close())
		}
	}()
	groupID, err := readQuotaPinIdentity(group)
	if err != nil {
		return nil, err
	}
	sealed, digest, err := shim.CreateNativeAnchorInputFile(input)
	if err != nil {
		return nil, err
	}
	defer func() {
		if sealed != nil {
			file := sealed
			sealed = nil
			resultErr = errors.Join(resultErr, file.Close())
		}
	}()
	gateRead, gateWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer func() {
		if gateRead != nil {
			resultErr = errors.Join(resultErr, gateRead.Close())
		}
		if gateWrite != nil {
			resultErr = errors.Join(resultErr, gateWrite.Close())
		}
	}()
	stdin, inputWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	stdoutRead, stdout, err := os.Pipe()
	if err != nil {
		return nil, errors.Join(err, stdin.Close(), inputWrite.Close())
	}
	stderr, stderrWrite, err := os.Pipe()
	if err != nil {
		return nil, errors.Join(err, stdin.Close(), inputWrite.Close(), stdoutRead.Close(), stdout.Close())
	}
	child := &quotaFixedCommandProcess{pidfd: -1, input: inputWrite, output: stdoutRead, stderr: stderr, binding: digest, close: func(f *os.File) error { return f.Close() }, releaseProcess: func(p *os.Process) error { return p.Release() }}
	command := exec.Command("/run/mydocker-executor/bin/executor", "native-quota-executor-pid1", digest)
	command.Env = []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=1"}
	command.Stdin = stdin
	command.Stdout = stdout
	command.Stderr = stderrWrite
	command.ExtraFiles = []*os.File{sealed, gateRead}
	command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWPID | unix.CLONE_NEWNS | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWNET, PidFD: &child.pidfd, UseCgroupFD: true, CgroupFD: int(group.Fd()), Setsid: true, Pdeathsig: syscall.SIGTERM}
	started := false
	defer func() {
		if facts != nil {
			facts.Started = started
			facts.PIDFD = child.pidfd
			facts.ProcessHandleRetained = child.process != nil
			facts.StderrPrefix = string(child.diagnostic)
			facts.StderrEOF = child.diagnosticEOF
			facts.StderrError = child.diagnosticError
			facts.FailureFrame = append(json.RawMessage(nil), child.failureFrame...)
			if child.anchor != nil {
				facts.Identity = child.anchor.Identity()
				facts.OriginalReleased = child.anchor.Released()
			}
			if resultErr != nil {
				facts.Error = resultErr.Error()
			}
		}
	}()
	defer func() {
		if resultErr != nil && !transferred {
			resultErr = errors.Join(resultErr, abortQuotaFixedFactory(child, command, started))
		}
	}()
	startErr := command.Start()
	started = startErr == nil
	if started {
		child.process = command.Process
	}
	closeErr := errors.Join(stdin.Close(), stdout.Close(), stderrWrite.Close(), gateRead.Close(), sealed.Close())
	gateRead = nil
	sealed = nil
	if startErr != nil || closeErr != nil || child.pidfd < 0 {
		return nil, errors.Join(errors.New("fixed PID1 clone ownership incomplete"), startErr, closeErr)
	}
	var executable unix.Stat_t
	if err := unix.Stat(command.Path, &executable); err != nil {
		return nil, err
	}
	child.anchor, err = isolation.AdoptCommandAnchor(ctx, command.Process.Pid, child.pidfd, isolation.FileInfo{Dev: uint64(executable.Dev), Ino: executable.Ino, Mode: executable.Mode})
	if err != nil {
		return nil, err
	}
	if n, err := gateWrite.Write([]byte{shim.LaunchReleaseByte}); err != nil || n != 1 {
		return nil, errors.Join(errors.New("fixed PID1 launch gate incomplete"), err)
	}
	err = gateWrite.Close()
	gateWrite = nil
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(15 * time.Second)
	if value, ok := ctx.Deadline(); ok && value.Before(deadline) {
		deadline = value
	}
	if err := stdoutRead.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	child.ready, err = readQuotaFixedFrame(stdoutRead)
	if err != nil {
		return nil, err
	}
	if err := child.retainFailure(child.ready); err != nil {
		return nil, err
	}
	if child.ready.Version != 1 || child.ready.Binding != digest || child.ready.Action != "ready" || child.ready.Metadata != nil || child.ready.Failure != "" || validateQuotaFixedSession(nil, child.ready.Session, "ready") != nil {
		return nil, errors.New("fixed E ready is not original bounded response")
	}
	process, err := isolation.CaptureProcessHandle(ctx, isolation.NewSystemOps(), command.Process.Pid, isolation.ProcessOwner{CgroupPath: input.Resource.Cgroup, Executable: command.Path})
	if err != nil {
		return nil, err
	}
	init, err := process.Evidence()
	if err != nil {
		return nil, errors.Join(err, process.Close())
	}
	handle, err := isolation.OpenNamespaceHandle(ctx, process, isolation.NamespaceMount)
	if err != nil {
		return nil, errors.Join(err, process.Close())
	}
	nsFD, _, err := handle.Duplicate(ctx)
	if err != nil {
		return nil, errors.Join(err, handle.Close(), process.Close())
	}
	ns := os.NewFile(uintptr(nsFD), "fixed-PID1-original-mntns")
	namespace, err := readQuotaPinNamespace(ns)
	err = errors.Join(err, ns.Close(), handle.Close(), process.Close())
	if err != nil {
		return nil, err
	}
	root, err := os.Open(fmt.Sprintf("/proc/%d/root", command.Process.Pid))
	if err != nil {
		return nil, err
	}
	rootID, err := readQuotaPinIdentity(root)
	err = errors.Join(err, root.Close())
	if err != nil {
		return nil, err
	}
	policy, err := storagequota.Resolve(storagequota.AttemptUpperWork, storagequota.Limits{AllocatedBytes: 16 << 20, Inodes: 128})
	if err != nil {
		return nil, err
	}
	config := input.Resource.Config
	fingerprint, err := operation.CanonicalRequestFingerprint(struct {
		Resource shim.WorkloadBootstrapPayload
		Scope    string
	}{input.Resource, "native-fixed-executor-quota-v1"})
	if err != nil {
		return nil, err
	}
	intent := quotaNamespaceIntent{Version: quotaRuntimePinIntentVersion, Owner: config.Owner, SandboxID: config.SandboxID, AttemptID: config.AttemptID, Quota: storagequota.AllocationIntent{OperationID: config.Owner.OperationID, Target: config.Owner.Target, Generation: 1, OwnerToken: config.Owner.Token, RequestFingerprint: fingerprint, SandboxID: string(config.SandboxID), AttemptID: string(config.AttemptID), Policy: policy}, Init: init, Namespace: namespace, Cgroup: groupID, Root: isolation.MountRootIdentity{Device: rootID.Device, Inode: rootID.Inode, MountID: rootID.MountID}}
	pin, err := newQuotaNamespacePin(ctx, quotaFixedNativePinRoot, intent, true)
	if err != nil {
		return nil, err
	}
	owner, err := newQuotaFixedCommandOwner(ctx, pin, child, group)
	if err != nil {
		return nil, errors.Join(err, pin.close())
	}
	transferred = true
	return owner, nil
}

// abortQuotaFixedFactory closes only original pipe admission and signals the
// original clone pidfd on failure. It never creates release authority, and an
// unconfirmed wait deliberately retains original ownership for VM destruction.
func abortQuotaFixedFactory(child *quotaFixedCommandProcess, command *exec.Cmd, started bool) (resultErr error) {
	if child == nil {
		return errors.New("fixed factory owner missing")
	}
	child.uncertain = errors.New("fixed factory failed; no cleanup capability")
	if child.input != nil {
		file := child.input
		child.input = nil
		resultErr = errors.Join(resultErr, child.close(file))
	}
	if started && child.pidfd >= 0 {
		err := unix.PidfdSendSignal(child.pidfd, unix.SIGTERM, nil, 0)
		if !errors.Is(err, unix.ESRCH) {
			resultErr = errors.Join(resultErr, err)
		}
	}
	if started && child.anchor == nil {
		done := make(chan error, 1)
		go func() { done <- command.Wait() }()
		select {
		case err := <-done:
			resultErr = errors.Join(resultErr, err)
			child.process = nil
			if child.pidfd >= 0 {
				fd := child.pidfd
				child.pidfd = -1
				resultErr = errors.Join(resultErr, unix.Close(fd))
			}
		case <-time.After(5 * time.Second):
			resultErr = errors.Join(resultErr, errors.New("fixed original wait unknown"))
		}
	}
	if started && child.anchor != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		original := child.anchor.Identity()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			exit, ended, err := child.anchor.ObserveExit(ctx)
			if err != nil {
				resultErr = errors.Join(resultErr, err)
				break
			}
			if ended {
				resultErr = errors.Join(resultErr, child.anchor.ReapAfter(ctx, func(id isolation.CommandAnchorIdentity, actual isolation.CommandAnchorExit) error {
					if id != original || actual != exit {
						return errors.New("failed factory original terminal differs")
					}
					return nil
				}))
				if child.anchor.Released() {
					child.pidfd = -1
					if child.process != nil {
						process := child.process
						child.process = nil
						resultErr = errors.Join(resultErr, child.releaseProcess(process))
					}
				}
				break
			}
			select {
			case <-ctx.Done():
				resultErr = errors.Join(resultErr, errors.New("failed fixed factory wait unknown"))
			case <-tick.C:
				continue
			}
			break
		}
	}
	if child.stderr != nil && !child.diagnosticEOF && child.diagnosticError == "" {
		probe, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		resultErr = errors.Join(resultErr, child.readDiagnostic(probe))
		cancel()
	}
	for _, slot := range []**os.File{&child.output, &child.stderr} {
		if *slot != nil {
			file := *slot
			*slot = nil
			resultErr = errors.Join(resultErr, child.close(file))
		}
	}
	return errors.Join(child.uncertain, resultErr)
}

// quotaFixedFactoryRecord preserves failed clone/ready ownership and diagnostics
// even before a complete owner can be returned. It grants no cleanup authority.
type quotaFixedFactoryRecord struct {
	Started               bool                            `json:"started"`
	PIDFD                 int                             `json:"retained_pidfd"`
	Identity              isolation.CommandAnchorIdentity `json:"identity"`
	OriginalReleased      bool                            `json:"original_released"`
	ProcessHandleRetained bool                            `json:"process_handle_retained"`
	StderrPrefix          string                          `json:"stderr_prefix"`
	StderrEOF             bool                            `json:"stderr_eof"`
	StderrError           string                          `json:"stderr_error,omitempty"`
	FailureFrame          json.RawMessage                 `json:"failure_frame,omitempty"`
	Error                 string                          `json:"error,omitempty"`
}
