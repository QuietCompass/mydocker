//go:build linux && amd64 && mydocker_rootful

package slim

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"mydocker/internal/content"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
	"mydocker/internal/unpack"
)

var errNativeQuotaChildlessExpectedRefusal = errors.New("expected independently fresh childless reference refusal")

// TestRootfulQuotaChildlessLifecycleAcceptance runs exactly one independently
// fresh case. Busy/usage faults deliberately retain an extra reference and may
// never share a pin, filesystem or owner with the successful retirement case.
func TestRootfulQuotaChildlessLifecycleAcceptance(t *testing.T) {
	if os.Getenv("MYDOCKER_QUOTA_CHILDLESS_NATIVE") != "disposable-kvm-quota-childless-v1" {
		t.Skip("requires separate childless lifecycle VM authorization")
	}
	scenario := os.Getenv("MYDOCKER_QUOTA_CHILDLESS_CASE")
	if scenario != "positive" && scenario != "busy" && scenario != "usage" {
		t.Fatal("exact independent native case required")
	}
	config := nativeQuotaPinConfig(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	nativeQuotaPinRecord(t, "invocation", struct {
		Config quotaPinNativeConfig
		Case   string
	}{config, scenario})
	owner, err := nativeQuotaChildlessOwner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = owner.close()
		}
	}()
	if err := owner.stopChild(ctx); err != nil {
		t.Fatal(err)
	}
	nativeQuotaPinRecord(t, "childless-stopped", owner.child.terminal)
	result, err := runNativeQuotaChildlessOverlay(t, ctx, owner, scenario)
	records := append([]quotaChildlessRecord(nil), owner.journal.records...)
	closeErr := owner.close()
	closed = true
	nativeQuotaPinRecord(t, "childless-lifecycle-result", struct {
		Case              string
		Result            any
		Records           []quotaChildlessRecord
		Error, CloseError string
		M5Complete        bool
	}{scenario, result, records, errorTextQuotaChildless(err), errorTextQuotaChildless(closeErr), false})
	if scenario == "positive" {
		if err != nil || closeErr != nil {
			t.Fatal("childless full lifecycle", err, closeErr)
		}
	} else if !errors.Is(err, errNativeQuotaChildlessExpectedRefusal) || closeErr != nil {
		t.Fatal("negative childless case failed outside its expected reference gate", err, closeErr)
	}
	t.Log("M5_QUOTA_CHILDLESS_COMPONENT_COMPLETE", config.Candidate, scenario)
}

// errorTextQuotaChildless preserves actual errors without making absence claims.
func errorTextQuotaChildless(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// nativeQuotaChildlessOwner alone constructs the private owner from a fixed
// trusted child, clone-time pidfd, explicit pipes and original cgroup. It grants
// no authority to arbitrary exec.Cmd, received PID, boolean or restored record.
func nativeQuotaChildlessOwner(ctx context.Context) (_ *quotaChildlessOwner, resultErr error) {
	entries, err := os.ReadDir(quotaPinNativeRoot)
	if err != nil || len(entries) != 0 {
		return nil, errors.Join(errors.New("childless pin root not fresh"), err)
	}
	ownerKey, err := ownership.NewOwnerKey("native-quota-childless-create", operation.Target{Kind: operation.TargetContainer, ID: "native-quota-childless-container"}, 1)
	if err != nil {
		return nil, err
	}
	sandbox := domain.SandboxID("native-quota-childless-sandbox")
	attempt := domain.AttemptID("native-quota-childless-attempt")
	parent := fmt.Sprintf("sandbox-%x", string(sandbox))
	leaf := fmt.Sprintf("attempt-%x", string(attempt))
	groupRoot, err := openQuotaPinRoot(quotaPinNativeCgroup)
	if err != nil {
		return nil, err
	}
	if err := unix.Mkdirat(int(groupRoot.Fd()), parent, 0700); err != nil {
		return nil, errors.Join(err, groupRoot.Close())
	}
	parentFD, err := unix.Openat(int(groupRoot.Fd()), parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	err = errors.Join(err, groupRoot.Close())
	if err != nil {
		if parentFD >= 0 {
			err = errors.Join(err, unix.Close(parentFD))
		}
		return nil, err
	}
	if err := unix.Mkdirat(parentFD, leaf, 0700); err != nil {
		return nil, errors.Join(err, unix.Close(parentFD))
	}
	fd, err := unix.Openat(parentFD, leaf, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	err = errors.Join(err, unix.Close(parentFD))
	if err != nil {
		if fd >= 0 {
			err = errors.Join(err, unix.Close(fd))
		}
		return nil, err
	}
	group := os.NewFile(uintptr(fd), "childless-original-cgroup")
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
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	command := exec.Command(executable, "-test.run=^TestRootfulQuotaNamespaceChild$", "-test.count=1")
	command.Env = []string{"PATH=/usr/bin:/bin", "GOMAXPROCS=1", "MYDOCKER_QUOTA_PIN_CHILD=1", "MYDOCKER_QUOTA_PIN_NATIVE=" + quotaPinNativeOptIn, "MYDOCKER_QUOTA_PIN_CONFIG_SHA256=" + os.Getenv("MYDOCKER_QUOTA_PIN_CONFIG_SHA256")}
	stdin, input, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	output, stdout, err := os.Pipe()
	if err != nil {
		return nil, errors.Join(err, stdin.Close(), input.Close())
	}
	stderr, err := os.OpenFile(filepath.Join(quotaPinNativeEvidence, "child.stderr"), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, errors.Join(err, stdin.Close(), input.Close(), output.Close(), stdout.Close())
	}
	child := &quotaChildlessProcess{input: input, output: output, stderr: stderr, pidfd: -1, close: func(f *os.File) error { return f.Close() }, releaseProcess: func(p *os.Process) error { return p.Release() }}
	started := false
	defer func() {
		if resultErr == nil || transferred {
			return
		}
		cleanupErr := abortNativeQuotaChildlessFactory(child, command, started)
		failure := struct {
			Error                 string
			CleanupError          string
			PID, RetainedPIDFD    int
			Input, Output, Stderr bool
		}{errorTextQuotaChildless(resultErr), errorTextQuotaChildless(cleanupErr), 0, child.pidfd, child.input != nil, child.output != nil, child.stderr != nil}
		if child.process != nil {
			failure.PID = child.process.Pid
		}
		resultErr = errors.Join(resultErr, cleanupErr, writeNativeQuotaChildlessFailure(failure))
	}()

	command.Stdin = stdin
	command.Stdout = stdout
	command.Stderr = stderr
	command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS, UseCgroupFD: true, CgroupFD: fd, PidFD: &child.pidfd, Pdeathsig: syscall.SIGTERM, Setsid: true}
	startErr := command.Start()
	started = startErr == nil
	if started {
		child.process = command.Process
	}
	closeErr := errors.Join(stdin.Close(), stdout.Close())
	if startErr != nil || closeErr != nil || child.pidfd < 0 {
		return nil, errors.Join(errors.New("childless fork ownership incomplete; preserve effects"), startErr, closeErr)
	}
	child.process = command.Process
	type readyResult struct {
		line string
		err  error
	}
	ready := make(chan readyResult, 1)
	readerDone := make(chan struct{})
	child.readerDone = readerDone
	go func() {
		defer close(readerDone)
		raw, e := bufio.NewReaderSize(output, 4096).ReadSlice('\n')
		ready <- readyResult{string(raw), e}
	}()
	select {
	case result := <-ready:
		if result.err != nil || result.line != "QUOTA_PIN_CHILD_READY\n" {
			return nil, errors.Join(errors.New("fixed child readiness differs"), result.err)
		}
		child.ready = result.line
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case <-readerDone:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var executableStat unix.Stat_t
	if err := unix.Stat(executable, &executableStat); err != nil {
		return nil, err
	}
	child.anchor, err = isolation.AdoptCommandAnchor(ctx, command.Process.Pid, child.pidfd, isolation.FileInfo{Dev: uint64(executableStat.Dev), Ino: executableStat.Ino, Mode: executableStat.Mode})
	if err != nil {
		return nil, err
	}
	cgroupPath := strings.TrimPrefix(filepath.Join(quotaPinNativeCgroup, parent, leaf), "/sys/fs/cgroup")
	process, err := isolation.CaptureProcessHandle(ctx, isolation.NewSystemOps(), command.Process.Pid, isolation.ProcessOwner{CgroupPath: cgroupPath, Executable: executable})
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
	ns := os.NewFile(uintptr(nsFD), "childless-original-mountns")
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
	fingerprint, err := operation.CanonicalRequestFingerprint(struct {
		Owner ownership.OwnerKey
		Scope string
	}{ownerKey, "native-childless-lifecycle-v1"})
	if err != nil {
		return nil, err
	}
	intent := quotaNamespaceIntent{Version: 1, Owner: ownerKey, SandboxID: sandbox, AttemptID: attempt, Quota: storagequota.AllocationIntent{OperationID: ownerKey.OperationID, Target: ownerKey.Target, Generation: 1, OwnerToken: ownerKey.Token, RequestFingerprint: fingerprint, SandboxID: string(sandbox), AttemptID: string(attempt), Policy: policy}, Init: init, Namespace: namespace, Cgroup: groupID, Root: isolation.MountRootIdentity{Device: rootID.Device, Inode: rootID.Inode, MountID: rootID.MountID}}
	pin, err := newQuotaNamespacePin(ctx, quotaPinNativeRoot, intent, true)
	if err != nil {
		return nil, err
	}
	owner, err := newQuotaChildlessOwner(ctx, pin, child, group)
	if err != nil {
		return nil, errors.Join(err, pin.close())
	}
	transferred = true
	return owner, nil
}

// nativeQuotaChildlessFault holds one extra real reference only in a dedicated
// negative guest. This deliberate violation of the fixed-owner protocol must
// make cleanup fail; it never becomes a success/recovery capability.
func nativeQuotaChildlessFault(ctx context.Context, owner *quotaChildlessOwner, scenario string) (held *os.File, resultErr error) {
	if scenario == "positive" {
		return nil, nil
	}
	if scenario == "busy" {
		err := owner.pin.borrowOwned(ctx, owner, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
			return session.WithRoot(ctx, owner.pin.intent.Root, func(root int) error {
				fd, err := unix.Openat(root, strings.TrimPrefix(owner.prepared.Target, "/"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
				if err != nil {
					return err
				}
				held = os.NewFile(uintptr(fd), "deliberate-busy-overlay-reference")
				return nil
			})
		})
		return held, err
	}
	// The raw intent names the original fixed staging directory; verify the full
	// original upper identity before creating the sole injected charged file.
	raw, err := os.ReadFile(filepath.Join("/m5-quota-namespace-data/snapshotter/.intents", fmt.Sprintf("%x", sha256.Sum256([]byte(owner.request.Key))), "intent.json"))
	if err != nil {
		return nil, err
	}
	var record struct {
		StagingName string `json:"staging_name"`
	}
	// Complete intent is retained by Snapshot; this test-only decode selects a
	// path and still must join the actual full original descriptor before writing.
	if err := json.Unmarshal(raw, &record); err != nil || record.StagingName == "" || filepath.Base(record.StagingName) != record.StagingName {
		return nil, errors.Join(errors.New("negative source intent unavailable"), err)
	}
	path := filepath.Join("/m5-quota-namespace-data/snapshotter/.staging", record.StagingName, "upper")
	upper, err := openQuotaPinRoot(path)
	if err != nil {
		return nil, err
	}
	id, err := snapshot.ReadQuotaNamespaceFileIdentity(upper)
	if err != nil || id != owner.prepared.Sources[1] {
		return nil, errors.Join(errors.New("negative upper differs"), err, upper.Close())
	}
	fd, err := unix.Openat(int(upper.Fd()), "held-usage", unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	err = errors.Join(err, upper.Close())
	if err != nil {
		if fd >= 0 {
			err = errors.Join(err, unix.Close(fd))
		}
		return nil, err
	}
	held = os.NewFile(uintptr(fd), "deliberate-charged-file-reference")
	if n, err := held.Write(make([]byte, 4096)); err != nil || n != 4096 {
		return held, errors.Join(io.ErrShortWrite, err)
	}
	return held, held.Sync()
}

// runNativeQuotaChildlessOverlay composes real quota preparation, source birth,
// teardown and retirement. Negative cases are independently fresh and never retry.
func runNativeQuotaChildlessOverlay(t *testing.T, ctx context.Context, owner *quotaChildlessOwner, scenario string) (result any, resultErr error) {
	t.Helper()
	pin := owner.pin
	const data = "/m5-quota-namespace-data"
	const chainRoot = "/m5-quota-namespace-chain"
	const blobsRoot = "/m5-quota-namespace-blobs"
	const target = "/m5-quota-namespace-overlay-target"
	for _, path := range []string{chainRoot, blobsRoot, target} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	manager, err := storagequota.InitializeManager(ctx, data, storagequota.ManagerConfig{ManagerID: fmt.Sprintf("%x", sha256.Sum256([]byte("namespace-overlay-"+pin.host.Boot))), FirstProjectID: 8192, LastProjectID: 8207})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := manager.Close(); err != nil {
			resultErr = fmt.Errorf("native manager Close unknown (previous result %v): %w", resultErr, err)
		}
	}()
	original, err := manager.ObserveOriginal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := manager.ReserveFresh(ctx, pin.intent.Quota, original)
	if err != nil {
		t.Fatal(err)
	}
	nativeQuotaPinRecord(t, "namespace-overlay-reservation", reservation)
	if err := os.Mkdir(data+"/snapshotter", 0700); err != nil {
		t.Fatal(err)
	}
	blobs, err := content.NewFileStore(blobsRoot)
	if err != nil {
		t.Fatal(err)
	}
	var payload bytes.Buffer
	writer := tar.NewWriter(&payload)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	raw := payload.Bytes()
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	descriptor := content.Descriptor{Digest: content.Digest(digest), Size: int64(len(raw)), MediaType: unpack.MediaTypeOCILayerTar}
	if _, err := blobs.Put(ctx, descriptor, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	chains, err := unpack.NewFileUnpacker(chainRoot, blobs)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := chains.Unpack(ctx, "", descriptor, digest)
	if err != nil {
		t.Fatal(err)
	}
	store, err := snapshot.NewFileSnapshotterWithQuota(data+"/snapshotter", chains, manager)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			resultErr = fmt.Errorf("native Snapshot Close unknown (previous result %v): %w", resultErr, err)
		}
	}()
	request := snapshot.QuotaRequest{Key: reservation.Intent.OwnerToken, ParentChainID: chain.ID, AttemptID: pin.intent.AttemptID, Reservation: reservation}

	complete, err := owner.createOverlay(ctx, store, request, target)
	if err != nil {
		return nil, err
	}
	held, err := nativeQuotaChildlessFault(ctx, owner, scenario)
	if err != nil {
		if held != nil {
			err = errors.Join(err, held.Close())
		}
		return nil, err
	}
	defer func() {
		if held != nil {
			_ = held.Close()
		}
	}()
	cleanup, err := quotaChildlessCleanupRequest(request, "native-quota-childless-delete")
	if err != nil {
		return nil, err
	}
	authority, cleanupErr := owner.cleanupQuota(ctx, cleanup)
	allocation, allocationErr := manager.InspectAllocation(ctx, reservation)
	inventory, inventoryErr := store.QuotaInventory(ctx)
	result = struct {
		Complete   snapshot.QuotaNamespaceCompletion
		Authority  storagequota.RetirementAuthority
		Allocation storagequota.Allocation
		Inventory  snapshot.QuotaInventory
		Error      string
	}{complete, authority, allocation, inventory, errorTextQuotaChildless(cleanupErr)}
	if allocationErr != nil || inventoryErr != nil {
		return result, errors.Join(cleanupErr, allocationErr, inventoryErr)
	}
	if scenario == "positive" {
		if cleanupErr != nil || allocation.State != storagequota.AllocationRetired || len(inventory.Entries) != 1 || inventory.Entries[0].NamespaceRetired == nil || inventory.Entries[0].StagingPresent {
			return result, errors.Join(errors.New("full childless retirement missing"), cleanupErr)
		}
	} else {
		if cleanupErr == nil || authority != (storagequota.RetirementAuthority{}) || allocation.State == storagequota.AllocationRetired {
			return result, errors.New("negative reference unexpectedly retired")
		}
		if scenario == "busy" && (!errors.Is(cleanupErr, unix.EBUSY) || len(owner.journal.records) != 4 || allocation.State != storagequota.AllocationDirectoriesPrepared) {
			return result, errors.Join(errors.New("busy reference failed at wrong boundary"), cleanupErr)
		}
		if scenario == "usage" && (len(owner.journal.records) != 7 || len(inventory.Entries) != 1 || inventory.Entries[0].NamespaceRemoved == nil || allocation.State != storagequota.AllocationRetiring || cleanupErr.Error() != errors.Join(snapshot.ErrConflict, errors.New("project release requires original limits and zero charged bytes/inodes")).Error()) {
			return result, errors.Join(errors.New("charged orphan failed before allocator gate"), cleanupErr)
		}
		if scenario == "usage" {
			charge, err := observeNativeQuotaChildlessCharge(held, reservation)
			if err != nil {
				return result, errors.Join(cleanupErr, err)
			}
			nativeQuotaPinRecord(t, "charged-orphan", charge)
		}
		// Close the deliberate fault only after observing refusal; no cleanup retry.
		if err := held.Close(); err != nil {
			return result, errors.Join(cleanupErr, err)
		}
		held = nil
		return result, errors.Join(errNativeQuotaChildlessExpectedRefusal, cleanupErr)
	}
	return result, nil
}

// abortNativeQuotaChildlessFactory closes every known pipe exactly once after
// attempting normal EOF shutdown. No failure returns cleanup authority. Before
// anchor adoption only, exec.Cmd retains the original wait right; a bounded Wait
// consumes that right. An unknown wait or anchor reap retains the raw clone pidfd
// for this disposable process/VM, never closes it by guessing process absence.
func abortNativeQuotaChildlessFactory(child *quotaChildlessProcess, command *exec.Cmd, started bool) (resultErr error) {
	if child.failureCleanupStarted {
		return child.uncertain
	}
	child.failureCleanupStarted = true
	defer func() { child.uncertain = errors.Join(child.uncertain, resultErr); resultErr = child.uncertain }()
	if started && child.anchor != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		resultErr = child.stop(ctx)
		cancel()
	} else if started {
		if child.input != nil {
			file := child.input
			child.input = nil
			resultErr = errors.Join(resultErr, child.close(file))
		}
		done := make(chan error, 1)
		go func() { done <- command.Wait() }()
		waited := false
		select {
		case err := <-done:
			resultErr = errors.Join(resultErr, err)
			waited = true
		case <-time.After(3 * time.Second):
		}
		if !waited && child.pidfd >= 0 {
			resultErr = errors.Join(resultErr, errors.New("factory child needed TERM after EOF timeout"), unix.PidfdSendSignal(child.pidfd, unix.SIGTERM, nil, 0))
			select {
			case err := <-done:
				resultErr = errors.Join(resultErr, err)
				waited = true
			case <-time.After(3 * time.Second):
				resultErr = errors.Join(resultErr, errors.New("factory wait unknown; clone pidfd retained"))
			}
		}
		if waited {
			child.process = nil
			if child.pidfd >= 0 {
				fd := child.pidfd
				child.pidfd = -1
				resultErr = errors.Join(resultErr, unix.Close(fd))
			}
		}
	}
	for _, slot := range []**os.File{&child.input, &child.output, &child.stderr} {
		if *slot != nil {
			file := *slot
			*slot = nil
			resultErr = errors.Join(resultErr, child.close(file))
		}
	}
	if child.readerDone != nil {
		select {
		case <-child.readerDone:
		case <-time.After(time.Second):
			resultErr = errors.Join(resultErr, errors.New("factory readiness reader closure unknown"))
		}
	}
	return resultErr
}

// writeNativeQuotaChildlessFailure records actual retained ownership before the
// test reports factory failure; this file never serves as a release checkpoint.
func writeNativeQuotaChildlessFailure(value any) (resultErr error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(quotaPinNativeEvidence, "childless-factory-failure.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, f.Close()) }()
	if n, err := f.Write(raw); err != nil || n != len(raw) {
		return errors.Join(io.ErrShortWrite, err)
	}
	return f.Sync()
}

// TestQuotaChildlessFactoryFailureOwnsEveryClose injects unstarted and already
// adopted factory failure without executing any process, mount or quota syscall.
func TestQuotaChildlessFactoryFailureOwnsEveryClose(t *testing.T) {
	for _, scenario := range []string{"unstarted", "input-close", "output-close", "stderr-close", "anchor-observe", "anchor-reap"} {
		t.Run(scenario, func(t *testing.T) {
			child := &quotaChildlessProcess{pidfd: -1, ready: "QUOTA_PIN_CHILD_READY\n"}
			files := make([]*os.File, 3)
			for i := range files {
				f, err := os.CreateTemp(t.TempDir(), "owned-")
				if err != nil {
					t.Fatal(err)
				}
				files[i] = f
			}
			child.input, child.output, child.stderr = files[0], files[1], files[2]
			counts := map[*os.File]int{}
			failure := errors.New("factory Close unknown")
			child.close = func(file *os.File) error {
				counts[file]++
				err := file.Close()
				if scenario == "input-close" && file == files[0] || scenario == "output-close" && file == files[1] || scenario == "stderr-close" && file == files[2] {
					return errors.Join(err, failure)
				}
				return err
			}
			done := make(chan struct{})
			close(done)
			child.readerDone = done
			started := strings.HasPrefix(scenario, "anchor-")
			if started {
				a := &fakeQuotaChildAnchor{identity: isolation.CommandAnchorIdentity{PID: 42}, exit: isolation.CommandAnchorExit{PID: 42, Code: 1}}
				if scenario == "anchor-observe" {
					a.observeErr = failure
				} else {
					a.reapErr = failure
				}
				child.anchor = a
				child.pidfd = 99
			}
			err := abortNativeQuotaChildlessFactory(child, nil, started)
			if scenario == "unstarted" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("factory unknown discarded")
			}
			_ = abortNativeQuotaChildlessFactory(child, nil, started)
			for _, file := range files {
				if counts[file] != 1 {
					t.Fatal("original factory FD closed more than once", counts[file])
				}
				if _, err := file.Stat(); err == nil {
					t.Fatal("factory pipe still owned")
				}
			}
			if started && child.pidfd != 99 {
				t.Fatal("unknown original pidfd was guessed closed")
			}
		})
	}
}

// nativeQuotaChildlessCharge retains the original open-unlinked inode and the
// exact project GET readback while the deliberately charged descriptor is held.
// This is negative-case evidence only and never grants cleanup authority.
type nativeQuotaChildlessCharge struct {
	Reservation   storagequota.Reservation
	File          quotaPinIdentity
	Links         uint64
	Size          int64
	Blocks        int64
	Attributes    []byte
	Record        []byte
	ChargedBytes  uint64
	ChargedInodes uint64
}

// decodeNativeQuotaChildlessCharge accepts only the original project, unchanged
// hard limits and a charged open-unlinked regular inode. Ordinary tests exercise
// this boundary without any ioctl, syncfs or quotactl call.
func decodeNativeQuotaChildlessCharge(reservation storagequota.Reservation, identity quotaPinIdentity, st unix.Stat_t, attributes, record []byte) (nativeQuotaChildlessCharge, error) {
	if err := reservation.Validate(); err != nil {
		return nativeQuotaChildlessCharge{}, err
	}
	if identity.Device != reservation.Epoch.Device || identity.MountID != reservation.Epoch.MountID || identity.UniqueMountID != reservation.Epoch.UniqueMountID || identity.Magic != unix.EXT4_SUPER_MAGIC || identity.Mode != unix.S_IFREG|0600 || identity.UID != 0 || identity.GID != 0 || st.Dev != identity.Device || st.Ino != identity.Inode || st.Mode != identity.Mode || st.Uid != identity.UID || st.Gid != identity.GID || st.Nlink != 0 || st.Size != 4096 || st.Blocks < 8 {
		return nativeQuotaChildlessCharge{}, errors.New("charged orphan is not original unlinked regular data inode")
	}
	if len(attributes) != 28 || binary.LittleEndian.Uint32(attributes[12:16]) != reservation.ProjectID || len(record) != 72 || binary.LittleEndian.Uint32(record[64:68]) != 63 || !bytes.Equal(record[68:], make([]byte, 4)) {
		return nativeQuotaChildlessCharge{}, errors.New("charged orphan project or native quota ABI differs")
	}
	values := make([]uint64, 8)
	for i := range values {
		values[i] = binary.LittleEndian.Uint64(record[i*8 : i*8+8])
	}
	if values[0] != uint64(reservation.Intent.Policy.AllocatedBytes/storagequota.QuotaBlockBytes) || values[3] != uint64(reservation.Intent.Policy.Inodes) || values[1] != 0 || values[4] != 0 || values[6] != 0 || values[7] != 0 || values[2] < 4096 || values[5] == 0 {
		return nativeQuotaChildlessCharge{}, errors.New("charged orphan lacks original limits and actual byte/inode charges")
	}
	return nativeQuotaChildlessCharge{reservation, identity, st.Nlink, st.Size, st.Blocks, append([]byte(nil), attributes...), append([]byte(nil), record...), values[2], values[5]}, nil
}

// observeNativeQuotaChildlessCharge reads only the already-reserved original
// held fault FD. GET may instantiate a quota cache record, so this helper is used
// only in the explicitly enabled disposable guest after a real Retire refusal.
// It does not reset limits, close the fault or retry the consumed cleanup.
func observeNativeQuotaChildlessCharge(file *os.File, reservation storagequota.Reservation) (nativeQuotaChildlessCharge, error) {
	if file == nil {
		return nativeQuotaChildlessCharge{}, errors.New("charged orphan descriptor missing")
	}
	identity, err := readQuotaPinIdentity(file)
	if err != nil {
		return nativeQuotaChildlessCharge{}, err
	}
	var before, after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &before); err != nil {
		return nativeQuotaChildlessCharge{}, err
	}
	if err := unix.Syncfs(int(file.Fd())); err != nil {
		return nativeQuotaChildlessCharge{}, err
	}
	var attributes [28]byte
	value, _, errno := unix.Syscall(unix.SYS_IOCTL, file.Fd(), 0x801c581f, uintptr(unsafe.Pointer(&attributes[0])))
	runtime.KeepAlive(file)
	if errno != 0 || value != 0 {
		return nativeQuotaChildlessCharge{}, fmt.Errorf("charged orphan project GET returned %d/%v", value, errno)
	}
	var record [72]byte
	value, _, errno = unix.Syscall6(unix.SYS_QUOTACTL_FD, file.Fd(), 0x80000702, uintptr(reservation.ProjectID), uintptr(unsafe.Pointer(&record[0])), 0, 0)
	runtime.KeepAlive(file)
	if errno != 0 || value != 0 {
		return nativeQuotaChildlessCharge{}, fmt.Errorf("charged orphan quota GET returned %d/%v", value, errno)
	}
	actual, err := readQuotaPinIdentity(file)
	if err != nil {
		return nativeQuotaChildlessCharge{}, err
	}
	if err := unix.Fstat(int(file.Fd()), &after); err != nil {
		return nativeQuotaChildlessCharge{}, err
	}
	if actual != identity || before != after {
		return nativeQuotaChildlessCharge{}, errors.New("charged orphan changed across native readback")
	}
	return decodeNativeQuotaChildlessCharge(reservation, identity, before, attributes[:], record[:])
}

// TestQuotaChildlessChargedOrphanReadback rejects zero/foreign quota, changed
// hard limits, incomplete native bytes and a still-named or different inode.
func TestQuotaChildlessChargedOrphanReadback(t *testing.T) {
	f := newQuotaPinFixture(t)
	reservation := storagequota.Reservation{SchemaVersion: 3, Intent: f.intent.Quota, ProjectID: 8192, Config: storagequota.ManagerConfig{ManagerID: strings.Repeat("ab", 32), FirstProjectID: 8192, LastProjectID: 8207}, Root: storagequota.FilesystemRootIdentity{FilesystemUUID: strings.Repeat("ab", 16), Inode: 2}}
	reservation.Epoch.BootID = f.intent.Init.BootID
	reservation.Epoch.Device = 77
	reservation.Epoch.MountID = 5
	reservation.Epoch.UniqueMountID = 500
	identity := quotaPinIdentity{Device: 77, Inode: 1234, MountID: 5, UniqueMountID: 500, Magic: unix.EXT4_SUPER_MAGIC, Mode: unix.S_IFREG | 0600}
	stat := unix.Stat_t{Dev: 77, Ino: 1234, Mode: unix.S_IFREG | 0600, Nlink: 0, Size: 4096, Blocks: 8}
	for _, fault := range []string{"valid", "linked", "size", "device", "mount", "unique", "inode", "project", "short-attrs", "short-record", "mask", "padding", "limit", "soft", "bytes-zero", "inodes-zero", "timer"} {
		t.Run(fault, func(t *testing.T) {
			id, st := identity, stat
			attrs := make([]byte, 28)
			raw := make([]byte, 72)
			binary.LittleEndian.PutUint32(attrs[12:16], reservation.ProjectID)
			binary.LittleEndian.PutUint64(raw[:8], uint64(reservation.Intent.Policy.AllocatedBytes/storagequota.QuotaBlockBytes))
			binary.LittleEndian.PutUint64(raw[24:32], uint64(reservation.Intent.Policy.Inodes))
			binary.LittleEndian.PutUint64(raw[16:24], 4096)
			binary.LittleEndian.PutUint64(raw[40:48], 1)
			binary.LittleEndian.PutUint32(raw[64:68], 63)
			switch fault {
			case "linked":
				st.Nlink = 1
			case "size":
				st.Size--
			case "device":
				id.Device++
			case "mount":
				id.MountID++
			case "unique":
				id.UniqueMountID++
			case "inode":
				st.Ino++
			case "project":
				binary.LittleEndian.PutUint32(attrs[12:16], reservation.ProjectID+1)
			case "short-attrs":
				attrs = attrs[:12]
			case "short-record":
				raw = raw[:64]
			case "mask":
				raw[64] = 7
			case "padding":
				raw[68] = 1
			case "limit":
				raw[0]++
			case "soft":
				raw[8] = 1
			case "bytes-zero":
				binary.LittleEndian.PutUint64(raw[16:24], 0)
			case "inodes-zero":
				binary.LittleEndian.PutUint64(raw[40:48], 0)
			case "timer":
				raw[48] = 1
			}
			got, err := decodeNativeQuotaChildlessCharge(reservation, id, st, attrs, raw)
			if fault == "valid" {
				if err != nil || got.ChargedBytes != 4096 || got.ChargedInodes != 1 || got.Links != 0 || got.Reservation != reservation {
					t.Fatal("valid charged original rejected", got, err)
				}
			} else if err == nil || got.ChargedBytes != 0 {
				t.Fatal("foreign/uncharged orphan accepted", got, err)
			}
		})
	}
}
