//go:build linux && amd64 && mydocker_rootful

package slim

import (
	"bufio"
	"context"
	"crypto/sha256"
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

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

const quotaPinNativeOptIn = "disposable-kvm-quota-pin-v1"
const quotaPinNativeRoot = "/m5-quota-namespace-pin"
const quotaPinNativeCgroup = "/sys/fs/cgroup/mydocker-quota-pin-native"
const quotaPinNativeEvidence = "/opt/m5-quota-pin/evidence"

// quotaPinNativeConfig binds this isolated component fixture to one fresh guest.
type quotaPinNativeConfig struct {
	Version   uint32 `json:"schema_version"`
	VMUUID    string `json:"vm_uuid"`
	BootID    string `json:"boot_id"`
	Candidate string `json:"declared_candidate_commit"`
}

// nativeQuotaPinConfig validates opt-in and exact guest identity before any write.
func nativeQuotaPinConfig(t *testing.T) quotaPinNativeConfig {
	t.Helper()
	if os.Getenv("MYDOCKER_QUOTA_PIN_NATIVE") != quotaPinNativeOptIn {
		t.Skip("quota namespace pin requires its disposable guest fixture")
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("quota pin fixture requires root inside its dedicated VM")
	}
	raw, err := readNativeQuotaPinConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != os.Getenv("MYDOCKER_QUOTA_PIN_CONFIG_SHA256") {
		t.Fatal("quota pin config differs from external frozen hash")
	}
	var c quotaPinNativeConfig
	if err := strictjson.Decode(raw, &c); err != nil {
		t.Fatal(err)
	}
	if c.Version != 1 || len(c.VMUUID) != 36 || len(c.BootID) != 36 || len(c.Candidate) != 40 || strings.Trim(c.Candidate, "0123456789abcdef") != "" {
		t.Fatal("incomplete quota pin fixture identity")
	}
	for path, want := range map[string]string{"/sys/class/dmi/id/sys_vendor": "QEMU", "/sys/class/dmi/id/product_uuid": c.VMUUID, "/proc/sys/kernel/random/boot_id": c.BootID} {
		raw, err := os.ReadFile(path)
		if err != nil || strings.ToLower(strings.TrimSpace(string(raw))) != strings.ToLower(want) {
			t.Fatal("quota pin fixture guest differs", path, err)
		}
	}
	product, err := os.ReadFile("/sys/class/dmi/id/product_name")
	if err != nil || !strings.Contains(strings.ToLower(string(product)), "q35") {
		t.Fatal("quota pin fixture requires q35")
	}
	return c
}

// readNativeQuotaPinConfigFile closes every validation failure and refuses FIFO
// or other nonregular controls before reading any bytes in the native fixture.
func readNativeQuotaPinConfigFile() (raw []byte, resultErr error) {
	f, err := os.OpenFile("/opt/m5-quota-pin/native.json", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, f.Close())
		if resultErr != nil {
			raw = nil
		}
	}()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, err
	}
	if st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > 16384 {
		return nil, errors.New("invalid quota pin native config")
	}
	raw, err = io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || int64(len(raw)) != st.Size {
		return nil, errors.Join(errors.New("quota pin config changed or incomplete"), err)
	}
	return raw, nil
}

// nativeQuotaPinRecord retains raw immutable component facts outside the pin root.
func nativeQuotaPinRecord(t *testing.T, name string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(quotaPinNativeEvidence, name+".json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, err := f.Write(raw)
	if n != len(raw) {
		err = errors.Join(err, io.ErrShortWrite)
	}
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(quotaPinNativeEvidence)
	if err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(dir.Sync(), dir.Close()); err != nil {
		t.Fatal(err)
	}
}

// nativeQuotaPinOwnFile closes fixture-owned descriptors on every failure and
// consumes ownership before Close so explicit early close cannot hit a reused FD.
func nativeQuotaPinOwnFile(t *testing.T, file *os.File) func() error {
	t.Helper()
	closeOnce := func() error {
		if file == nil {
			return nil
		}
		original := file
		file = nil
		return original.Close()
	}
	t.Cleanup(func() {
		if err := closeOnce(); err != nil {
			t.Error("native fixture descriptor close", err)
		}
	})
	return closeOnce
}

// TestRootfulQuotaNamespaceChild is a trusted gated init fixture. It never runs a
// workload, forks, mounts, passes FDs, or claims that an E/C guard was installed.
func TestRootfulQuotaNamespaceChild(t *testing.T) {
	if os.Getenv("MYDOCKER_QUOTA_PIN_CHILD") != "1" {
		t.Skip("internal quota pin fixture child")
	}
	nativeQuotaPinConfig(t)
	fmt.Println("QUOTA_PIN_CHILD_READY")
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 16))
	if err != nil || len(raw) != 0 {
		t.Fatal("unexpected child control input", err)
	}
}

// TestRootfulQuotaNamespacePinAcceptance exercises the real backend in a fresh
// prepared VM only: birth, recursive private readback, borrow after init exit and
// durable freeze. The unique pin/cgroup originals remain for normal VM shutdown;
// this fixture does not unpin, mount quota data, release references or retire quota.
func TestRootfulQuotaNamespacePinAcceptance(t *testing.T) {
	runRootfulQuotaNamespacePinAcceptance(t, false)
}

// runRootfulQuotaNamespacePinAcceptance shares the original bounded native pin
// caller; only the separately opted-in overlay test adds a fresh v5 source.
func runRootfulQuotaNamespacePinAcceptance(t *testing.T, overlay bool) {
	c := nativeQuotaPinConfig(t)
	nativeQuotaPinRecord(t, "invocation", c)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	entries, err := os.ReadDir(quotaPinNativeRoot)
	if err != nil || len(entries) != 0 {
		t.Fatal("pin root must be freshly prepared and empty", err)
	}
	group, err := openQuotaPinRoot(quotaPinNativeCgroup)
	if err != nil {
		t.Fatal(err)
	}
	nativeQuotaPinOwnFile(t, group)
	groupID, err := readQuotaPinIdentity(group)
	if err != nil || groupID.Magic != unix.CGROUP2_SUPER_MAGIC {
		t.Fatal("dedicated fixture cgroup invalid", err)
	}
	owner, err := ownership.NewOwnerKey("native-quota-pin-create", operation.Target{Kind: operation.TargetContainer, ID: "native-quota-pin-container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	sandbox := domain.SandboxID("native-quota-pin-sandbox")
	attempt := domain.AttemptID("native-quota-pin-attempt")
	parent := fmt.Sprintf("sandbox-%x", string(sandbox))
	leaf := fmt.Sprintf("attempt-%x", string(attempt))
	if err = unix.Mkdirat(int(group.Fd()), parent, 0700); err != nil {
		t.Fatal(err)
	}
	parentFD, err := unix.Openat(int(group.Fd()), parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	closeParent := nativeQuotaPinOwnFile(t, os.NewFile(uintptr(parentFD), "quota-pin-native-parent-cgroup"))
	if err = unix.Mkdirat(parentFD, leaf, 0700); err != nil {
		t.Fatal(err)
	}
	attemptFD, err := unix.Openat(parentFD, leaf, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err = errors.Join(err, closeParent()); err != nil {
		if attemptFD >= 0 {
			_ = unix.Close(attemptFD)
		}
		t.Fatal(err)
	}
	attemptGroup := os.NewFile(uintptr(attemptFD), "quota-pin-native-cgroup")
	nativeQuotaPinOwnFile(t, attemptGroup)
	actualCgroup, err := readQuotaPinIdentity(attemptGroup)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=^TestRootfulQuotaNamespaceChild$", "-test.count=1")
	command.Env = []string{"PATH=/usr/bin:/bin", "GOMAXPROCS=1", "MYDOCKER_QUOTA_PIN_CHILD=1", "MYDOCKER_QUOTA_PIN_NATIVE=" + quotaPinNativeOptIn, "MYDOCKER_QUOTA_PIN_CONFIG_SHA256=" + os.Getenv("MYDOCKER_QUOTA_PIN_CONFIG_SHA256")}
	pidfd := -1
	command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS, UseCgroupFD: true, CgroupFD: attemptFD, PidFD: &pidfd, Pdeathsig: syscall.SIGTERM}
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := os.OpenFile(filepath.Join(quotaPinNativeEvidence, "child.stderr"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	nativeQuotaPinOwnFile(t, stderr)
	command.Stderr = stderr
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	if pidfd < 0 {
		_ = input.Close()
		_ = output.Close()
		t.Fatal("clone did not return original pidfd; child ownership unknown")
	}
	nativeQuotaPinOwnFile(t, os.NewFile(uintptr(pidfd), "quota-pin-native-original-pidfd"))
	waited := make(chan error, 1)
	go func() { waited <- command.Wait() }()
	stopAttempted := false
	var stopErr error
	stop := func() error {
		if stopAttempted {
			return stopErr
		}
		stopAttempted = true
		closeErr := input.Close()
		select {
		case e := <-waited:
			stopErr = errors.Join(closeErr, e)
			return stopErr
		case <-time.After(10 * time.Second):
		}
		termErr := unix.PidfdSendSignal(pidfd, unix.SIGTERM, nil, 0)
		select {
		case e := <-waited:
			stopErr = errors.Join(errors.New("native child required TERM after normal EOF timeout"), closeErr, termErr, e)
		case <-time.After(10 * time.Second):
			stopErr = errors.Join(errors.New("native child closure unconfirmed; no KILL fallback"), closeErr, termErr)
		}
		return stopErr
	}
	defer func() {
		if err := stop(); err != nil {
			nativeQuotaPinRecord(t, "child-closure-failure", map[string]string{"error": err.Error()})
			t.Error(err)
		}
	}()
	type readyResult struct {
		line string
		err  error
	}
	readyDone := make(chan readyResult, 1)
	go func() {
		raw, e := bufio.NewReaderSize(output, 4096).ReadSlice('\n')
		readyDone <- readyResult{string(raw), e}
	}()
	select {
	case result := <-readyDone:
		if result.err != nil || result.line != "QUOTA_PIN_CHILD_READY\n" {
			t.Fatal("native init did not become ready", result.line, result.err)
		}
	case <-ctx.Done():
		_ = output.Close()
		t.Fatal("native init readiness timeout", ctx.Err())
	}
	cgroupPath := strings.TrimPrefix(filepath.Join(quotaPinNativeCgroup, parent, leaf), "/sys/fs/cgroup")
	process, err := isolation.CaptureProcessHandle(ctx, isolation.NewSystemOps(), command.Process.Pid, isolation.ProcessOwner{CgroupPath: cgroupPath, Executable: executable})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := process.Close(); err != nil {
			t.Error(err)
		}
	}()
	initEvidence, err := process.Evidence()
	if err != nil {
		t.Fatal(err)
	}
	handle, err := isolation.OpenNamespaceHandle(ctx, process, isolation.NamespaceMount)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := handle.Close(); err != nil {
			t.Error(err)
		}
	}()
	nsFD, _, err := handle.Duplicate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ns := os.NewFile(uintptr(nsFD), "quota-pin-native-source")
	nsIdentity, err := readQuotaPinNamespace(ns)
	if err = errors.Join(err, ns.Close(), handle.Close(), process.Close()); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(fmt.Sprintf("/proc/%d/root", command.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	rootID, err := readQuotaPinIdentity(root)
	if err = errors.Join(err, root.Close()); err != nil {
		t.Fatal(err)
	}
	policy, err := storagequota.Resolve(storagequota.AttemptUpperWork, storagequota.Limits{AllocatedBytes: 16 << 20, Inodes: 128})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(struct {
		Owner ownership.OwnerKey
		Scope string
	}{owner, "native-quota-pin-component"})
	if err != nil {
		t.Fatal(err)
	}
	intent := quotaNamespaceIntent{Version: 1, Owner: owner, SandboxID: sandbox, AttemptID: attempt, Quota: storagequota.AllocationIntent{OperationID: owner.OperationID, Target: owner.Target, Generation: 1, OwnerToken: owner.Token, RequestFingerprint: fingerprint, SandboxID: string(sandbox), AttemptID: string(attempt), Policy: policy}, Init: initEvidence, Namespace: nsIdentity, Cgroup: actualCgroup, Root: isolation.MountRootIdentity{Device: rootID.Device, Inode: rootID.Inode, MountID: rootID.MountID}}
	nativeQuotaPinRecord(t, "intent", intent)
	pin, err := newQuotaNamespacePin(ctx, quotaPinNativeRoot, intent, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := pin.close(); err != nil {
			t.Error(err)
		}
	}()
	if err = stop(); err != nil {
		t.Fatal("native init exit", err)
	}
	var mountInfo []byte
	if err = pin.borrow(ctx, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
		var err error
		mountInfo, err = session.ReadMountInfo(ctx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	nativeQuotaPinRecord(t, "after-init-exit-mountinfo", string(mountInfo))
	if overlay {
		runNativeQuotaNamespaceOverlay(t, ctx, pin)
	}
	if err = pin.freeze(ctx, "native-quota-pin-delete"); err != nil {
		t.Fatal(err)
	}
	called := false
	if err = pin.borrow(ctx, func(context.Context, *isolation.BorrowedMountSession) error { called = true; return nil }); err == nil || called {
		t.Fatal("borrow after freeze accepted")
	}
	nativeQuotaPinRecord(t, "component-complete", struct {
		Candidate              string
		Records                []quotaPinRecord
		InitExitCode           int
		PinRetained            bool
		ReferenceReleaseProven bool
		M5Complete             bool
	}{c.Candidate, pin.records, 0, true, false, false})
	t.Log("M5_QUOTA_NAMESPACE_PIN_COMPONENT_COMPLETE", c.Candidate)
}
