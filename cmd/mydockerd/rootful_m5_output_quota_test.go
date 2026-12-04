//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/logstore"
	"mydocker/internal/operation"
	"mydocker/internal/outputquota"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/server"
	"mydocker/internal/shim"
	"mydocker/internal/slim"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
	clientapi "mydocker/pkg/client"
)

const rootfulM5QuotaScope = "M5-output-quota-v1-increment"
const rootfulM5QuotaProbePath = "/bin/mydocker-m5-quota-probe"
const rootfulM5QuotaLimit int64 = 128 << 10

// rootfulM5QuotaEnvironment records raw guest identity and fresh operator-bound paths.
type rootfulM5QuotaEnvironment struct {
	RunID         string `json:"run_id"`
	Candidate     string `json:"candidate_commit"`
	EnvironmentID string `json:"environment_id"`
	VMUUID        string `json:"vm_uuid"`
	DMIVendor     string `json:"dmi_vendor"`
	DMIProduct    string `json:"dmi_product"`
	DMIUUID       string `json:"dmi_uuid"`
	BootID        string `json:"boot_id"`
	WorkRoot      string `json:"work_root"`
	CgroupRoot    string `json:"cgroup_root"`
	Rootfs        string `json:"rootfs"`
	Shim          string `json:"shim"`
	RunRoot       string `json:"run_root"`
	RuntimeRoot   string `json:"runtime_root"`
}

// TestRootfulM5OutputQuotaAcceptance executes only after all read-only disposable
// gates. Four output states, controlled release and natural exits are correctness
// evidence, not hostile-code, complete M5, reconnect, PTY or performance claims.
func TestRootfulM5OutputQuotaAcceptance(t *testing.T) {
	env, manager := preflightRootfulM5(t)
	identity := preflightRootfulM5Quota(t, env)
	for _, path := range []string{identity.RunRoot, identity.RuntimeRoot} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeRootfulM5OutputEvidence(t, identity.RunRoot, "environment", identity)
	writeRootfulM5QuotaRaw(t, identity.RunRoot, "mountinfo-before.raw", []byte(readRootfulM5WorkspaceText(t, "/proc/self/mountinfo")))
	removeProbe := prepareRootfulM5QuotaProbe(t, env, identity.RunRoot)
	t.Logf("M5 quota evidence roots (retained): %s %s", identity.RunRoot, identity.RuntimeRoot)
	for _, item := range []struct{ name, mode string }{
		{"binary_complete_and_stopped_reopen", "c"},
		{"shared_quota_truncate_drain_and_stopped_reopen", "t"},
	} {
		if !t.Run(item.name, func(t *testing.T) { runRootfulM5Quota(t, env, identity, manager, item.mode) }) {
			return
		}
	}
	if err := requireEmptyRootfulCgroupRoot(env.CgroupRoot); err != nil {
		t.Fatal(err)
	}
	assertRootfulM5QuotaMountsAbsent(t, env.WorkRoot, identity.RunRoot, "mountinfo-final.raw")
	if err := removeProbe(); err != nil {
		t.Fatal(err)
	}
	again := preflightRootfulM5QuotaIdentity(t, env)
	if again != identity {
		t.Fatal("VM or run identity changed")
	}
	writeRootfulM5OutputEvidence(t, identity.RunRoot, "environment-final", again)
	writeRootfulM5OutputEvidence(t, identity.RunRoot, "summary", map[string]any{
		"scope": rootfulM5QuotaScope, "scenarios": []string{"binary_complete_and_stopped_reopen", "shared_quota_truncate_drain_and_stopped_reopen"},
		"sandbox_count": 2, "container_count": 2, "attempt_count": 2, "output_spool_limit_bytes": rootfulM5QuotaLimit,
		"m5_complete": false, "hostile_workload_ready": false, "performance_claim": false, "reboot_verified": false, "running_reconnect_verified": false, "nil_legacy_verified": false,
	})
	t.Logf("M5_OUTPUT_QUOTA_FINAL_CLEAN %s", rootfulM5QuotaScope)
}

// preflightRootfulM5QuotaIdentity binds actual KVM/boot facts to explicit candidate
// and run strings without opening a daemon or creating any fixture.
func preflightRootfulM5QuotaIdentity(t *testing.T, env rootfulTestEnvironment) rootfulM5QuotaEnvironment {
	t.Helper()
	v := rootfulM5QuotaEnvironment{RunID: os.Getenv("MYDOCKER_OUTPUT_QUOTA_RUN_ID"), Candidate: os.Getenv("MYDOCKER_OUTPUT_QUOTA_CANDIDATE_COMMIT"), EnvironmentID: os.Getenv("MYDOCKER_OUTPUT_QUOTA_ENVIRONMENT_ID"), VMUUID: os.Getenv("MYDOCKER_OUTPUT_QUOTA_VM_UUID"), WorkRoot: env.WorkRoot, CgroupRoot: env.CgroupRoot, Rootfs: env.Rootfs, Shim: env.Shim}
	id := regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,127}$`)
	uuid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	if !id.MatchString(v.RunID) || !id.MatchString(v.EnvironmentID) || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(v.Candidate) || !uuid.MatchString(v.VMUUID) || v.VMUUID == "00000000-0000-0000-0000-000000000000" {
		t.Fatal("quota acceptance requires explicit canonical run/environment/candidate/VM identity")
	}
	v.DMIVendor = readRootfulM5WorkspaceText(t, "/sys/class/dmi/id/sys_vendor")
	v.DMIProduct = readRootfulM5WorkspaceText(t, "/sys/class/dmi/id/product_name")
	v.DMIUUID = readRootfulM5WorkspaceText(t, "/sys/class/dmi/id/product_uuid")
	v.BootID = strings.TrimSpace(readRootfulM5WorkspaceText(t, "/proc/sys/kernel/random/boot_id"))
	if strings.ToLower(strings.TrimSpace(v.DMIUUID)) != v.VMUUID || !strings.Contains(strings.ToLower(v.DMIVendor), "qemu") || !strings.Contains(strings.ToLower(v.DMIProduct), "standard pc") || !uuid.MatchString(v.BootID) {
		t.Fatal("quota actual disposable VM identity differs")
	}
	v.RunRoot = filepath.Join(env.WorkRoot, "m5q-run-"+v.RunID)
	v.RuntimeRoot = filepath.Join(env.WorkRoot, "r5q")
	return v
}

// preflightRootfulM5Quota verifies every reserved path and socket bound before
// any mkdir, chown, compilation, credential change or runtime effect.
func preflightRootfulM5Quota(t *testing.T, env rootfulTestEnvironment) rootfulM5QuotaEnvironment {
	t.Helper()
	v := preflightRootfulM5QuotaIdentity(t, env)
	paths := []string{v.RunRoot, v.RuntimeRoot, filepath.Join(env.Rootfs, strings.TrimPrefix(rootfulM5QuotaProbePath, "/"))}
	for _, mode := range []string{"c", "t"} {
		paths = append(paths, filepath.Join(env.Rootfs, "m5q-"+v.RunID+"-"+mode))
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("quota fixture must be fresh: %s: %v", path, err)
		}
	}
	if len(filepath.Join(v.RuntimeRoot, "c", "owners", strings.Repeat("a", 64), "control.sock")) >= 108 {
		t.Fatal("quota runtime root exceeds UNIX socket bound")
	}
	raw := readRootfulM5WorkspaceText(t, "/proc/self/mountinfo")
	for _, m := range parseRootfulM5WorkspaceMountInfo(t, raw) {
		if strings.HasPrefix(m.target, env.WorkRoot+"/") {
			t.Fatalf("pre-existing WorkRoot mount: %s", m.target)
		}
	}
	return v
}

// writeRootfulM5QuotaRaw exclusively publishes evidence bytes and propagates
// write, chmod, sync and close failures instead of replacing an earlier artifact.
func writeRootfulM5QuotaRaw(t *testing.T, root, name string, raw []byte) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(root, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, e := f.Write(raw)
	if n != len(raw) {
		e = errors.Join(e, io.ErrShortWrite)
	}
	if err := errors.Join(e, f.Chmod(0600), f.Sync(), f.Close()); err != nil {
		t.Fatal(err)
	}
}

// prepareRootfulM5QuotaProbe compiles fixed static source in the opted-in VM;
// only the exact installed inode and bytes may be removed after complete cleanup.
func prepareRootfulM5QuotaProbe(t *testing.T, env rootfulTestEnvironment, root string) func() error {
	t.Helper()
	source, binaryPath := filepath.Join(root, "m5-quota-probe.go"), filepath.Join(root, "m5-quota-probe")
	writeRootfulM5QuotaRaw(t, root, "m5-quota-probe.go", []byte(rootfulM5QuotaProbeSource))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", binaryPath, source)
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "CGO_ENABLED=") && !strings.HasPrefix(v, "GOTOOLCHAIN=") {
			command.Env = append(command.Env, v)
		}
	}
	command.Env = append(command.Env, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	output, err := command.CombinedOutput()
	writeRootfulM5QuotaRaw(t, root, "probe-build.raw", output)
	if err != nil {
		t.Fatalf("build quota probe: %v", err)
	}
	if err := requireRootOwnedRegular(binaryPath, true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	installed := filepath.Join(env.Rootfs, strings.TrimPrefix(rootfulM5QuotaProbePath, "/"))
	if err := requireNoSymlinkTraversal(filepath.Dir(installed), "quota probe parent"); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(installed, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
	if err != nil {
		t.Fatal(err)
	}
	info, statErr := f.Stat()
	n, writeErr := f.Write(raw)
	if n != len(raw) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(statErr, writeErr, f.Chmod(0755), f.Sync(), f.Close()); err != nil {
		t.Fatal(err)
	}
	check, err := os.ReadFile(installed)
	if err != nil || !bytes.Equal(check, raw) {
		t.Fatalf("installed probe differs: %v", err)
	}
	writeRootfulM5OutputEvidence(t, root, "probe-hashes", map[string]string{"source_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(rootfulM5QuotaProbeSource))), "binary_sha256": fmt.Sprintf("%x", sha256.Sum256(raw))})
	return func() error {
		current, e := os.Lstat(installed)
		if e != nil || !os.SameFile(info, current) {
			return errors.Join(errors.New("quota probe replaced; refusing cleanup"), e)
		}
		b, e := os.ReadFile(installed)
		if e != nil || !bytes.Equal(b, raw) {
			return errors.Join(errors.New("quota probe bytes replaced"), e)
		}
		return os.Remove(installed)
	}
}

// rootfulM5QuotaProbeSource uses only a scenario-private fixture file to hold
// natural exit. It is not a production command or stdin API and runs only in VM.
const rootfulM5QuotaProbeSource = `package main
import("encoding/json";"errors";"fmt";"io";"os";"path/filepath";"time")
// fail uses a distinct exit so timeouts and I/O failure can never impersonate exit23.
func fail(e error){fmt.Fprintln(os.Stderr,"M5_QUOTA_FAILURE",e);os.Exit(91)}
// write drains a fixed byte slice into the inherited descriptor, preserving short writes.
func write(f *os.File,b []byte){for len(b)>0{n,e:=f.Write(b);if e!=nil{fail(e)};if n==0{fail(io.ErrShortWrite)};b=b[n:]}}
// emit generates binary bytes by absolute stream offset, independent of pipe framing.
func emit(f *os.File,n,seed int){b:=make([]byte,32768);for offset:=0;offset<n;{size:=len(b);if size>n-offset{size=n-offset};for i:=0;i<size;i++{b[i]=byte((offset+i)*31+seed)};write(f,b[:size]);offset+=size}}
// main writes both streams completely, publishes durable write-end facts, then
// accepts only its nonce release before natural exit; elapsed time only bounds failure.
func main(){if len(os.Args)!=4{fail(errors.New("mode, private fixture and nonce required"))};mode,root,nonce:=os.Args[1],os.Args[2],os.Args[3];if os.Getuid()!=65532||os.Geteuid()!=65532||os.Getgid()!=65532||os.Getegid()!=65532{fail(errors.New("restricted UID/GID missing"))};n,m:=8193,4097;if mode=="t"{n,m=8<<20,8<<20}else if mode!="c"{fail(errors.New("unknown mode"))};emit(os.Stdout,n,7);emit(os.Stderr,m,199);groups,e:=os.Getgroups();if e!=nil{fail(e)};if groups==nil{groups=[]int{}};status,e:=os.ReadFile("/proc/self/status");if e!=nil{fail(e)};facts:=map[string]any{"schema_version":1,"mode":mode,"nonce":nonce,"uid":os.Getuid(),"euid":os.Geteuid(),"gid":os.Getgid(),"egid":os.Getegid(),"groups":groups,"pid":os.Getpid(),"ppid":os.Getppid(),"stdout_written":n,"stderr_written":m,"status":string(status)};raw,e:=json.Marshal(facts);if e!=nil{fail(e)};f,e:=os.OpenFile(filepath.Join(root,".write-end"),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);if e!=nil{fail(e)};write(f,append(raw,'\n'));if e:=errors.Join(f.Sync(),f.Close());e!=nil{fail(e)};if e:=os.Link(filepath.Join(root,".write-end"),filepath.Join(root,"write-end.json"));e!=nil{fail(e)};if e:=os.Remove(filepath.Join(root,".write-end"));e!=nil{fail(e)};d,e:=os.Open(root);if e!=nil{fail(e)};if e:=errors.Join(d.Sync(),d.Close());e!=nil{fail(e)};deadline:=time.Now().Add(2*time.Minute);for{b,e:=os.ReadFile(filepath.Join(root,"release"));if e==nil{if string(b)!=nonce+"\n"{fail(errors.New("release nonce differs"))};os.Exit(23)};if !errors.Is(e,os.ErrNotExist){fail(e)};if !time.Now().Before(deadline){fail(errors.New("release timeout"))};time.Sleep(25*time.Millisecond)}}
`

// rootfulM5QuotaFacts is the original non-root probe's write-end receipt, kept
// separately from potentially discarded stdout/stderr and bound to one nonce.
type rootfulM5QuotaFacts struct {
	SchemaVersion uint32 `json:"schema_version"`
	Mode          string `json:"mode"`
	Nonce         string `json:"nonce"`
	UID           int    `json:"uid"`
	EUID          int    `json:"euid"`
	GID           int    `json:"gid"`
	EGID          int    `json:"egid"`
	Groups        []int  `json:"groups"`
	PID           int    `json:"pid"`
	PPID          int    `json:"ppid"`
	StdoutWritten int    `json:"stdout_written"`
	StderrWritten int    `json:"stderr_written"`
	Status        string `json:"status"`
}

// rootfulM5QuotaObservation retains actual pages and completion with separated
// stream bytes; controls and spool bytes are checked against the private raw log.
type rootfulM5QuotaObservation struct {
	Completion v1.QuotaLogCompletionResponse `json:"completion"`
	Pages      []v1.QuotaLogsResponse        `json:"pages"`
	Stdout     []byte                        `json:"stdout"`
	Stderr     []byte                        `json:"stderr"`
}

// runRootfulM5Quota observes unsealed output before nonce release, then exact
// natural terminal/final state and immutable stopped-daemon reopen before cleanup.
func runRootfulM5Quota(t *testing.T, env rootfulTestEnvironment, identity rootfulM5QuotaEnvironment, manager *cgroupv2.Manager, mode string) {
	t.Helper()
	root := filepath.Join(identity.RunRoot, mode)
	runtimeRoot := filepath.Join(identity.RuntimeRoot, mode)
	for _, p := range []string{root, filepath.Join(root, "state"), runtimeRoot} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	fixtureName := "m5q-" + identity.RunID + "-" + mode
	fixture := filepath.Join(env.Rootfs, fixtureName)
	if err := os.Mkdir(fixture, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(fixture, 65532, 65532); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fixture, 0700); err != nil {
		t.Fatal(err)
	}
	fixtureInfo, err := os.Lstat(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		t.Fatal(err)
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	prefix := "m5q-" + mode
	config := daemonConfig{statePath: filepath.Join(root, "state", "state.json"), runtimeRoot: runtimeRoot, socketPath: filepath.Join(runtimeRoot, "api.sock"), cgroupRoot: env.CgroupRoot, shimPath: env.Shim, shutdown: 10 * time.Second, preparedRootFS: map[provider.OpaqueID]isolation.RootfsConfig{rootfulSourceID: {AllowedRoot: filepath.Dir(env.Rootfs), Rootfs: env.Rootfs}}}
	h := &rootfulDaemonHarness{config: config, requestTimeout: rootfulM5RequestTimeout, args: []string{"--state", config.statePath, "--runtime-root", runtimeRoot, "--socket", config.socketPath, "--cgroup-root", env.CgroupRoot, "--shim", env.Shim, "--prepared-rootfs", string(rootfulSourceID) + "=" + env.Rootfs, "--shutdown-timeout", config.shutdown.String()}}
	ctx, cancel := context.WithTimeout(context.Background(), rootfulM5ScenarioTimeout)
	defer cancel()
	scenario := &rootfulM5Scenario{harness: h, ctx: ctx, ops: rootfulScenarioOperations(prefix), sandbox: "sandbox-" + prefix, container: "container-" + prefix, attempt: "attempt-" + prefix}
	t.Cleanup(func() {
		cleanupRootfulScenario(h, scenario.sandbox, scenario.container, scenario.ops, &scenario.cleaned)
	})
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	n := rootfulM5QuotaLimit
	sandbox, err := h.Client().CreateSandbox(ctx, scenario.ops.createSandbox, v1.CreateSandboxRequest{SandboxID: scenario.sandbox, Spec: v1.SandboxSpec{Hostname: prefix, Network: v1.NetworkIntent{Mode: "none"}, Resources: v1.Resources{Limits: v1.ResourceLimits{OutputSpoolLimitBytes: &n}}}})
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "sandbox-created", sandbox)
	scenario.process = v1.ProcessSpec{Argv: []string{rootfulM5QuotaProbePath, mode, "/" + fixtureName, nonce}, WorkingDirectory: "/", Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}
	request := v1.CreateContainerRequest{ContainerID: scenario.container, AttemptID: scenario.attempt, RootFS: string(rootfulSourceID), Process: scenario.process}
	writeRootfulM5OutputEvidence(t, root, "request", request)
	created, err := h.Client().CreateContainer(ctx, scenario.ops.createContainer, scenario.sandbox, request)
	if err != nil {
		t.Fatal(err)
	}
	if created.Container.Spec.Limits.OutputSpoolLimitBytes == nil || *created.Container.Spec.Limits.OutputSpoolLimitBytes != n || !reflect.DeepEqual(created.Container.Spec.Process.Security, scenario.process.Security) {
		t.Fatal("public Create lost quota/security binding")
	}
	writeRootfulM5OutputEvidence(t, root, "created", created)
	captureRootfulM5QuotaState(t, scenario, root, "created", false)
	replay, err := h.Client().CreateContainer(ctx, scenario.ops.createContainer, scenario.sandbox, request)
	if err != nil || !reflect.DeepEqual(replay, created) {
		t.Fatalf("Create transport replay changed resource: %v", err)
	}
	writeRootfulM5OutputEvidence(t, root, "created-replay", replay)
	started, err := startM5Container(ctx, h.Client().StartContainer, scenario.ops.startContainer, scenario.container, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "started", started)
	ready := waitRootfulM5QuotaReady(t, ctx, fixture, root, mode, nonce)
	active := waitRootfulM5QuotaActive(t, scenario, root, mode, ready)
	captureRootfulM5QuotaActiveLog(t, scenario, root, active)
	running, err := h.Client().GetContainer(ctx, scenario.container)
	if err != nil || running.Container.Status.Phase != "running" {
		t.Fatalf("probe was not Running before release: %+v %v", running, err)
	}
	writeRootfulM5OutputEvidence(t, root, "running", running)
	captureRootfulM5QuotaState(t, scenario, root, "running", false)
	assertRootfulM5QuotaRejectedSelectors(t, scenario, root)
	release := []byte(nonce + "\n")
	file, err := os.OpenFile(filepath.Join(fixture, ".release"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0444)
	if err != nil {
		t.Fatal(err)
	}
	count, writeErr := file.Write(release)
	if count != len(release) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, file.Chmod(0444), file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
	// The child can observe only a complete, synced nonce, never a partial write.
	if err := os.Link(filepath.Join(fixture, ".release"), filepath.Join(fixture, "release")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(fixture, ".release")); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(directory.Sync(), directory.Close()); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5QuotaRaw(t, root, "release.raw", release)
	releaseInfo, err := os.Lstat(filepath.Join(fixture, "release"))
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "release-publication", map[string]any{"nonce": nonce, "fixture_path": fixture, "sha256": fmt.Sprintf("%x", sha256.Sum256(release)), "mode": uint32(releaseInfo.Mode()), "stat": releaseInfo.Sys(), "active_state": active.Completion.Status.State})
	wait := waitRootfulM5Output(t, scenario, root, "natural")
	if !wait.Satisfied || wait.Container.Status.Phase != "stopped" || wait.Container.Status.Outcome.Presence != "captured" || wait.Container.Status.Outcome.ExitCode == nil || *wait.Container.Status.Outcome.ExitCode != 23 || wait.Container.Status.Outcome.Signal != "" {
		t.Fatalf("not natural exit23: %s", mustRootfulM5JSON(t, wait))
	}
	final := readRootfulM5Quota(t, scenario, root, "final")
	want := v1.QuotaLogFinalComplete
	if mode == "t" {
		want = v1.QuotaLogFinalTruncated
	}
	if final.Completion.Status.State != want {
		t.Fatalf("terminal lacks exact final quota state: %+v", final.Completion)
	}
	validateRootfulM5QuotaOutput(t, final, ready, true)
	captureRootfulM5QuotaState(t, scenario, root, "stopped", false)
	history, held := captureRootfulM5QuotaHistory(t, scenario, root, final)
	defer func() {
		for _, ns := range held {
			if ns.file != nil {
				if err := ns.file.Close(); err != nil {
					t.Error(err)
				}
				ns.file = nil
			}
		}
	}()
	if err := h.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	reopened := readRootfulM5Quota(t, scenario, root, "reopened")
	if !reflect.DeepEqual(reopened, final) {
		t.Fatal("Stopped daemon reopen changed raw frames/status")
	}
	captureRootfulM5QuotaState(t, scenario, root, "reopened", false)
	finishRootfulM5Quota(t, scenario, manager, root, history, held)
	current, err := os.Lstat(fixture)
	if err != nil || !os.SameFile(current, fixtureInfo) {
		t.Fatalf("fixture directory replacement: %v", err)
	}
	entries, err := os.ReadDir(fixture)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected quota fixture residue: %v %v", entries, err)
	}
	for _, item := range entries {
		if item.Name() != "write-end.json" && item.Name() != "release" {
			t.Fatal("foreign fixture file")
		}
	}
	readyNow, err := readRootfulM5QuotaFixture(filepath.Join(fixture, "write-end.json"), 65532, 0600)
	if err != nil || !bytes.Equal(readyNow, ready.raw) {
		t.Fatalf("write-end changed: %v", err)
	}
	releaseNow, err := readRootfulM5QuotaFixture(filepath.Join(fixture, "release"), 0, 0444)
	if err != nil || !bytes.Equal(releaseNow, release) {
		t.Fatalf("release changed: %v", err)
	}
	for _, name := range []string{"write-end.json", "release"} {
		if err := os.Remove(filepath.Join(fixture, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(fixture); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "fixture-cleanup", map[string]any{"path": fixture, "removed": true, "nonce": nonce})
}

// rootfulM5QuotaReady retains both typed write-end facts and their exact file bytes.
type rootfulM5QuotaReady struct {
	facts rootfulM5QuotaFacts
	raw   []byte
}

// readRootfulM5QuotaFixture accepts a bounded regular file of the exact expected
// owner/mode, with no-follow FD and unchanged name/inode/size after the read.
func readRootfulM5QuotaFixture(path string, uid uint32, mode os.FileMode) (_ []byte, resultErr error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode() != mode || st.Uid != uid || st.Gid != uid || before.Size() > 64<<10 {
		return nil, errors.New("unsafe quota fixture file")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) {
		return nil, errors.Join(errors.New("quota fixture inode changed"), err)
	}
	raw, err := io.ReadAll(io.LimitReader(file, (64<<10)+1))
	if err != nil {
		return nil, err
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() || int64(len(raw)) != after.Size() {
		return nil, errors.Join(errors.New("quota fixture changed during read"), err)
	}
	afterStat, ok := after.Sys().(*syscall.Stat_t)
	if !ok || afterStat.Uid != uid || afterStat.Gid != uid {
		return nil, errors.New("quota fixture owner changed during read")
	}
	if err := file.Sync(); err != nil {
		return nil, err
	}
	return raw, nil
}

// waitRootfulM5QuotaReady waits for one atomically published write-end artifact;
// its deadline is only a failure bound, never evidence of process completion.
func waitRootfulM5QuotaReady(t *testing.T, ctx context.Context, fixture, root, mode, nonce string) rootfulM5QuotaReady {
	t.Helper()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		raw, err := readRootfulM5QuotaFixture(filepath.Join(fixture, "write-end.json"), 65532, 0600)
		if err == nil {
			var f rootfulM5QuotaFacts
			if err := strictjson.Decode(raw, &f); err != nil {
				t.Fatal(err)
			}
			out, stderr := 8193, 4097
			if mode == "t" {
				out, stderr = 8<<20, 8<<20
			}
			if f.SchemaVersion != 1 || f.Mode != mode || f.Nonce != nonce || f.UID != 65532 || f.EUID != 65532 || f.GID != 65532 || f.EGID != 65532 || f.Groups == nil || len(f.Groups) != 0 || f.PID <= 1 || f.PPID != 1 || f.StdoutWritten != out || f.StderrWritten != stderr {
				t.Fatalf("write-end identity/bytes differs: %+v", f)
			}
			fields := map[string]string{}
			for _, line := range strings.Split(f.Status, "\n") {
				key, value, ok := strings.Cut(line, ":")
				if ok {
					if _, dup := fields[key]; dup {
						t.Fatal("duplicate proc status field")
					}
					fields[key] = strings.TrimSpace(value)
				}
			}
			for _, key := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
				if fields[key] != "0000000000000000" {
					t.Fatalf("nonzero actual %s", key)
				}
			}
			if fields["NoNewPrivs"] != "1" || fields["Seccomp"] != "2" {
				t.Fatal("actual restricted kernel policy absent")
			}
			writeRootfulM5QuotaRaw(t, root, "write-end.raw", raw)
			return rootfulM5QuotaReady{facts: f, raw: raw}
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}

// readRootfulM5Quota retains complete bounded public pages and raw bytes without
// using HasMore as output-completion evidence or mixing stream order.
func readRootfulM5Quota(t *testing.T, s *rootfulM5Scenario, root, label string) rootfulM5QuotaObservation {
	t.Helper()
	out := rootfulM5QuotaObservation{Pages: []v1.QuotaLogsResponse{}, Stdout: []byte{}, Stderr: []byte{}}
	completion, err := s.harness.Client().GetQuotaLogCompletion(s.ctx, s.container, s.attempt)
	if err != nil {
		t.Fatal(err)
	}
	out.Completion = completion
	var after v1.LogCursor
	for pageNumber := 0; ; pageNumber++ {
		if pageNumber > 1024 {
			t.Fatal("quota fixture page bound exceeded")
		}
		page, err := s.harness.Client().QuotaLogs(s.ctx, s.container, s.attempt, after, 3)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(page.Status, completion.Status) {
			t.Fatal("held/final quota state changed between public observations")
		}
		out.Pages = append(out.Pages, page)
		for _, f := range page.Frames {
			if f.Stream == "stdout" {
				out.Stdout = append(out.Stdout, f.Payload...)
			} else {
				out.Stderr = append(out.Stderr, f.Payload...)
			}
		}
		if !page.HasMore {
			break
		}
		if page.NextCursor == after {
			t.Fatal("quota page made no progress")
		}
		after = page.NextCursor
	}
	writeRootfulM5OutputEvidence(t, root, label+"-quota", out)
	writeRootfulM5QuotaRaw(t, root, label+"-stdout.raw", out.Stdout)
	writeRootfulM5QuotaRaw(t, root, label+"-stderr.raw", out.Stderr)
	return out
}

// waitRootfulM5QuotaActive waits until all complete-case bytes are durably
// retained, or a truncation marker is durable, while the nonce gate holds exit.
func waitRootfulM5QuotaActive(t *testing.T, s *rootfulM5Scenario, root, mode string, ready rootfulM5QuotaReady) rootfulM5QuotaObservation {
	t.Helper()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		v, err := s.harness.Client().GetQuotaLogCompletion(s.ctx, s.container, s.attempt)
		if err != nil {
			t.Fatal(err)
		}
		match := mode == "c" && v.Status.State == v1.QuotaLogUnsealed && v.Status.Retained.StdoutBytes == uint64(ready.facts.StdoutWritten) && v.Status.Retained.StderrBytes == uint64(ready.facts.StderrWritten)
		if mode == "t" {
			match = v.Status.State == v1.QuotaLogTruncatedUnsealed && v.Status.Dropped != nil && !v.Status.Dropped.CountsExact
		}
		if match {
			out := readRootfulM5Quota(t, s, root, "active")
			validateRootfulM5QuotaOutput(t, out, ready, false)
			return out
		}
		if v.Status.State == v1.QuotaLogFinalComplete || v.Status.State == v1.QuotaLogFinalTruncated {
			t.Fatal("probe exited before nonce release")
		}
		select {
		case <-s.ctx.Done():
			t.Fatal(s.ctx.Err())
		case <-ticker.C:
		}
	}
}

// validateRootfulM5QuotaOutput compares actual retained binary prefixes and
// final exact losses against independent known probe totals, not frame counts alone.
func validateRootfulM5QuotaOutput(t *testing.T, v rootfulM5QuotaObservation, ready rootfulM5QuotaReady, final bool) {
	t.Helper()
	status := v.Completion.Status
	if status.OutputSpoolLimitBytes != rootfulM5QuotaLimit || status.EncodedSpoolBytes > uint64(rootfulM5QuotaLimit) || status.Retained.StdoutBytes != uint64(len(v.Stdout)) || status.Retained.StderrBytes != uint64(len(v.Stderr)) {
		t.Fatal("public quota size/inventory differs")
	}
	for _, stream := range []struct {
		bytes       []byte
		total, seed int
	}{{v.Stdout, ready.facts.StdoutWritten, 7}, {v.Stderr, ready.facts.StderrWritten, 199}} {
		if len(stream.bytes) > stream.total || !bytes.Equal(stream.bytes, rootfulM5OutputBytes(len(stream.bytes), stream.seed)) {
			t.Fatal("binary prefix was lost, transcoded or fabricated")
		}
	}
	if ready.facts.Mode == "c" {
		if len(v.Stdout) != ready.facts.StdoutWritten || len(v.Stderr) != ready.facts.StderrWritten {
			t.Fatal("complete fixture lost output")
		}
		if !final && status.Dropped != nil {
			t.Fatal("unsealed observation invented no-loss counts")
		}
	}
	if final {
		if status.Dropped == nil || !status.Dropped.CountsExact || status.Dropped.StdoutBytesLowerBound != uint64(ready.facts.StdoutWritten-len(v.Stdout)) || status.Dropped.StderrBytesLowerBound != uint64(ready.facts.StderrWritten-len(v.Stderr)) {
			t.Fatal("final dropped counts do not account for every written byte")
		}
	}
	if ready.facts.Mode == "t" && (len(v.Stdout) == 0 || len(v.Stderr) != 0 || status.Dropped == nil) {
		t.Fatal("stdout overflow did not stop both streams sharing the quota")
	}
}

// assertRootfulM5QuotaRejectedSelectors records actual remote precondition
// errors for legacy endpoints and wrong-Attempt reads; no fallback is attempted.
func assertRootfulM5QuotaRejectedSelectors(t *testing.T, s *rootfulM5Scenario, root string) {
	t.Helper()
	failures := map[string]any{}
	for name, call := range map[string]func() error{
		"legacy_logs":       func() error { _, err := s.harness.Client().Logs(s.ctx, s.container, s.attempt, "", 3); return err },
		"legacy_completion": func() error { _, err := s.harness.Client().GetLogCompletion(s.ctx, s.container, s.attempt); return err },
		"foreign_attempt_page": func() error {
			_, err := s.harness.Client().QuotaLogs(s.ctx, s.container, s.attempt+"-foreign", "", 3)
			return err
		},
		"foreign_attempt_completion": func() error {
			_, err := s.harness.Client().GetQuotaLogCompletion(s.ctx, s.container, s.attempt+"-foreign")
			return err
		},
	} {
		remote, err := rootfulM5RemoteFailure(call(), http.StatusPreconditionFailed, v1.CodeFailedPrecondition, "")
		if err != nil {
			t.Fatal(err)
		}
		failures[name] = remote
	}
	writeRootfulM5OutputEvidence(t, root, "rejected-selectors", failures)
}

// rootfulM5QuotaRawLog is an independent wire decode of the complete encoded
// spool; the suite does not use Store or Reader to manufacture raw file facts.
type rootfulM5QuotaRawLog struct {
	Header            logstore.QuotaPolicyRecord      `json:"header"`
	Truncation        *logstore.QuotaTruncationRecord `json:"truncation,omitempty"`
	Final             *logstore.QuotaFinalRecord      `json:"final,omitempty"`
	Inventory         logstore.QuotaInventory         `json:"inventory"`
	EncodedSpoolBytes uint64                          `json:"encoded_spool_bytes"`
	Frames            []v1.LogFrame                   `json:"frames"`
}

// decodeRootfulM5QuotaRaw validates each length/complement/hash/commit, all data
// bytes and three-control grammar against external config and terminal authority.
// It never opens, repairs, seals, or adopts policy from the encoded log.
func decodeRootfulM5QuotaRaw(raw []byte, binding logstore.QuotaBinding, terminal *logstore.SealRequest) (rootfulM5QuotaRawLog, error) {
	out := rootfulM5QuotaRawLog{Frames: []v1.LogFrame{}}
	if err := binding.Validate(); err != nil {
		return out, err
	}
	if len(raw) == 0 || int64(len(raw)) > binding.Policy.MaxSpoolBytes {
		return out, errors.New("raw spool exceeds fixed policy or is empty")
	}
	var headerSHA string
	controls := 0
	controlBytes := 0
	for offset := 0; offset < len(raw); {
		if len(raw)-offset < 96 || out.Final != nil {
			return out, errors.New("partial or post-final raw record")
		}
		prefix := raw[offset : offset+48]
		length := binary.BigEndian.Uint64(prefix[:8])
		if binary.BigEndian.Uint64(prefix[8:16]) != ^length || length < 8 || length > uint64(68+256+outputquota.MaxPayloadBytes) || length > uint64(len(raw)-offset-88) {
			return out, errors.New("raw record length invalid")
		}
		end := offset + 48 + int(length) + 40
		body := raw[offset+48 : end-40]
		commit := raw[end-40 : end]
		hash := sha256.New()
		_, _ = hash.Write(prefix[:16])
		_, _ = hash.Write(body)
		digest := hash.Sum(nil)
		if string(body[:4]) != "MDLG" || !bytes.Equal(prefix[16:], digest) || string(commit[:8]) != "MDLGCMT1" || !bytes.Equal(commit[8:], digest) {
			return out, errors.New("raw record checksum/commit invalid")
		}
		schema := binary.BigEndian.Uint32(body[4:8])
		if schema == 3 {
			controls++
			controlBytes += end - offset
			if controls > 3 || end-offset > 16<<10 || controlBytes > 64<<10 {
				return out, errors.New("raw controls exceed reserved budget")
			}
			var route struct {
				Kind string `json:"kind"`
			}
			if err := json.Unmarshal(body[8:], &route); err != nil {
				return out, err
			}
			var value any
			switch route.Kind {
			case "policy":
				var v logstore.QuotaPolicyRecord
				if err := strictjson.Decode(body[8:], &v); err != nil {
					return out, err
				}
				if err := v.Validate(); err != nil {
					return out, err
				}
				if offset != 0 || v.Binding != binding {
					return out, errors.New("raw policy differs from config")
				}
				out.Header = v
				headerSHA = fmt.Sprintf("%x", sha256.Sum256(raw[:end]))
				value = v
			case "truncated":
				var v logstore.QuotaTruncationRecord
				if err := strictjson.Decode(body[8:], &v); err != nil {
					return out, err
				}
				sum := v.ChecksumSHA256
				v.ChecksumSHA256 = ""
				encoded, err := json.Marshal(v)
				got := fmt.Sprintf("%x", sha256.Sum256(encoded))
				v.ChecksumSHA256 = sum
				if err != nil || sum != got || v.SchemaVersion != 3 || out.Header.SchemaVersion != 3 || out.Truncation != nil || v.HeaderSHA256 != headerSHA || v.Inventory != out.Inventory || v.PrefixBytes != uint64(offset) || v.PrefixSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw[:offset])) || v.FirstDroppedBytes == 0 || !v.FirstDroppedStream.Valid() {
					return out, errors.New("raw truncation lacks exact prefix authority")
				}
				overhead := uint64(156 + len(binding.Identity.ContainerID) + len(binding.Identity.AttemptID))
				if uint64(binding.Policy.MaxSpoolBytes-binding.Policy.ControlReserveBytes)-out.Inventory.EncodedDataBytes > overhead {
					return out, errors.New("raw marker appeared before data budget exhausted")
				}
				out.Truncation = &v
				value = v
			case "final":
				var v logstore.QuotaFinalRecord
				if err := strictjson.Decode(body[8:], &v); err != nil {
					return out, err
				}
				if terminal == nil {
					return out, errors.New("unexpected final before nonce release")
				}
				if err := v.ValidateFor(*terminal); err != nil {
					return out, err
				}
				if out.Header.SchemaVersion != 3 || v.HeaderSHA256 != headerSHA || v.Inventory != out.Inventory || v.PrefixBytes != uint64(offset) || v.PrefixSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw[:offset])) || end != len(raw) || (out.Truncation == nil) != (v.State == "complete") {
					return out, errors.New("raw final does not describe complete prefix")
				}
				if marker := out.Truncation; marker != nil {
					dropped := v.StdoutDroppedBytes
					if marker.FirstDroppedStream == logstore.StreamStderr {
						dropped = v.StderrDroppedBytes
					}
					if dropped < marker.FirstDroppedBytes {
						return out, errors.New("raw final dropped count is below durable first-drop marker")
					}
				}
				out.Final = &v
				value = v
			default:
				return out, errors.New("unknown raw control")
			}
			canonical, err := json.Marshal(value)
			var compact bytes.Buffer
			if err != nil {
				return out, err
			}
			if err := json.Compact(&compact, body[8:]); err != nil || !bytes.Equal(canonical, compact.Bytes()) {
				return out, errors.New("raw control omitted or changed canonical typed fields")
			}
		} else if schema == 1 {
			if out.Header.SchemaVersion != 3 || out.Truncation != nil || len(body) < 68 {
				return out, errors.New("data outside policy/data phase")
			}
			c, a, p := int(binary.BigEndian.Uint16(body[8:10])), int(binary.BigEndian.Uint16(body[10:12])), int(binary.BigEndian.Uint32(body[32:36]))
			if c < 1 || a < 1 || c > 128 || a > 128 || p < 1 || p > 32768 || 68+c+a+p != len(body) || !bytes.Equal(body[13:16], []byte{0, 0, 0}) {
				return out, errors.New("raw data lengths/reserved bytes invalid")
			}
			stream := "stdout"
			if body[12] == 2 {
				stream = "stderr"
			} else if body[12] != 1 {
				return out, errors.New("raw stream invalid")
			}
			payload := append([]byte(nil), body[68+c+a:]...)
			payloadSHA := sha256.Sum256(payload)
			if !bytes.Equal(body[36:68], payloadSHA[:]) {
				return out, errors.New("raw payload hash differs")
			}
			frame := v1.LogFrame{ContainerID: string(body[68 : 68+c]), AttemptID: string(body[68+c : 68+c+a]), Stream: stream, Cursor: binary.BigEndian.Uint64(body[16:24]), Sequence: binary.BigEndian.Uint64(body[24:32]), Payload: payload, PayloadSHA256: hex.EncodeToString(payloadSHA[:])}
			if err := frame.Validate(); err != nil {
				return out, err
			}
			if frame.ContainerID != string(binding.Identity.ContainerID) || frame.AttemptID != string(binding.Identity.AttemptID) || frame.Cursor != uint64(out.Inventory.FinalCursor)+1 {
				return out, errors.New("raw data identity/cursor differs")
			}
			sequence, count := &out.Inventory.StdoutSequence, &out.Inventory.StdoutBytes
			if stream == "stderr" {
				sequence, count = &out.Inventory.StderrSequence, &out.Inventory.StderrBytes
			}
			if frame.Sequence != *sequence+1 {
				return out, errors.New("raw stream sequence differs")
			}
			*sequence = frame.Sequence
			*count += uint64(p)
			out.Inventory.FinalCursor = logstore.Cursor(frame.Cursor)
			out.Inventory.EncodedDataBytes += uint64(end - offset)
			if out.Inventory.EncodedDataBytes > uint64(binding.Policy.MaxSpoolBytes-binding.Policy.ControlReserveBytes) {
				return out, errors.New("raw data exceeded shared encoded budget")
			}
			out.Frames = append(out.Frames, frame)
		} else {
			return out, errors.New("unsupported raw log schema")
		}
		offset = end
	}
	if out.Header.SchemaVersion != 3 || (terminal != nil && out.Final == nil) {
		return out, errors.New("missing policy or terminal final")
	}
	out.EncodedSpoolBytes = uint64(len(raw))
	return out, nil
}

// compareRootfulM5QuotaRaw checks exact public frame bytes/order and all
// retained/loss counts against the independently decoded raw encoded spool.
func compareRootfulM5QuotaRaw(raw rootfulM5QuotaRawLog, public rootfulM5QuotaObservation) error {
	wantState := v1.QuotaLogUnsealed
	if raw.Truncation != nil {
		wantState = v1.QuotaLogTruncatedUnsealed
	}
	if raw.Final != nil {
		wantState = v1.QuotaLogFinalComplete
		if raw.Truncation != nil {
			wantState = v1.QuotaLogFinalTruncated
		}
	}
	if public.Completion.Status.State != wantState {
		return errors.New("public state differs from actual raw control phase")
	}
	frames := []v1.LogFrame{}
	for _, page := range public.Pages {
		frames = append(frames, page.Frames...)
	}
	if !reflect.DeepEqual(frames, raw.Frames) {
		return errors.New("public frames differ from raw spool")
	}
	s := public.Completion.Status
	v := raw.Inventory
	cursor, err := v1.ParseLogCursor(s.Retained.Cursor, public.Completion.ContainerID, public.Completion.AttemptID)
	if err != nil || cursor != uint64(v.FinalCursor) || s.Retained.StdoutSequence != v.StdoutSequence || s.Retained.StderrSequence != v.StderrSequence || s.Retained.StdoutBytes != v.StdoutBytes || s.Retained.StderrBytes != v.StderrBytes || s.Retained.EncodedDataBytes != v.EncodedDataBytes || s.EncodedSpoolBytes != raw.EncodedSpoolBytes || s.OutputSpoolLimitBytes != raw.Header.Binding.Policy.MaxSpoolBytes {
		return errors.New("public quota inventory differs from raw")
	}
	if raw.Final != nil {
		if s.Dropped == nil || s.Dropped.CountsExact != raw.Final.DroppedCountsExact || s.Dropped.StdoutBytesLowerBound != raw.Final.StdoutDroppedBytes || s.Dropped.StderrBytesLowerBound != raw.Final.StderrDroppedBytes {
			return errors.New("public final loss differs from raw")
		}
	} else if raw.Truncation != nil {
		want := &v1.QuotaLogDroppedCounts{}
		if raw.Truncation.FirstDroppedStream == logstore.StreamStdout {
			want.StdoutBytesLowerBound = raw.Truncation.FirstDroppedBytes
		} else {
			want.StderrBytesLowerBound = raw.Truncation.FirstDroppedBytes
		}
		if !reflect.DeepEqual(s.Dropped, want) {
			return errors.New("public active marker lower bound differs from raw")
		}
	} else if s.Dropped != nil {
		return errors.New("public no-marker observation invents loss counts")
	}
	return nil
}

// captureRootfulM5QuotaState preserves one current checksummed commit and
// checks the exact active resource identity or explicitly empty final graph.
func captureRootfulM5QuotaState(t *testing.T, s *rootfulM5Scenario, root, label string, empty bool) state.ContainerAttemptRecord {
	t.Helper()
	raw, _, err := readRootfulM5HistoryFile(s.harness.config.statePath)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := decodeRootfulCurrentState(raw)
	if err != nil {
		t.Fatal(err)
	}
	var pairs []state.ContainerAttemptRecord
	var sandboxes []state.SandboxRecord
	if err := strictjson.Decode(fields["container_attempts"], &pairs); err != nil {
		t.Fatal(err)
	}
	if err := strictjson.Decode(fields["sandboxes"], &sandboxes); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"images", "network_allocations", "workspaces", "workspace_attachments"} {
		var values []json.RawMessage
		if err := strictjson.Decode(fields[name], &values); err != nil || len(values) != 0 {
			t.Fatalf("unexpected %s resource: %v", name, err)
		}
	}
	writeRootfulM5QuotaRaw(t, root, label+"-state.json", raw)
	if empty {
		if len(pairs) != 0 || len(sandboxes) != 0 {
			t.Fatal("final state still contains runtime resources")
		}
		return state.ContainerAttemptRecord{}
	}
	if len(pairs) != 1 || len(sandboxes) != 1 || string(pairs[0].ContainerAttempt.Container.ID) != s.container || string(pairs[0].ContainerAttempt.Attempt.ID) != s.attempt || string(sandboxes[0].Sandbox.ID) != s.sandbox || pairs[0].ContainerAttempt.Container.Spec.Limits.OutputSpoolLimitBytes == nil || *pairs[0].ContainerAttempt.Container.Spec.Limits.OutputSpoolLimitBytes != rootfulM5QuotaLimit {
		t.Fatal("raw state lost canonical quota resource binding")
	}
	return pairs[0]
}

// rootfulM5QuotaHeldNamespace pins an already verified exact namespace so inode
// reuse cannot turn deletion checks into a false pass or a later false failure.
type rootfulM5QuotaHeldNamespace struct {
	file     *os.File
	evidence isolation.NamespaceEvidence
	device   uint64
}

// holdRootfulM5QuotaNamespaces obtains nsfs descriptors only through a restored
// strong live owner and closes temporary process/namespace handles before return.
func holdRootfulM5QuotaNamespaces(t *testing.T, ctx context.Context, p isolation.ProcessEvidence, kinds []isolation.NamespaceType) []*rootfulM5QuotaHeldNamespace {
	t.Helper()
	owner, err := isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), p)
	if err != nil {
		t.Fatal(err)
	}
	var held []*rootfulM5QuotaHeldNamespace
	for _, kind := range kinds {
		h, err := isolation.OpenNamespaceHandle(ctx, owner, kind)
		if err != nil {
			_ = owner.Close()
			t.Fatal(err)
		}
		fd, evidence, dupErr := h.Duplicate(ctx)
		if err := errors.Join(dupErr, h.Close()); err != nil {
			if fd >= 0 {
				_ = unix.Close(fd)
			}
			_ = owner.Close()
			t.Fatal(err)
		}
		f := os.NewFile(uintptr(fd), "quota-held-namespace")
		var st unix.Stat_t
		var fs unix.Statfs_t
		if err := errors.Join(unix.Fstat(fd, &st), unix.Fstatfs(fd, &fs)); err != nil || st.Ino != evidence.Inode || fs.Type != unix.NSFS_MAGIC {
			_ = f.Close()
			_ = owner.Close()
			t.Fatalf("held namespace identity: %v", err)
		}
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			_ = f.Close()
			_ = owner.Close()
			t.Fatalf("held namespace lacks cloexec: %v", err)
		}
		item := &rootfulM5QuotaHeldNamespace{file: f, evidence: evidence, device: uint64(st.Dev)}
		t.Cleanup(func() {
			if item.file != nil {
				if err := item.file.Close(); err != nil {
					t.Error(err)
				}
				item.file = nil
			}
		})
		held = append(held, item)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	return held
}

// captureRootfulM5QuotaHistory validates real v5 config/terminal/log and v1 keeper
// history, retaining exact namespace references until public inverse operations finish.
func captureRootfulM5QuotaHistory(t *testing.T, s *rootfulM5Scenario, root string, public rootfulM5QuotaObservation) ([]rootfulM5OwnerHistory, []*rootfulM5QuotaHeldNamespace) {
	t.Helper()
	pair := captureRootfulM5QuotaState(t, s, root, "history", false)
	var history []rootfulM5OwnerHistory
	var held []*rootfulM5QuotaHeldNamespace
	for _, role := range []struct {
		mode   shim.Mode
		op, id string
		kind   operation.TargetKind
		kinds  []isolation.NamespaceType
	}{
		{shim.ModeKeeper, s.ops.createSandbox, s.sandbox, operation.TargetSandbox, []isolation.NamespaceType{isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork}},
		{shim.ModeInit, s.ops.createContainer, s.container, operation.TargetContainer, []isolation.NamespaceType{isolation.NamespacePID, isolation.NamespaceMount}},
	} {
		owner, err := ownership.NewOwnerKey(operation.OperationID(role.op), operation.Target{Kind: role.kind, ID: role.id}, domain.InitialGeneration)
		if err != nil {
			t.Fatal(err)
		}
		directory := filepath.Join(s.harness.config.runtimeRoot, "owners", owner.Token)
		paths := slim.ArtifactPaths{OwnerRoot: directory, Config: filepath.Join(directory, "shim.json"), LaunchJournal: filepath.Join(directory, "launch.json"), ControlSocket: filepath.Join(directory, "control.sock"), Terminal: filepath.Join(directory, "terminal.json"), Log: filepath.Join(directory, "workload.log")}
		if err := paths.ValidateFor(s.harness.config.runtimeRoot, owner); err != nil {
			t.Fatal(err)
		}
		config, err := shim.LoadRuntimeConfig(paths.Config)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := shim.RuntimeConfigEvidence(config)
		if err != nil || config.WrapperEvidence != digest || config.Owner != owner || config.Mode != role.mode || string(config.SandboxID) != s.sandbox || config.ControlSocket != paths.ControlSocket {
			t.Fatalf("quota history config binding: %v", err)
		}
		files := []string{paths.Config, paths.LaunchJournal}
		var terminal shim.TerminalRecord
		if role.mode == shim.ModeInit {
			binding, err := shim.RuntimeOutputQuotaBinding(config)
			if err != nil || binding == nil || config.SchemaVersion != 5 || string(config.ContainerID) != s.container || string(config.AttemptID) != s.attempt || config.TerminalPath != paths.Terminal || config.LogPath != paths.Log || !reflect.DeepEqual(config.Process.Argv, s.process.Argv) || !reflect.DeepEqual(config.Process.Security, rootfulM5DomainSecurity(s.process.Security)) {
				t.Fatalf("quota init policy/paths/Attempt changed: %v", err)
			}
			matched := 0
			for _, receipt := range pair.HostResources {
				if receipt.Kind == ownership.KindInitProcess {
					if err := receipt.Validate(); err != nil || !receipt.Adopted || receipt.Owner != owner || receipt.Attributes["wrapper_evidence_sha256"] != config.WrapperEvidence {
						t.Fatalf("durable init receipt differs from retained config: %v", err)
					}
					matched++
				}
			}
			if matched != 1 {
				t.Fatal("missing unique adopted init receipt")
			}
			terminalStore, err := shim.NewFileTerminalStore(paths.Terminal)
			if err != nil {
				t.Fatal(err)
			}
			var found bool
			terminal, found, err = terminalStore.Load()
			if err != nil || !found || terminal.Owner != owner || terminal.ContainerID != config.ContainerID || terminal.AttemptID != config.AttemptID || terminal.WrapperEvidence != config.WrapperEvidence || terminal.Reason != shim.TerminalChildExit || terminal.ChildExit == nil || terminal.Outcome.ExitCode == nil || *terminal.Outcome.ExitCode != 23 || terminal.Outcome.Signal != "" {
				t.Fatalf("quota natural terminal differs: %+v %v", terminal, err)
			}
			raw, _, err := readRootfulM5HistoryFile(paths.Log)
			if err != nil {
				t.Fatal(err)
			}
			request := logstore.SealRequest{Owner: owner, Identity: binding.Identity, WrapperEvidenceSHA256: config.WrapperEvidence, TerminalSHA256: terminal.ChecksumSHA256}
			decoded, err := decodeRootfulM5QuotaRaw(raw, *binding, &request)
			if err != nil {
				t.Fatal(err)
			}
			if err := compareRootfulM5QuotaRaw(decoded, public); err != nil {
				t.Fatal(err)
			}
			activeRaw, err := os.ReadFile(filepath.Join(root, "active-workload.log.raw"))
			if err != nil || decoded.Final.PrefixBytes != uint64(len(activeRaw)) || !bytes.HasPrefix(raw, activeRaw) || decoded.Final.PrefixSHA256 != fmt.Sprintf("%x", sha256.Sum256(activeRaw)) {
				t.Fatalf("final did not preserve the exact fully written active prefix: %v", err)
			}
			writeRootfulM5QuotaRaw(t, root, "workload.log.raw", raw)
			writeRootfulM5OutputEvidence(t, root, "raw-controls", decoded)
			files = append(files, paths.Terminal, paths.Log)
		} else if config.SchemaVersion != shim.SchemaVersion || config.OutputSpoolLimitBytes != nil || config.EffectiveOutputQuota != nil || config.OutputQuotaSHA256 != "" {
			t.Fatal("keeper acquired quota or changed version")
		}
		item := rootfulM5OwnerHistory{paths: paths, files: map[string]os.FileInfo{}, digests: map[string][sha256.Size]byte{}}
		for _, path := range files {
			raw, info, err := readRootfulM5HistoryFile(path)
			if err != nil {
				t.Fatal(err)
			}
			item.files[path] = info
			item.digests[path] = sha256.Sum256(raw)
			writeRootfulM5QuotaRaw(t, root, string(role.mode)+"-"+filepath.Base(path)+".raw", raw)
			if path == paths.LaunchJournal {
				journal, err := decodeRootfulM5Launch(raw, config)
				if err != nil {
					t.Fatal(err)
				}
				item.process = *journal.ProcessEvidence
			}
		}
		namespaces := holdRootfulM5QuotaNamespaces(t, s.ctx, item.process, role.kinds)
		held = append(held, namespaces...)
		for _, ns := range namespaces {
			item.namespaces = append(item.namespaces, ns.evidence)
		}
		writeRootfulM5OutputEvidence(t, root, string(role.mode)+"-namespaces", item.namespaces)
		history = append(history, item)
	}
	return history, held
}

// finishRootfulM5Quota uses only public inverses, then proves active resource
// absence while held namespaces prevent inode reuse; immutable history remains.
func finishRootfulM5Quota(t *testing.T, s *rootfulM5Scenario, manager *cgroupv2.Manager, root string, history []rootfulM5OwnerHistory, held []*rootfulM5QuotaHeldNamespace) {
	t.Helper()
	c := s.harness.Client()
	deleted, err := c.DeleteContainer(s.ctx, s.ops.deleteContainer, s.container)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "container-deleted", deleted)
	for name, call := range map[string]func() error{
		"quota_page":       func() error { _, err := c.QuotaLogs(s.ctx, s.container, s.attempt, "", 3); return err },
		"quota_completion": func() error { _, err := c.GetQuotaLogCompletion(s.ctx, s.container, s.attempt); return err },
		"wait":             func() error { _, err := c.WaitContainer(s.ctx, s.container, s.attempt, 0); return err },
	} {
		remote, err := rootfulM5RemoteFailure(call(), http.StatusNotFound, v1.CodeNotFound, "")
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5OutputEvidence(t, root, "deleted-"+name, remote)
	}
	stopped, err := c.StopSandbox(s.ctx, s.ops.stopSandbox, s.sandbox)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "sandbox-stopped", stopped)
	removed, err := c.DeleteSandbox(s.ctx, s.ops.deleteSandbox, s.sandbox)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "sandbox-deleted", removed)
	listed, err := c.ListSandboxes(s.ctx)
	if err != nil || len(listed.Sandboxes) != 0 {
		t.Fatalf("Sandbox residue: %v", err)
	}
	writeRootfulM5OutputEvidence(t, root, "sandboxes-final", listed)
	assertRootfulOperationEvents(t, c, s.ops.required(false))
	for _, id := range s.ops.required(false) {
		op, err := c.GetOperation(s.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5OutputEvidence(t, root, id, op)
	}
	var after v1.ResumeToken
	for pageIndex := 0; ; pageIndex++ {
		events, err := c.Events(s.ctx, after, 500)
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5OutputEvidence(t, root, fmt.Sprintf("events-%d", pageIndex), events)
		if !events.HasMore {
			break
		}
		if events.NextResumeToken == after || pageIndex >= 32 {
			t.Fatal("event pagination made no progress")
		}
		after = events.NextResumeToken
	}
	captureRootfulM5QuotaState(t, s, root, "final", true)
	assertRootfulCgroupsAbsent(t, manager, s.sandbox, s.attempt)
	owners, err := os.ReadDir(filepath.Join(s.harness.config.runtimeRoot, "owners"))
	if err != nil || len(owners) != len(history) {
		t.Fatalf("unexpected retained owner inventory: %v", err)
	}
	wanted := map[string]bool{}
	for _, h := range history {
		wanted[filepath.Base(h.paths.OwnerRoot)] = true
		if err := validateRootfulM5HistoryDirectory(h); err != nil {
			t.Fatal(err)
		}
		if err := requireRootfulM5ProcessAbsent("/proc", h.process); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range owners {
		if !wanted[entry.Name()] {
			t.Fatal("foreign runtime owner remains")
		}
	}
	assertRootfulM5QuotaNamespaceRefs(t, s.ctx, root, held)
	for _, ns := range held {
		if err := ns.file.Close(); err != nil {
			ns.file = nil
			t.Fatal(err)
		}
		ns.file = nil
	}
	if err := s.harness.Stop(s.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(s.harness.config.socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("daemon UDS remains: %v", err)
	}
	assertRootfulM5QuotaMountsAbsent(t, filepath.Dir(filepath.Dir(s.harness.config.runtimeRoot)), root, "mountinfo-clean.raw")
	captureRootfulM5QuotaProcesses(t, s.ctx, root, s.harness.config.shimPath)
	if err := requireEmptyRootfulCgroupRoot(s.harness.config.cgroupRoot); err != nil {
		t.Fatal(err)
	}
	s.cleaned = true
	writeRootfulM5OutputEvidence(t, root, "cleanup", map[string]any{"owner_count": len(history), "namespace_count": len(held), "cgroup_root": s.harness.config.cgroupRoot, "runtime_root": s.harness.config.runtimeRoot, "no_active_resources": true})
}

// assertRootfulM5QuotaNamespaceRefs scans every visible task's membership and
// FD links while exact nsfs handles remain held. Only those exact scanner FDs
// may refer to the namespaces; all original observations are retained for audit.
func assertRootfulM5QuotaNamespaceRefs(t *testing.T, ctx context.Context, root string, held []*rootfulM5QuotaHeldNamespace) {
	t.Helper()
	wanted := map[string]bool{}
	allowed := map[string]string{}
	proofs := []map[string]any{}
	for _, ns := range held {
		if ns.file == nil {
			t.Fatal("lost held namespace")
		}
		fd := int(ns.file.Fd())
		var st unix.Stat_t
		var fs unix.Statfs_t
		if err := errors.Join(unix.Fstat(fd, &st), unix.Fstatfs(fd, &fs)); err != nil || st.Ino != ns.evidence.Inode || uint64(st.Dev) != ns.device || fs.Type != unix.NSFS_MAGIC {
			t.Fatalf("held namespace changed: %v", err)
		}
		kind := string(ns.evidence.Type)
		if ns.evidence.Type == isolation.NamespaceMount {
			kind = "mnt"
		}
		if ns.evidence.Type == isolation.NamespaceNetwork {
			kind = "net"
		}
		target := fmt.Sprintf("%s:[%d]", kind, ns.evidence.Inode)
		wanted[target] = true
		allowed[strconv.Itoa(fd)] = target
		proofs = append(proofs, map[string]any{"fd": fd, "device": ns.device, "evidence": ns.evidence, "target": target})
	}
	refs := []map[string]string{}
	processes, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range processes {
		if _, err := strconv.ParseUint(p.Name(), 10, 32); err != nil {
			continue
		}
		tasks, err := os.ReadDir(filepath.Join("/proc", p.Name(), "task"))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, task := range tasks {
			for _, kind := range []string{"ns", "fd"} {
				if err := ctx.Err(); err != nil {
					t.Fatal(err)
				}
				dir := filepath.Join("/proc", p.Name(), "task", task.Name(), kind)
				entries, err := os.ReadDir(dir)
				if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, entry := range entries {
					path := filepath.Join(dir, entry.Name())
					target, err := os.Readlink(path)
					if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
					if len(refs) >= 65536 {
						t.Fatal("namespace inventory exceeds fixture bound")
					}
					refs = append(refs, map[string]string{"path": path, "target": target})
					if wanted[target] && !(p.Name() == strconv.Itoa(os.Getpid()) && kind == "fd" && allowed[entry.Name()] == target) {
						t.Fatalf("owned namespace remains referenced: %s -> %s", path, target)
					}
				}
			}
		}
	}
	writeRootfulM5OutputEvidence(t, root, "namespace-reference-inventory", map[string]any{"scanner_pid": os.Getpid(), "held": proofs, "references": refs})
}

// assertRootfulM5QuotaMountsAbsent retains full raw mountinfo and rejects every
// managed descendant mount without ignoring a prefix or relying on directory emptiness.
func assertRootfulM5QuotaMountsAbsent(t *testing.T, workRoot, root, label string) {
	t.Helper()
	raw := readRootfulM5WorkspaceText(t, "/proc/self/mountinfo")
	writeRootfulM5QuotaRaw(t, root, label, []byte(raw))
	for _, m := range parseRootfulM5WorkspaceMountInfo(t, raw) {
		if strings.HasPrefix(m.target, workRoot+"/") {
			t.Fatalf("quota WorkRoot mount remains: %s", m.target)
		}
	}
}

// captureRootfulM5QuotaProcesses records raw command lines, rejecting exact probe
// argv0 or the configured shim regardless of mode; embedded test needles cannot
// impersonate an executing workload, and disappearing proc entries alone may skip.
func captureRootfulM5QuotaProcesses(t *testing.T, ctx context.Context, root, shimPath string) {
	t.Helper()
	rows := []map[string]any{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	pid1 := false
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join("/proc", entry.Name(), "cmdline")
		file, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(file, (64<<10)+1))
		if err := errors.Join(readErr, file.Close()); err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
				continue
			}
			t.Fatal(err)
		}
		if len(raw) > 64<<10 || (len(raw) > 0 && raw[len(raw)-1] != 0) {
			t.Fatal("incomplete proc command line")
		}
		if pid == 1 {
			pid1 = true
		}
		if len(raw) > 0 {
			argv := bytes.Split(raw[:len(raw)-1], []byte{0})
			if len(argv) == 0 || len(argv[0]) == 0 {
				t.Fatal("empty executable argv0")
			}
			if string(argv[0]) == rootfulM5QuotaProbePath || string(argv[0]) == shimPath {
				t.Fatalf("quota workload/shim remains: PID %d argv0 %s", pid, argv[0])
			}
		}
		rows = append(rows, map[string]any{"pid": pid, "cmdline": raw})
	}
	if !pid1 {
		t.Fatal("process inventory did not observe PID1")
	}
	writeRootfulM5OutputEvidence(t, root, "process-inventory", rows)
}

// captureRootfulM5QuotaActiveLog independently binds the live policy/marker to
// exact config authority while the probe still awaits its scenario release.
func captureRootfulM5QuotaActiveLog(t *testing.T, s *rootfulM5Scenario, root string, public rootfulM5QuotaObservation) {
	t.Helper()
	owner, err := ownership.NewOwnerKey(operation.OperationID(s.ops.createContainer), operation.Target{Kind: operation.TargetContainer, ID: s.container}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(s.harness.config.runtimeRoot, "owners", owner.Token)
	config, err := shim.LoadRuntimeConfig(filepath.Join(directory, "shim.json"))
	if err != nil {
		t.Fatal(err)
	}
	binding, err := shim.RuntimeOutputQuotaBinding(config)
	if err != nil || binding == nil || binding.Owner != owner || string(binding.Identity.AttemptID) != s.attempt || config.LogPath != filepath.Join(directory, "workload.log") {
		t.Fatalf("active quota config binding: %v", err)
	}
	raw, _, err := readRootfulM5HistoryFile(config.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeRootfulM5QuotaRaw(raw, *binding, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := compareRootfulM5QuotaRaw(decoded, public); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5QuotaRaw(t, root, "active-workload.log.raw", raw)
	writeRootfulM5OutputEvidence(t, root, "active-raw-controls", decoded)
}

// TestRootfulM5OutputQuotaRawFixtures runs without root or namespaces: real Store
// bytes and Reader snapshots exercise the independent acceptance decoder through
// all four states. Owner/config/terminal digests here are explicitly synthetic.
func TestRootfulM5OutputQuotaRawFixtures(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		t.Run(fmt.Sprintf("truncated=%t", truncated), func(t *testing.T) {
			identity := logstore.Identity{ContainerID: "container-m5q-fixture", AttemptID: "attempt-m5q-fixture"}
			owner, err := ownership.NewOwnerKey("op-m5q-fixture", operation.Target{Kind: operation.TargetContainer, ID: string(identity.ContainerID)}, 1)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := outputquota.Resolve(rootfulM5QuotaLimit)
			if err != nil {
				t.Fatal(err)
			}
			policySHA, err := policy.EvidenceDigest()
			if err != nil {
				t.Fatal(err)
			}
			binding := logstore.QuotaBinding{Owner: owner, Identity: identity, WrapperEvidenceSHA256: strings.Repeat("a", 64), Policy: policy, PolicySHA256: policySHA}
			request := logstore.SealRequest{Owner: owner, Identity: identity, WrapperEvidenceSHA256: binding.WrapperEvidenceSHA256, TerminalSHA256: strings.Repeat("b", 64)}
			parent := t.TempDir()
			if err := os.Chmod(parent, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(parent, "workload.log")
			store, err := logstore.Open(path, identity, logstore.WithOutputQuota(binding))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if store != nil {
					if err := store.Close(); err != nil {
						t.Error(err)
					}
				}
			})
			stdout, stderr := make([]byte, 8193), make([]byte, 4097)
			if truncated {
				stdout, stderr = make([]byte, 8<<20), make([]byte, 8<<20)
			}
			for i := range stdout {
				stdout[i] = byte(i*31 + 7)
			}
			for i := range stderr {
				stderr[i] = byte(i*31 + 199)
			}
			outResult, err := store.Consume(logstore.StreamStdout, stdout)
			if err != nil {
				t.Fatal(err)
			}
			errResult, err := store.Consume(logstore.StreamStderr, stderr)
			if err != nil {
				t.Fatal(err)
			}
			reader, err := logstore.OpenQuotaReader(context.Background(), path, identity, binding)
			if err != nil {
				t.Fatal(err)
			}
			activeRaw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			active, err := decodeRootfulM5QuotaRaw(activeRaw, binding, nil)
			if err != nil || (active.Truncation != nil) != truncated || active.Final != nil {
				t.Fatalf("actual active wire: inventory=%+v marker=%t final=%t: %v", active.Inventory, active.Truncation != nil, active.Final != nil, err)
			}
			snapshot, err := reader.ReadQuotaSnapshot(context.Background(), 0, 100, nil)
			if err != nil {
				t.Fatal(err)
			}
			public := rootfulM5QuotaFixtureObservation(t, identity, snapshot)
			if err := compareRootfulM5QuotaRaw(active, public); err != nil {
				t.Fatal(err)
			}
			mode := "c"
			if truncated {
				mode = "t"
			}
			ready := rootfulM5QuotaReady{facts: rootfulM5QuotaFacts{Mode: mode, StdoutWritten: len(stdout), StderrWritten: len(stderr)}}
			validateRootfulM5QuotaOutput(t, public, ready, false)
			if _, err := decodeRootfulM5QuotaRaw(activeRaw, binding, &request); err == nil {
				t.Fatal("missing final accepted as complete")
			}
			wrong := binding
			wrong.WrapperEvidenceSHA256 = strings.Repeat("c", 64)
			if _, err := decodeRootfulM5QuotaRaw(activeRaw, wrong, nil); err == nil {
				t.Fatal("foreign config accepted")
			}
			finalization, err := store.FinalizeOutput(request)
			if err != nil || finalization.Quota == nil {
				t.Fatal(finalization, err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store = nil
			finalRaw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			final, err := decodeRootfulM5QuotaRaw(finalRaw, binding, &request)
			if err != nil || final.Final == nil || final.Final.StdoutDroppedBytes != outResult.DroppedBytes || final.Final.StderrDroppedBytes != errResult.DroppedBytes || !bytes.HasPrefix(finalRaw, activeRaw) || final.Final.PrefixBytes != uint64(len(activeRaw)) {
				t.Fatalf("actual final wire: inventory=%+v marker=%t final=%t: %v", final.Inventory, final.Truncation != nil, final.Final != nil, err)
			}
			snapshot, err = reader.ReadQuotaSnapshot(context.Background(), 0, 100, &request)
			if err != nil {
				t.Fatal(err)
			}
			public = rootfulM5QuotaFixtureObservation(t, identity, snapshot)
			if err := compareRootfulM5QuotaRaw(final, public); err != nil {
				t.Fatal(err)
			}
			validateRootfulM5QuotaOutput(t, public, ready, true)
			badPublic := public
			badPublic.Completion.Status.State = v1.QuotaLogUnsealed
			if compareRootfulM5QuotaRaw(final, badPublic) == nil {
				t.Fatal("public control state drift accepted")
			}
			badPublic = public
			badPublic.Completion.Status.EncodedSpoolBytes++
			if compareRootfulM5QuotaRaw(final, badPublic) == nil {
				t.Fatal("public encoded size drift accepted")
			}
			if _, err := decodeRootfulM5QuotaRaw(finalRaw, binding, nil); err == nil {
				t.Fatal("unbound final accepted")
			}
			wrongTerminal := request
			wrongTerminal.TerminalSHA256 = strings.Repeat("c", 64)
			if _, err := decodeRootfulM5QuotaRaw(finalRaw, binding, &wrongTerminal); err == nil {
				t.Fatal("foreign terminal accepted")
			}
			for _, cut := range []int{0, 1, 47, 55, len(finalRaw) - 1} {
				if _, err := decodeRootfulM5QuotaRaw(finalRaw[:cut], binding, &request); err == nil {
					t.Fatalf("partial tail accepted: %d", cut)
				}
			}
			for _, position := range []int{0, 8, 16, 48, 56, len(finalRaw) - 1} {
				bad := append([]byte(nil), finalRaw...)
				bad[position] ^= 1
				if _, err := decodeRootfulM5QuotaRaw(bad, binding, &request); err == nil {
					t.Fatalf("mutated record accepted: %d", position)
				}
			}
			if _, err := decodeRootfulM5QuotaRaw(append(append([]byte(nil), finalRaw...), activeRaw...), binding, &request); err == nil {
				t.Fatal("records appended after final accepted")
			}
			if _, err := decodeRootfulM5QuotaRaw(bytes.Repeat([]byte{0}, int(rootfulM5QuotaLimit)+1), binding, nil); err == nil {
				t.Fatal("oversized spool accepted")
			}
		})
	}
}

// rootfulM5QuotaFixtureObservation projects a real ordinary-file snapshot into
// the public DTO only for decoder tests; it is neither HTTP nor kernel evidence.
func rootfulM5QuotaFixtureObservation(t *testing.T, id logstore.Identity, snapshot logstore.QuotaSnapshot) rootfulM5QuotaObservation {
	t.Helper()
	container, attempt := string(id.ContainerID), string(id.AttemptID)
	cursor, err := v1.NewLogCursor(container, attempt, uint64(snapshot.Inventory.FinalCursor))
	if err != nil {
		t.Fatal(err)
	}
	v := snapshot.Inventory
	s := v1.QuotaLogStatus{State: v1.QuotaLogUnsealed, PolicyProfile: snapshot.Observation.Header.Binding.Policy.Profile, OutputSpoolLimitBytes: snapshot.Observation.Header.Binding.Policy.MaxSpoolBytes, EncodedSpoolBytes: snapshot.EncodedSpoolBytes, Retained: v1.QuotaLogRetained{Cursor: cursor, StdoutSequence: v.StdoutSequence, StderrSequence: v.StderrSequence, StdoutBytes: v.StdoutBytes, StderrBytes: v.StderrBytes, EncodedDataBytes: v.EncodedDataBytes}}
	if marker := snapshot.Observation.Truncation; marker != nil {
		s.State = v1.QuotaLogTruncatedUnsealed
		s.Dropped = &v1.QuotaLogDroppedCounts{}
		if marker.FirstDroppedStream == logstore.StreamStdout {
			s.Dropped.StdoutBytesLowerBound = marker.FirstDroppedBytes
		} else {
			s.Dropped.StderrBytesLowerBound = marker.FirstDroppedBytes
		}
	}
	if final := snapshot.Observation.Final; final != nil {
		s.State = v1.QuotaLogFinalComplete
		if final.State == "truncated" {
			s.State = v1.QuotaLogFinalTruncated
		}
		s.Dropped = &v1.QuotaLogDroppedCounts{StdoutBytesLowerBound: final.StdoutDroppedBytes, StderrBytesLowerBound: final.StderrDroppedBytes, CountsExact: final.DroppedCountsExact}
	}
	completion := v1.QuotaLogCompletionResponse{SchemaVersion: 1, ContainerID: container, AttemptID: attempt, Status: s}
	if err := completion.Validate(); err != nil {
		t.Fatal(err)
	}
	page := v1.QuotaLogsResponse{SchemaVersion: 1, ContainerID: container, AttemptID: attempt, Status: s, Frames: []v1.LogFrame{}, NextCursor: cursor}
	out := rootfulM5QuotaObservation{Completion: completion, Stdout: []byte{}, Stderr: []byte{}}
	for _, f := range snapshot.Frames {
		page.Frames = append(page.Frames, v1.LogFrame{ContainerID: container, AttemptID: attempt, Stream: string(f.Stream), Cursor: uint64(f.Cursor), Sequence: f.Sequence, Payload: append([]byte(nil), f.Payload...), PayloadSHA256: f.PayloadSHA256})
		if f.Stream == logstore.StreamStdout {
			out.Stdout = append(out.Stdout, f.Payload...)
		} else {
			out.Stderr = append(out.Stderr, f.Payload...)
		}
	}
	if err := page.Validate(); err != nil {
		t.Fatal(err)
	}
	out.Pages = []v1.QuotaLogsResponse{page}
	return out
}

// rootfulM5QuotaPreconditionService injects only domain failures; the real
// server owns HTTP projection and the real UDS client parses/correlates errors.
// Unused lifecycle methods are intentionally absent from this fixture path.
type rootfulM5QuotaPreconditionService struct{ server.Service }

// LogsAfter returns the quota-versus-legacy rejection through the production route.
func (*rootfulM5QuotaPreconditionService) LogsAfter(context.Context, v1.RequestContext, v1.ListLogsRequest) ([]v1.LogFrame, error) {
	return nil, v1.NewError(v1.CodeFailedPrecondition, "logs", "quota Attempt requires quota logs")
}

// GetLogCompletion exercises the production legacy completion error projection.
func (*rootfulM5QuotaPreconditionService) GetLogCompletion(context.Context, v1.RequestContext, v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error) {
	return v1.LogCompletionResponse{}, v1.NewError(v1.CodeFailedPrecondition, "logs", "quota Attempt requires quota completion")
}

// QuotaLogs supplies a wrong-Attempt failure without fabricating an HTTP status.
func (*rootfulM5QuotaPreconditionService) QuotaLogs(context.Context, v1.RequestContext, v1.QuotaLogsRequest) (v1.QuotaLogsResponse, error) {
	return v1.QuotaLogsResponse{}, v1.NewError(v1.CodeFailedPrecondition, "attempt_id", "Attempt differs")
}

// GetQuotaLogCompletion tests the same immutable-selector failure on completion.
func (*rootfulM5QuotaPreconditionService) GetQuotaLogCompletion(context.Context, v1.RequestContext, v1.GetLogCompletionRequest) (v1.QuotaLogCompletionResponse, error) {
	return v1.QuotaLogCompletionResponse{}, v1.NewError(v1.CodeFailedPrecondition, "attempt_id", "Attempt differs")
}

// TestRootfulM5OutputQuotaPreconditionUDS runs the actual suite error assertions
// against a real production UDS handler/client. It injects domain failures only,
// needs no root, and catches a suite's incorrect 409-versus-412 expectation.
func TestRootfulM5OutputQuotaPreconditionUDS(t *testing.T) {
	root, err := os.MkdirTemp("", "m5q-uds-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	path := filepath.Join(root, "api.sock")
	transport, err := server.New(server.Config{SocketPath: path, SocketMode: 0600}, &rootfulM5QuotaPreconditionService{})
	if err != nil {
		t.Fatal(err)
	}
	if err := transport.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := transport.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	client, err := clientapi.New(clientapi.Config{SocketPath: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseIdleConnections() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	scenario := &rootfulM5Scenario{ctx: ctx, container: "container-m5q-c", attempt: "attempt-m5q-c", harness: &rootfulDaemonHarness{client: client}}
	assertRootfulM5QuotaRejectedSelectors(t, scenario, root)
}

// TestRootfulM5OutputQuotaMarkerConservation checks the independent decoder's cross-record
// lower-bound conservation using only an ordinary temporary spool and a rehashed footer.
func TestRootfulM5OutputQuotaMarkerConservation(t *testing.T) {
	for _, stream := range []logstore.Stream{logstore.StreamStdout, logstore.StreamStderr} {
		t.Run(string(stream), func(t *testing.T) {
			id := logstore.Identity{ContainerID: "container-peer", AttemptID: "attempt-peer"}
			owner, err := ownership.NewOwnerKey("op-peer", operation.Target{Kind: operation.TargetContainer, ID: string(id.ContainerID)}, 1)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := outputquota.Resolve(rootfulM5QuotaLimit)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := policy.EvidenceDigest()
			if err != nil {
				t.Fatal(err)
			}
			binding := logstore.QuotaBinding{Owner: owner, Identity: id, WrapperEvidenceSHA256: strings.Repeat("a", 64), Policy: policy, PolicySHA256: digest}
			request := logstore.SealRequest{Owner: owner, Identity: id, WrapperEvidenceSHA256: binding.WrapperEvidenceSHA256, TerminalSHA256: strings.Repeat("b", 64)}
			parent := t.TempDir()
			if err := os.Chmod(parent, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(parent, "workload.log")
			store, err := logstore.Open(path, id, logstore.WithOutputQuota(binding))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = store.Consume(stream, make([]byte, 8<<20)); err != nil {
				t.Fatal(err)
			}
			if _, err = store.FinalizeOutput(request); err != nil {
				t.Fatal(err)
			}
			if err = store.Close(); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			valid, err := decodeRootfulM5QuotaRaw(raw, binding, &request)
			if err != nil {
				t.Fatal(err)
			}
			if valid.Truncation == nil || valid.Truncation.FirstDroppedBytes <= 1 {
				t.Fatal("fixture lacks first-drop lower bound")
			}
			final := *valid.Final
			if stream == logstore.StreamStdout {
				final.StdoutDroppedBytes = 1
			} else {
				final.StderrDroppedBytes = 1
			}
			final.ChecksumSHA256 = ""
			encoded, err := json.Marshal(final)
			if err != nil {
				t.Fatal(err)
			}
			final.ChecksumSHA256 = fmt.Sprintf("%x", sha256.Sum256(encoded))
			encoded, err = json.Marshal(final)
			if err != nil {
				t.Fatal(err)
			}
			body := make([]byte, 8+len(encoded))
			copy(body, "MDLG")
			binary.BigEndian.PutUint32(body[4:8], 3)
			copy(body[8:], encoded)
			record := make([]byte, 48+len(body)+40)
			binary.BigEndian.PutUint64(record[:8], uint64(len(body)))
			binary.BigEndian.PutUint64(record[8:16], ^uint64(len(body)))
			copy(record[48:], body)
			checksum := sha256.New()
			checksum.Write(record[:16])
			checksum.Write(body)
			sum := checksum.Sum(nil)
			copy(record[16:48], sum)
			copy(record[48+len(body):], "MDLGCMT1")
			copy(record[56+len(body):], sum)
			mutated := append(append([]byte(nil), raw[:final.PrefixBytes]...), record...)
			if _, err := decodeRootfulM5QuotaRaw(mutated, binding, &request); err == nil {
				t.Fatalf("accepted final dropped=1 below durable marker=%d", valid.Truncation.FirstDroppedBytes)
			}
		})
	}
}
