//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/bundle"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
	"mydocker/internal/shim"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
	clientapi "mydocker/pkg/client"
)

const rootfulM5DevptsMarker = "M5_DEVPTS_FACTS "

// rootfulM5DevptsAttempt retains public intent and independently read ownership
// evidence; none of these paths or IDs authorize a cleanup outside the public API.
type rootfulM5DevptsAttempt struct {
	sandbox, container, attempt string
	ops                         rootfulOperationSet
	request                     v1.CreateContainerRequest
	cleaned                     bool
}

// rootfulM5DevptsFacts is the fixed non-root probe's raw kernel observation,
// separate from PID1's successful mount ACK and its configuration evidence.
type rootfulM5DevptsFacts struct {
	UID           uint32                             `json:"uid"`
	GID           uint32                             `json:"gid"`
	Namespace     uint64                             `json:"namespace"`
	Dev           isolation.RootfsViewObjectIdentity `json:"dev"`
	Devpts        isolation.RootfsViewObjectIdentity `json:"devpts"`
	PTMX          isolation.RootfsViewObjectIdentity `json:"ptmx"`
	Link          string                             `json:"link"`
	MountInfo     string                             `json:"mountinfo"`
	SlaveUID      uint32                             `json:"slave_uid"`
	SlaveGID      uint32                             `json:"slave_gid"`
	SlaveMode     uint32                             `json:"slave_mode"`
	FirstIndex    int                                `json:"first_index"`
	Held          int                                `json:"held"`
	OverflowErrno int                                `json:"overflow_errno"`
	Reclaimed     bool                               `json:"reclaimed"`
}

// rootfulM5DevptsEvidence records the entire immutable binding and namespace
// identity needed to compare daemon reopen and independently prove cleanup.
type rootfulM5DevptsEvidence struct {
	Config        shim.RuntimeConfig            `json:"config"`
	Bundle        bundle.Bundle                 `json:"bundle"`
	BundleReceipt ownership.Receipt             `json:"bundle_receipt"`
	RootfsReceipt ownership.Receipt             `json:"rootfs_receipt"`
	Request       shim.RootfsRequest            `json:"request"`
	ACK           shim.RootfsPreparation        `json:"ack"`
	Processes     []isolation.ProcessEvidence   `json:"processes"`
	Namespaces    []isolation.NamespaceEvidence `json:"namespaces"`
}

// TestRootfulM5PrivateDevptsAcceptance is disabled without the documented
// disposable-VM opt-in. It covers A1/A2 only, not Executor, Workspace or full PTY protocols.
func TestRootfulM5PrivateDevptsAcceptance(t *testing.T) {
	environment, manager := preflightRootfulM5(t)
	for _, name := range []string{"r5d", "i5d"} {
		if _, err := os.Lstat(filepath.Join(environment.WorkRoot, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("devpts authority %s is not absent: %v", name, err)
		}
	}
	maximum := readRootfulM5PTYNumber(t, "/proc/sys/kernel/pty/max")
	used := readRootfulM5PTYNumber(t, "/proc/sys/kernel/pty/nr")
	reserve := readRootfulM5PTYNumber(t, "/proc/sys/kernel/pty/reserve")
	if maximum-used-reserve < 96 {
		t.Fatalf("insufficient read-only global PTY headroom: max=%d nr=%d reserve=%d", maximum, used, reserve)
	}
	runRoot, err := os.MkdirTemp(environment.WorkRoot, "m5d-run-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runRoot, 0700); err != nil {
		t.Fatal(err)
	}
	t.Logf("M5 devpts evidence root (retained): %s", runRoot)
	probe := compileRootfulM5DevptsProbe(t, runRoot)
	if err := requireRootOwnedRegular(probe, true); err != nil {
		t.Fatal(err)
	}
	layout := writeRootfulM4BLayoutWithUser(t, runRoot, "devpts-layout", probe, "")
	harness := newRootfulM4BDaemonHarnessFor(t, environment, runRoot, layout.Root, rootfulM4BLayoutID, "r5d", "i5d", "devpts")
	harness.requestTimeout = rootfulM5RequestTimeout
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	t.Cleanup(func() {
		stop, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := harness.Stop(stop); err != nil {
			t.Errorf("stop devpts daemon: %v", err)
		}
	})
	if err := harness.Start(ctx); err != nil {
		t.Fatal(err)
	}
	imported, err := harness.Client().ImportImage(ctx, "op-m5d-import", v1.ImportImageRequest{LayoutID: string(rootfulM4BLayoutID), Reference: "example.test/mydocker/m5:devpts"})
	if err != nil || imported.Image.Digest != layout.ManifestDigest {
		t.Fatalf("import devpts fixture: %+v %v", imported, err)
	}
	if !t.Run("private_instances_quota_terminal_and_reopen", func(t *testing.T) { runRootfulM5DevptsInstances(t, ctx, harness, manager, layout, runRoot) }) {
		return
	}
	if !t.Run("nil_view_keeps_legacy_rootfs", func(t *testing.T) { runRootfulM5DevptsLegacy(t, ctx, harness, manager, layout, runRoot) }) {
		return
	}
	if !t.Run("failed_exec_and_created_cancel_cleanup", func(t *testing.T) { runRootfulM5DevptsFailure(t, ctx, harness, manager, layout, runRoot) }) {
		return
	}
	assertRootfulOperationEvents(t, harness.Client(), []string{"op-m5d-import"})
	if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(harness.config.imageRoot, "snapshots"), filepath.Join(harness.config.imageRoot, ".staging"),
		filepath.Join(harness.config.imageRoot, "unpacked", ".staging"),
		filepath.Join(harness.config.runtimeRoot, "mounts", "targets"), filepath.Join(harness.config.runtimeRoot, "mounts", "intents"),
		filepath.Join(harness.config.runtimeRoot, "bundles", "published"), filepath.Join(harness.config.runtimeRoot, "bundles", "staging"),
	} {
		if err := requireRootfulM4BDirectoryEmpty(path); err != nil {
			t.Fatalf("devpts final storage inventory %s: %v", path, err)
		}
	}
}

// readRootfulM5PTYNumber reads a canonical host PTY counter during preflight;
// it never changes host limits or treats a counter as ownership authority.
func readRootfulM5PTYNumber(t *testing.T, path string) int64 {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimSpace(string(payload))
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 || strconv.FormatInt(value, 10) != text {
		t.Fatalf("invalid PTY counter %s=%q: %v", path, text, err)
	}
	return value
}

// compileRootfulM5DevptsProbe compiles inert fixed source without running it;
// the VM caller alone later places these bytes into an imported OCI image.
func compileRootfulM5DevptsProbe(t *testing.T, directory string) string {
	t.Helper()
	source := filepath.Join(directory, "m5-devpts-probe.go")
	if err := os.WriteFile(source, []byte(rootfulM5DevptsProbeSource), 0600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(directory, "m5-devpts-probe")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-buildid=", "-o", binary, source)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "CGO_ENABLED=") && !strings.HasPrefix(entry, "GOTOOLCHAIN=") {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("compile fixed devpts probe: %v: %s", err, output)
	}
	if err := os.Chmod(binary, 0755); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("M5 devpts probe SHA-256=%x source SHA-256=%x", sha256.Sum256(payload), sha256.Sum256([]byte(rootfulM5DevptsProbeSource)))
	return binary
}

// TestM5DevptsProbeSourceCompiles checks the standalone probe on an ordinary
// host; it never executes the resulting binary, opens a PTY or enters a namespace.
func TestM5DevptsProbeSourceCompiles(t *testing.T) {
	compileRootfulM5DevptsProbe(t, t.TempDir())
}

// rootfulM5DevptsFactsFixture supplies explicit synthetic kernel facts for
// parser tests; it does not inspect or create a host terminal or mount.
func rootfulM5DevptsFactsFixture() rootfulM5DevptsFacts {
	return rootfulM5DevptsFacts{
		UID: 65532, GID: 65532, Namespace: 100,
		Dev:    isolation.RootfsViewObjectIdentity{MountID: 20, DeviceMinor: 20, Inode: 1, Mode: 0040755, FilesystemMagic: 0x01021994},
		Devpts: isolation.RootfsViewObjectIdentity{MountID: 21, DeviceMinor: 21, Inode: 1, Mode: 0040755, FilesystemMagic: 0x1cd1},
		PTMX:   isolation.RootfsViewObjectIdentity{MountID: 21, DeviceMinor: 21, Inode: 2, Mode: 0020666, RDeviceMajor: 5, RDeviceMinor: 2, FilesystemMagic: 0x1cd1},
		Link:   "pts/ptmx",
		MountInfo: "20 1 0:20 / /dev rw,nosuid,noexec,relatime - tmpfs tmpfs rw,size=4096k\n" +
			"21 20 0:21 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,mode=0600,ptmxmode=0666,max=32\n",
		SlaveUID: 65532, SlaveGID: 65532, SlaveMode: 0020600, Held: 32, OverflowErrno: int(unix.ENOSPC), Reclaimed: true,
	}
}

// TestM5DevptsObservationRejectsIncompleteFacts prevents omitted zero values,
// malformed JSON, duplicate reports and contradicted quota facts from passing.
func TestM5DevptsObservationRejectsIncompleteFacts(t *testing.T) {
	facts := rootfulM5DevptsFactsFixture()
	payload, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	valid := append([]byte(rootfulM5DevptsMarker), payload...)
	if actual, err := parseRootfulM5DevptsFacts(valid); err != nil || !reflect.DeepEqual(actual, facts) {
		t.Fatalf("complete facts rejected: %+v %v", actual, err)
	}
	for name, invalid := range map[string][]byte{
		"missing_zero":     bytes.Replace(valid, []byte(`"first_index":0,`), nil, 1),
		"null_zero":        bytes.Replace(valid, []byte(`"first_index":0`), []byte(`"first_index":null`), 1),
		"missing_uid":      bytes.Replace(valid, []byte(`"uid":0,`), nil, 1),
		"duplicate_key":    bytes.Replace(valid, []byte(`"first_index":0`), []byte(`"first_index":0,"first_index":0`), 1),
		"unknown_key":      bytes.Replace(valid, []byte(`"first_index":0`), []byte(`"first_index":0,"extra":true`), 1),
		"wrong_quota":      bytes.Replace(valid, []byte(`"held":32`), []byte(`"held":31`), 1),
		"wrong_errno":      bytes.Replace(valid, []byte(`"overflow_errno":28`), []byte(`"overflow_errno":24`), 1),
		"not_reclaimed":    bytes.Replace(valid, []byte(`"reclaimed":true`), []byte(`"reclaimed":false`), 1),
		"duplicate_report": append(append(append([]byte(nil), valid...), '\n'), valid...),
		"only_smoke":       []byte("M5_PTY_STDIN_OK\nM5_PTY_RESIZE_OK\nM5_PTY_CTRL_C_OK\n"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseRootfulM5DevptsFacts(invalid); err == nil {
				t.Fatalf("ambiguous observation accepted: %s", invalid)
			}
		})
	}
}

// TestM5DevptsKernelReadbackRejectsContradictions checks independent mountinfo
// parsing against statx and the fixed plan without exercising kernel mutation.
func TestM5DevptsKernelReadbackRejectsContradictions(t *testing.T) {
	facts := rootfulM5DevptsFactsFixture()
	if _, err := rootfulM5DevptsKernelEvidence(facts); err != nil {
		t.Fatalf("canonical kernel fixture rejected: %v", err)
	}
	for name, mutate := range map[string]func(*rootfulM5DevptsFacts){
		"missing_pts":   func(f *rootfulM5DevptsFacts) { f.MountInfo = strings.SplitAfter(f.MountInfo, "\n")[0] },
		"duplicate_pts": func(f *rootfulM5DevptsFacts) { f.MountInfo += strings.SplitAfter(f.MountInfo, "\n")[1] },
		"propagation": func(f *rootfulM5DevptsFacts) {
			f.MountInfo = strings.Replace(f.MountInfo, " - devpts", " shared:1 - devpts", 1)
		},
		"nodev": func(f *rootfulM5DevptsFacts) {
			f.MountInfo = strings.Replace(f.MountInfo, "rw,nosuid", "rw,nodev,nosuid", 1)
		},
		"dev_device":   func(f *rootfulM5DevptsFacts) { f.Dev.DeviceMinor++ },
		"pts_device":   func(f *rootfulM5DevptsFacts) { f.Devpts.DeviceMinor++ },
		"wrong_parent": func(f *rootfulM5DevptsFacts) { f.MountInfo = strings.Replace(f.MountInfo, "21 20 ", "21 19 ", 1) },
		"extra_submount": func(f *rootfulM5DevptsFacts) {
			f.MountInfo += "22 20 0:22 / /dev/other rw,nosuid,noexec,relatime - tmpfs tmpfs rw\n"
		},
		"wrong_max":        func(f *rootfulM5DevptsFacts) { f.MountInfo = strings.Replace(f.MountInfo, "max=32", "max=33", 1) },
		"missing_ptmxmode": func(f *rootfulM5DevptsFacts) { f.MountInfo = strings.Replace(f.MountInfo, ",ptmxmode=0666", "", 1) },
		"wrong_ptmx_mode":  func(f *rootfulM5DevptsFacts) { f.PTMX.Mode = 0020600 },
		"absolute_link":    func(f *rootfulM5DevptsFacts) { f.Link = "/dev/pts/ptmx" },
		"namespace_zero":   func(f *rootfulM5DevptsFacts) { f.Namespace = 0 },
		"truncated":        func(f *rootfulM5DevptsFacts) { f.MountInfo = strings.TrimSuffix(f.MountInfo, "\n") },
		"noncanonical_id":  func(f *rootfulM5DevptsFacts) { f.MountInfo = "0" + f.MountInfo },
	} {
		t.Run(name, func(t *testing.T) {
			changed := facts
			mutate(&changed)
			if _, err := rootfulM5DevptsKernelEvidence(changed); err == nil {
				t.Fatal("contradicted kernel observation accepted")
			}
		})
	}
}

// TestM5DevptsFDInventoryFailsClosed uses a synthetic proc tree and ordinary
// files to distinguish retired device references, unrelated FDs and cancellation.
func TestM5DevptsFDInventoryFailsClosed(t *testing.T) {
	root := t.TempDir()
	fdRoot := filepath.Join(root, "proc", "100", "task", "101", "fd")
	if err := os.MkdirAll(fdRoot, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "ordinary-file")
	if err := os.WriteFile(target, []byte("synthetic inventory"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(fdRoot, "3")); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(target, &stat); err != nil {
		t.Fatal(err)
	}
	owned := isolation.RootfsViewObjectIdentity{DeviceMajor: unix.Major(uint64(stat.Dev)), DeviceMinor: unix.Minor(uint64(stat.Dev))}
	procRoot := filepath.Join(root, "proc")
	if err := requireRootfulM5DevptsFDsAbsent(context.Background(), procRoot, owned); err == nil || !strings.Contains(err.Error(), "remains pinned") {
		t.Fatalf("retired filesystem FD overlooked: %v", err)
	}
	unrelated := owned
	unrelated.DeviceMinor ^= 1
	if err := requireRootfulM5DevptsFDsAbsent(context.Background(), procRoot, unrelated); err != nil {
		t.Fatalf("unrelated filesystem claimed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := requireRootfulM5DevptsFDsAbsent(ctx, procRoot, unrelated); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled inventory fabricated absence: %v", err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := requireRootfulM5DevptsFDsAbsent(context.Background(), procRoot, owned); err != nil {
		t.Fatalf("vanished process FD not tolerated: %v", err)
	}
	if err := requireRootfulM5DevptsFDsAbsent(context.Background(), filepath.Join(root, "missing"), owned); err == nil {
		t.Fatal("unreadable proc root fabricated absence")
	}
}

// createRootfulM5DevptsAttempt creates one image-backed Attempt via the public
// API and registers exact public cleanup before any resource acquisition. Only
// the initial Container create permits the explicit, evidence-recorded retries.
func createRootfulM5DevptsAttempt(t *testing.T, ctx context.Context, harness *rootfulDaemonHarness, layout rootfulM4BLayout, name, mode string, view bool) *rootfulM5DevptsAttempt {
	t.Helper()
	item := &rootfulM5DevptsAttempt{sandbox: "sandbox-" + name, container: "container-" + name, attempt: "attempt-" + name, ops: rootfulScenarioOperations(name)}
	t.Cleanup(func() {
		if !item.cleaned {
			cleanupRootfulScenario(harness, item.sandbox, item.container, item.ops, &item.cleaned)
		}
	})
	if _, err := harness.Client().CreateSandbox(ctx, item.ops.createSandbox, v1.CreateSandboxRequest{SandboxID: item.sandbox, Spec: v1.SandboxSpec{Hostname: name, Network: v1.NetworkIntent{Mode: "none"}}}); err != nil {
		t.Fatal(err)
	}
	item.request = v1.CreateContainerRequest{ContainerID: item.container, AttemptID: item.attempt, ImageDigest: layout.ManifestDigest,
		Process: v1.ProcessSpec{Argv: []string{rootfulM4BProbePath, mode}, WorkingDirectory: "/", Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}}
	if mode == "missing" {
		item.request.Process.Argv = []string{"/bin/does-not-exist"}
	}
	if view {
		item.request.RootfsView = &v1.AttemptRootfsViewSpec{Profile: rootfsview.ProfilePrivateDevptsV1}
	}
	created, err := createM5DevptsContainer(ctx, harness.Client().CreateContainer, item.ops.createContainer, item.sandbox, item.request, t.Logf)
	if err != nil || created.Container.Status.Phase != "created" || !reflect.DeepEqual(created.Container.Spec.RootfsView, item.request.RootfsView) || !reflect.DeepEqual(created.Container.Spec.Process.Security, item.request.Process.Security) {
		t.Fatalf("create devpts Attempt: %+v %v", created, err)
	}
	return item
}

// runRootfulM5DevptsInstances keeps both 32-PTY instances live concurrently,
// then verifies immutable ACK/kernel identity through public replay and daemon reopen.
func runRootfulM5DevptsInstances(t *testing.T, ctx context.Context, harness *rootfulDaemonHarness, manager *cgroupv2.Manager, layout rootfulM4BLayout, runRoot string) {
	var hostPTS unix.Stat_t
	if err := unix.Stat("/dev/pts", &hostPTS); err != nil {
		t.Fatal(err)
	}
	items := []*rootfulM5DevptsAttempt{}
	evidence := []rootfulM5DevptsEvidence{}
	for _, name := range []string{"m5d-a", "m5d-b"} {
		item := createRootfulM5DevptsAttempt(t, ctx, harness, layout, name, "hold", true)
		items = append(items, item)
		before := captureRootfulM5DevptsEvidence(t, ctx, harness, item, runRoot, "created")
		if _, err := startM5Container(ctx, harness.Client().StartContainer, item.ops.startContainer, item.container, t.Logf); err != nil {
			t.Fatal(err)
		}
		waitRootfulLogMarker(t, harness.Client(), item.container, item.attempt, rootfulM5DevptsMarker, rootfulM5RequestTimeout)
		logs := collectRootfulLogs(t, harness.Client(), item.container, item.attempt)
		facts, err := parseRootfulM5DevptsFacts(logs)
		if err != nil {
			t.Fatalf("probe readback: %v\n%s", err, logs)
		}
		view, err := rootfulM5DevptsKernelEvidence(facts)
		if err != nil || before.ACK.RootfsView == nil || !reflect.DeepEqual(view, *before.ACK.RootfsView) {
			t.Fatalf("independent kernel readback differs from ACK: %+v err=%v ACK=%+v", view, err, before.ACK)
		}
		if view.Devpts.DeviceMajor == unix.Major(uint64(hostPTS.Dev)) && view.Devpts.DeviceMinor == unix.Minor(uint64(hostPTS.Dev)) {
			t.Fatal("Attempt reused host devpts filesystem")
		}
		for _, marker := range []string{"M5_PTY_STDIN_OK", "M5_PTY_RESIZE_OK", "M5_PTY_CTRL_C_OK"} {
			if bytes.Count(logs, []byte(marker+"\n")) != 1 {
				t.Fatalf("missing terminal primitive marker %s: %s", marker, logs)
			}
		}
		writeRootfulM5DevptsJSON(t, filepath.Join(runRoot, name+"-probe.json"), facts)
		evidence = append(evidence, before)
	}
	left, right := evidence[0].ACK.RootfsView, evidence[1].ACK.RootfsView
	if left.MountNamespaceInode == right.MountNamespaceInode || (left.Devpts.DeviceMajor == right.Devpts.DeviceMajor && left.Devpts.DeviceMinor == right.Devpts.DeviceMinor) {
		t.Fatal("separate Attempts share a mount namespace or devpts filesystem")
	}
	for index, item := range items {
		if _, err := harness.Client().CreateContainer(ctx, item.ops.createContainer, item.sandbox, item.request); err != nil {
			t.Fatal(err)
		}
		if _, err := startM5Container(ctx, harness.Client().StartContainer, item.ops.startContainer, item.container, t.Logf); err != nil {
			t.Fatal(err)
		}
		after := captureRootfulM5DevptsEvidence(t, ctx, harness, item, runRoot, "replay")
		if !reflect.DeepEqual(evidence[index], after) {
			t.Fatal("exact replay changed bundle, runtime config, rootfs ACK or namespace identity")
		}
	}
	if err := harness.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := harness.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for index, item := range items {
		observed, err := harness.Client().GetContainer(ctx, item.container)
		if err != nil || observed.Container.Status.Phase != "running" || !reflect.DeepEqual(observed.Container.Spec.RootfsView, item.request.RootfsView) {
			t.Fatalf("reopen lost running view: %+v %v", observed, err)
		}
		after := captureRootfulM5DevptsEvidence(t, ctx, harness, item, runRoot, "reopened")
		if !reflect.DeepEqual(evidence[index], after) {
			t.Fatal("daemon reopen changed immutable rootfs or namespace identity")
		}
		if logs := collectRootfulLogs(t, harness.Client(), item.container, item.attempt); bytes.Count(logs, []byte(rootfulM5DevptsMarker)) != 1 {
			t.Fatalf("reopen restarted probe: %s", logs)
		}
		policy := v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}
		stopped, err := killM5DevptsContainer(ctx, harness.Client().KillContainer, harness.Client().WaitContainer, item.ops.killContainer, item.container, item.attempt, policy, t.Logf)
		if err != nil || stopped.Container.Status.Phase != "stopped" || stopped.Container.Status.Outcome.Presence != "captured" {
			t.Fatalf("kill holding PTYs: %+v %v", stopped, err)
		}
		finishRootfulM5DevptsAttempt(t, ctx, harness, manager, item, evidence[index], true, true)
	}
}

// runRootfulM5DevptsLegacy verifies an image-backed restricted nil view keeps
// legacy bundle/config versions and exposes neither a pts mount nor ptmx link.
func runRootfulM5DevptsLegacy(t *testing.T, ctx context.Context, harness *rootfulDaemonHarness, manager *cgroupv2.Manager, layout rootfulM4BLayout, runRoot string) {
	item := createRootfulM5DevptsAttempt(t, ctx, harness, layout, "m5d-nil", "legacy", false)
	evidence := captureRootfulM5DevptsEvidence(t, ctx, harness, item, runRoot, "legacy")
	if _, err := startM5Container(ctx, harness.Client().StartContainer, item.ops.startContainer, item.container, t.Logf); err != nil {
		t.Fatal(err)
	}
	terminal := waitRootfulContainerPhase(t, harness.Client(), item.container, "stopped", rootfulM5RequestTimeout)
	logs := collectRootfulLogs(t, harness.Client(), item.container, item.attempt)
	if terminal.Status.Outcome.Presence != "captured" || terminal.Status.Outcome.ExitCode == nil || *terminal.Status.Outcome.ExitCode != 0 || !bytes.Contains(logs, []byte("M5_DEVPTS_LEGACY_ABSENT\n")) {
		t.Fatalf("nil-view behavior: %+v logs=%s", terminal.Status.Outcome, logs)
	}
	finishRootfulM5DevptsAttempt(t, ctx, harness, manager, item, evidence, true, false)
}

// runRootfulM5DevptsFailure covers a real missing final executable after mount
// preparation and cancellation by deleting Created; neither may publish Running.
func runRootfulM5DevptsFailure(t *testing.T, ctx context.Context, harness *rootfulDaemonHarness, manager *cgroupv2.Manager, layout rootfulM4BLayout, runRoot string) {
	for _, mode := range []string{"missing", "cancel"} {
		item := createRootfulM5DevptsAttempt(t, ctx, harness, layout, "m5d-"+mode, mode, true)
		evidence := captureRootfulM5DevptsEvidence(t, ctx, harness, item, runRoot, mode)
		if mode == "missing" {
			_, firstErr := harness.Client().StartContainer(ctx, item.ops.startContainer, item.container)
			var firstAPI *clientapi.RemoteError
			if !errors.As(firstErr, &firstAPI) || firstAPI.StatusCode != http.StatusInternalServerError || firstAPI.Code() != v1.CodeInternal || firstAPI.Envelope.OperationID != item.ops.startContainer {
				t.Fatalf("missing final executable requires durable internal failure: %v", firstErr)
			}
			terminal := waitRootfulContainerPhase(t, harness.Client(), item.container, "stopped", rootfulM5RequestTimeout)
			if terminal.Status.Outcome.Presence != "unknown" || terminal.Status.Outcome.ExitCode != nil {
				t.Fatalf("failed exec fabricated outcome: %+v", terminal.Status.Outcome)
			}
			_, replayErr := harness.Client().StartContainer(ctx, item.ops.startContainer, item.container)
			var replayAPI *clientapi.RemoteError
			if !errors.As(replayErr, &replayAPI) || replayAPI.StatusCode != firstAPI.StatusCode || replayAPI.Envelope.OperationID != firstAPI.Envelope.OperationID || !reflect.DeepEqual(firstAPI.Envelope.Error, replayAPI.Envelope.Error) {
				t.Fatalf("failed Start replay drift: first=%+v replay=%+v err=%v", firstAPI, replayAPI, replayErr)
			}
			assertRootfulM5FailedStartEvents(t, &rootfulM5Scenario{harness: harness, ctx: ctx, sandbox: item.sandbox, container: item.container, attempt: item.attempt, ops: item.ops})
		}
		logs := collectRootfulLogs(t, harness.Client(), item.container, item.attempt)
		if bytes.Contains(logs, []byte(rootfulM5DevptsMarker)) {
			t.Fatal("failed or canceled Attempt executed the workload probe")
		}
		finishRootfulM5DevptsAttempt(t, ctx, harness, manager, item, evidence, false, false)
	}
}

// finishRootfulM5DevptsAttempt removes only through public lifecycle calls and
// proves captured processes/namespaces plus per-Attempt storage are absent.
func finishRootfulM5DevptsAttempt(t *testing.T, ctx context.Context, harness *rootfulDaemonHarness, manager *cgroupv2.Manager, item *rootfulM5DevptsAttempt, evidence rootfulM5DevptsEvidence, started, killed bool) {
	t.Helper()
	client := harness.Client()
	if _, err := client.DeleteContainer(ctx, item.ops.deleteContainer, item.container); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StopSandbox(ctx, item.ops.stopSandbox, item.sandbox); err != nil {
		t.Fatal(err)
	}
	if _, err := client.DeleteSandbox(ctx, item.ops.deleteSandbox, item.sandbox); err != nil {
		t.Fatal(err)
	}
	operations := item.ops.required(killed)
	if !started {
		filtered := operations[:0]
		for _, id := range operations {
			if id != item.ops.startContainer {
				filtered = append(filtered, id)
			}
		}
		operations = filtered
	}
	assertRootfulOperationEvents(t, client, operations)
	assertRootfulCgroupsAbsent(t, manager, item.sandbox, item.attempt)
	for _, process := range evidence.Processes {
		if err := requireRootfulM5ProcessAbsent("/proc", process); err != nil {
			t.Fatal(err)
		}
	}
	if err := requireRootfulM5NamespacesUnreferenced(ctx, "/proc", evidence.Namespaces); err != nil {
		t.Fatal(err)
	}
	if evidence.ACK.RootfsView != nil {
		if err := requireRootfulM5DevptsFDsAbsent(ctx, "/proc", evidence.ACK.RootfsView.Devpts); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{evidence.Bundle.RootFS.Path, filepath.Join(harness.config.imageRoot, "snapshots", rootfulM4BOpaquePathKey(evidence.Bundle.RootFS.SnapshotKey)), filepath.Join(harness.config.runtimeRoot, "bundles", "published", rootfulM4BOpaquePathKey(item.attempt)), filepath.Join(harness.config.runtimeRoot, "mounts", "intents", evidence.BundleReceipt.Owner.Token+".json")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Attempt storage remains at %s: %v", path, err)
		}
	}
	if _, present, err := rootfulM4BMountFilesystem(evidence.Bundle.RootFS.Path); err != nil || present {
		t.Fatalf("deleted rootfs remains mounted: %v", err)
	}
	for _, process := range evidence.Processes {
		t.Logf("M5 devpts cleaned strong process: %s", mustRootfulM5JSON(t, process))
	}
	item.cleaned = true
}

// readRootfulM5DevptsState reads one current checksummed snapshot without opening a
// second writer, validates its full raw payload digest, and selects exact IDs.
func readRootfulM5DevptsState(t *testing.T, path string, item *rootfulM5DevptsAttempt) (state.ContainerAttemptRecord, state.SandboxRecord) {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := decodeRootfulCurrentState(payload)
	if err != nil {
		t.Fatal(err)
	}
	var containers []state.ContainerAttemptRecord
	var sandboxes []state.SandboxRecord
	if err := strictjson.Decode(fields["container_attempts"], &containers); err != nil {
		t.Fatal(err)
	}
	if err := strictjson.Decode(fields["sandboxes"], &sandboxes); err != nil {
		t.Fatal(err)
	}
	var foundContainer state.ContainerAttemptRecord
	var foundSandbox state.SandboxRecord
	countContainer, countSandbox := 0, 0
	for _, record := range containers {
		if string(record.ContainerAttempt.Container.ID) == item.container {
			foundContainer = record
			countContainer++
		}
	}
	for _, record := range sandboxes {
		if string(record.Sandbox.ID) == item.sandbox {
			foundSandbox = record
			countSandbox++
		}
	}
	if countContainer != 1 || countSandbox != 1 || string(foundContainer.ContainerAttempt.Attempt.ID) != item.attempt || foundContainer.CreateBinding == nil {
		t.Fatal("state lacks exact Container/Attempt/Sandbox/create binding")
	}
	if err := foundContainer.ContainerAttempt.Validate(); err != nil {
		t.Fatal(err)
	}
	binding, err := state.NewContainerCreateBinding(foundContainer.ContainerAttempt, operation.OperationID(item.ops.createContainer), foundContainer.CreateBinding.RequestFingerprint)
	if err != nil || binding != *foundContainer.CreateBinding {
		t.Fatalf("persisted create binding differs from immutable request: %v", err)
	}
	spec := foundContainer.ContainerAttempt.Container.Spec
	if string(foundContainer.ContainerAttempt.Container.SandboxID) != item.sandbox || spec.ImageDigest != item.request.ImageDigest ||
		!reflect.DeepEqual(spec.Process.Security, rootfulM5DomainSecurity(item.request.Process.Security)) ||
		(spec.RootfsView == nil) != (item.request.RootfsView == nil) ||
		(spec.RootfsView != nil && spec.RootfsView.Profile != item.request.RootfsView.Profile) {
		t.Fatal("persisted spec differs from public image/security/view intent")
	}
	return foundContainer, foundSandbox
}

// rootfulM5DevptsReceipt extracts one unique adopted receipt from persisted
// inventory; display names, filesystem order and bare PIDs are not authority.
func rootfulM5DevptsReceipt(t *testing.T, receipts []ownership.Receipt, kind ownership.Kind) ownership.Receipt {
	t.Helper()
	var result ownership.Receipt
	count := 0
	for _, receipt := range receipts {
		if receipt.Kind == kind {
			if err := receipt.Validate(); err != nil || !receipt.Adopted {
				t.Fatalf("invalid adopted receipt %s: %v", kind, err)
			}
			result = receipt.Clone()
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected one %s receipt, found %d", kind, count)
	}
	return result
}

// captureRootfulM5DevptsEvidence verifies state/config/bundle/request/ACK with
// an authenticated read-only control inspection and strong process/ns handles.
func captureRootfulM5DevptsEvidence(t *testing.T, ctx context.Context, harness *rootfulDaemonHarness, item *rootfulM5DevptsAttempt, runRoot, label string) rootfulM5DevptsEvidence {
	t.Helper()
	pair, sandbox := readRootfulM5DevptsState(t, harness.config.statePath, item)
	init := rootfulM5DevptsReceipt(t, pair.HostResources, ownership.KindInitProcess)
	keeper := rootfulM5DevptsReceipt(t, sandbox.HostResources, ownership.KindKeeperProcess)
	root := rootfulM5DevptsReceipt(t, pair.HostResources, ownership.KindRootfsMount)
	ownedBundle := rootfulM5DevptsReceipt(t, pair.HostResources, ownership.KindBundle)
	containerOwner, err := ownership.NewOwnerKey(operation.OperationID(item.ops.createContainer), operation.Target{Kind: operation.TargetContainer, ID: item.container}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	sandboxOwner, err := ownership.NewOwnerKey(operation.OperationID(item.ops.createSandbox), operation.Target{Kind: operation.TargetSandbox, ID: item.sandbox}, domain.InitialGeneration)
	if err != nil || keeper.Owner != sandboxOwner || init.Owner != containerOwner || root.Owner != containerOwner || ownedBundle.Owner != containerOwner {
		t.Fatalf("receipt inventory differs from public create owners: %v", err)
	}
	if root.Attributes["attempt_id"] != item.attempt || root.Attributes["sandbox_id"] != item.sandbox ||
		ownedBundle.Attributes["attempt_id"] != item.attempt || ownedBundle.Attributes["image_digest"] != item.request.ImageDigest ||
		root.Attributes["source_id"] != ownedBundle.Attributes["rootfs_source_id"] || root.Attributes["process_evidence"] != init.Attributes["process_evidence"] {
		t.Fatal("rootfs/bundle/init receipts lost exact Attempt, source or image binding")
	}
	result := rootfulM5DevptsEvidence{BundleReceipt: ownedBundle, RootfsReceipt: root}
	for _, receipt := range []ownership.Receipt{init, keeper} {
		ownerRoot := filepath.Join(harness.config.runtimeRoot, "owners", receipt.Owner.Token)
		config, err := shim.LoadRuntimeConfig(filepath.Join(ownerRoot, "shim.json"))
		if err != nil || config.Owner != receipt.Owner {
			t.Fatalf("runtime config owner: %v", err)
		}
		configDigest, err := shim.RuntimeConfigEvidence(config)
		if err != nil || configDigest != config.WrapperEvidence || config.WrapperEvidence != receipt.Attributes["wrapper_evidence_sha256"] {
			t.Fatalf("runtime receipt/config evidence: %v", err)
		}
		launchBytes, _, err := readRootfulM5HistoryFile(filepath.Join(ownerRoot, "launch.json"))
		if err != nil {
			t.Fatal(err)
		}
		launch, err := decodeRootfulM5Launch(launchBytes, config)
		if err != nil {
			t.Fatal(err)
		}
		var retained isolation.ProcessEvidence
		if err := strictjson.Decode([]byte(receipt.Attributes["process_evidence"]), &retained); err != nil || retained != *launch.ProcessEvidence {
			t.Fatalf("persisted process/journal mismatch: %v", err)
		}
		result.Processes = append(result.Processes, retained)
		kinds := []isolation.NamespaceType{isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork}
		if receipt.Kind == ownership.KindInitProcess {
			result.Config = config
			kinds = []isolation.NamespaceType{isolation.NamespacePID, isolation.NamespaceMount}
		}
		namespaces, err := captureRootfulM5Namespaces(ctx, retained, kinds)
		if err != nil {
			t.Fatal(err)
		}
		result.Namespaces = append(result.Namespaces, namespaces...)
	}
	path := filepath.Join(harness.config.runtimeRoot, "bundles", "published", rootfulM4BOpaquePathKey(item.attempt), "bundle.json")
	encodedBundle, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := strictjson.Decode(encodedBundle, &result.Bundle); err != nil {
		t.Fatal(err)
	}
	if err := result.Bundle.Validate(); err != nil {
		t.Fatal(err)
	}
	componentDigest, err := ownership.EvidenceDigest(struct {
		SchemaVersion uint32             `json:"schema_version"`
		Owner         ownership.OwnerKey `json:"owner"`
		Kind          ownership.Kind     `json:"kind"`
		LocalID       string             `json:"local_id"`
		Attributes    map[string]string  `json:"attributes"`
		Component     any                `json:"component"`
	}{ownership.SchemaVersion, ownedBundle.Owner, ownedBundle.Kind, ownedBundle.LocalID, ownedBundle.Attributes, result.Bundle})
	if err != nil || componentDigest != ownedBundle.EvidenceSHA256 {
		t.Fatalf("bundle component/receipt evidence: %v", err)
	}
	view := pair.ContainerAttempt.Container.Spec.RootfsView
	if !reflect.DeepEqual(view, result.Config.RootfsView) || !reflect.DeepEqual(view, result.Bundle.RootfsView) || result.Bundle.Owner.AttemptID != domain.AttemptID(item.attempt) || result.Bundle.ImageDigest != item.request.ImageDigest || !reflect.DeepEqual(result.Config.Process.Security, result.Bundle.Process.Security) {
		t.Fatal("state/bundle/config immutable intent mismatch")
	}
	result.Request = shim.RootfsRequest{SourceID: ownedBundle.Attributes["rootfs_source_id"], Source: isolation.RootfsConfig{AllowedRoot: result.Bundle.RootFS.ManagedRoot, Rootfs: result.Bundle.RootFS.Path}, DNS: append([]string(nil), sandbox.Sandbox.Spec.DNS...), PIDNamespaceInode: result.Namespaces[0].Inode, MountNamespaceInode: result.Namespaces[1].Inode, ConfigurationSHA256: root.Attributes["configuration_sha256"]}
	if view != nil {
		if result.Config.SchemaVersion != 3 || result.Bundle.SchemaVersion != 3 || result.Config.RootfsViewImageDigest != item.request.ImageDigest || !reflect.DeepEqual(result.Config.EffectiveRootfsView, result.Bundle.EffectiveRootfsView) || result.Config.RootfsViewSHA256 != result.Bundle.RootfsViewSHA256 {
			t.Fatal("v3 effective view/image mismatch")
		}
		plan := result.Config.EffectiveRootfsView.Clone()
		result.Request.SchemaVersion = shim.RootfsViewRequestVersion
		result.Request.RootfsView, result.Request.RootfsViewSHA256, result.Request.BundleEvidenceSHA256 = &plan, result.Config.RootfsViewSHA256, ownedBundle.EvidenceSHA256
	} else if result.Config.SchemaVersion != 2 || result.Bundle.SchemaVersion != 2 || result.Config.EffectiveRootfsView != nil || result.Bundle.EffectiveRootfsView != nil {
		t.Fatal("nil view implicitly upgraded legacy restricted runtime")
	}
	if err := result.Request.Validate(); err != nil {
		t.Fatal(err)
	}
	handle, err := isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), result.Processes[0])
	if err != nil {
		t.Fatal(err)
	}
	control := shim.ControlRequest{SchemaVersion: shim.SchemaVersion, RequestID: "devpts-inspect-" + label, Owner: init.Owner, Action: shim.ActionInspect}
	response, peer, callErr := shim.DoControlWithExpectedPeer(ctx, result.Config.ControlSocket, result.Processes[0].PID, control)
	verifyErr := handle.Verify(ctx)
	closeErr := handle.Close()
	if err := errors.Join(callErr, verifyErr, closeErr); err != nil {
		t.Fatal(err)
	}
	if err := response.Validate(); err != nil || response.Error != nil || response.RequestID != control.RequestID || peer != result.Processes[0].PID || response.Observation == nil || response.Observation.Owner != init.Owner || response.Observation.WrapperEvidence != result.Config.WrapperEvidence || response.Observation.Rootfs == nil {
		t.Fatalf("authenticated rootfs inspection: %+v %v", response, err)
	}
	result.ACK = response.Observation.Rootfs.Clone()
	if err := result.ACK.ValidateFor(result.Request); err != nil || result.ACK.EvidenceSHA256 != root.Attributes["launcher_evidence_sha256"] {
		t.Fatalf("reconstructed request/ACK/persisted receipt mismatch: %v", err)
	}
	writeRootfulM5DevptsJSON(t, filepath.Join(runRoot, item.container+"-"+label+".json"), result)
	return result
}

// writeRootfulM5DevptsJSON preserves actual structured acceptance evidence;
// these files are reports, never mutation or lifecycle authority.
func writeRootfulM5DevptsJSON(t *testing.T, path string, value any) {
	t.Helper()
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(payload, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("M5 devpts evidence %s SHA-256=%x", path, sha256.Sum256(append(payload, '\n')))
}

// parseRootfulM5DevptsFacts requires one complete successful non-root probe
// result and the exact hard-limit/reclamation values, not just a PASS substring.
func parseRootfulM5DevptsFacts(logs []byte) (rootfulM5DevptsFacts, error) {
	var result rootfulM5DevptsFacts
	var raw []byte
	count := 0
	for _, line := range bytes.Split(logs, []byte{'\n'}) {
		if bytes.HasPrefix(line, []byte(rootfulM5DevptsMarker)) {
			count++
			raw = line[len(rootfulM5DevptsMarker):]
			if err := strictjson.Decode(line[len(rootfulM5DevptsMarker):], &result); err != nil {
				return result, err
			}
		}
	}
	if count != 1 || result.UID != 65532 || result.GID != 65532 || result.SlaveUID != 65532 || result.SlaveGID != 65532 || result.SlaveMode != 0020600 || result.FirstIndex != 0 || result.Held != 32 || result.OverflowErrno != int(unix.ENOSPC) || !result.Reclaimed {
		return result, errors.New("probe omitted or contradicted non-root PTY ownership/hard-bound/reclamation")
	}
	canonical, err := json.Marshal(result)
	if err != nil {
		return result, err
	}
	var actual, expected any
	for _, value := range []struct {
		data   []byte
		target *any
	}{{raw, &actual}, {canonical, &expected}} {
		decoder := json.NewDecoder(bytes.NewReader(value.data))
		decoder.UseNumber()
		if err := decoder.Decode(value.target); err != nil {
			return result, err
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		return result, errors.New("probe observation omits required fields, including zero-valued facts")
	}
	return result, nil
}

// requireRootfulM5DevptsFDsAbsent rejects any visible task FD still pinning the
// exact retired devpts filesystem, even when no namespace FD remains visible.
func requireRootfulM5DevptsFDsAbsent(ctx context.Context, procRoot string, owned isolation.RootfsViewObjectIdentity) error {
	processes, err := os.ReadDir(procRoot)
	if err != nil {
		return err
	}
	for _, process := range processes {
		if _, err := strconv.ParseUint(process.Name(), 10, 32); err != nil {
			continue
		}
		taskRoot := filepath.Join(procRoot, process.Name(), "task")
		tasks, err := os.ReadDir(taskRoot)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			return err
		}
		for _, task := range tasks {
			if err := ctx.Err(); err != nil {
				return err
			}
			fdRoot := filepath.Join(taskRoot, task.Name(), "fd")
			entries, err := os.ReadDir(fdRoot)
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
				continue
			}
			if err != nil {
				return err
			}
			for _, entry := range entries {
				path := filepath.Join(fdRoot, entry.Name())
				var stat unix.Stat_t
				if err := unix.Stat(path, &stat); errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
					continue
				} else if err != nil {
					return fmt.Errorf("inspect retired devpts FD %s: %w", path, err)
				}
				if unix.Major(uint64(stat.Dev)) == owned.DeviceMajor && unix.Minor(uint64(stat.Dev)) == owned.DeviceMinor {
					return fmt.Errorf("retired devpts remains pinned by %s", path)
				}
			}
		}
	}
	return nil
}

// rootfulM5DevptsKernelEvidence independently parses the fixed workload's full
// mountinfo before comparing statx, filesystem, options and link facts with ACK.
func rootfulM5DevptsKernelEvidence(facts rootfulM5DevptsFacts) (isolation.RootfsViewEvidence, error) {
	plan, _ := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	digest, _ := plan.EvidenceDigest()
	result := isolation.RootfsViewEvidence{SchemaVersion: 1, PlanSHA256: digest, MountNamespaceInode: facts.Namespace, Dev: facts.Dev, Devpts: facts.Devpts, PTMX: facts.PTMX, PTMXLinkTarget: facts.Link}
	if facts.MountInfo == "" || !strings.HasSuffix(facts.MountInfo, "\n") {
		return result, errors.New("incomplete workload mountinfo")
	}
	devCount, ptsCount := 0, 0
	ids := map[uint64]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(facts.MountInfo, "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return result, errors.New("truncated mountinfo")
		}
		separator := -1
		for index := 6; index < len(fields); index++ {
			if fields[index] == "-" {
				separator = index
				break
			}
		}
		if separator < 6 || len(fields) != separator+4 {
			return result, errors.New("invalid mountinfo separator")
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id == 0 || strconv.FormatUint(id, 10) != fields[0] || ids[id] {
			return result, errors.New("invalid or duplicate mount ID")
		}
		ids[id] = true
		if fields[4] != "/dev" && fields[4] != "/dev/pts" {
			if strings.HasPrefix(fields[4], "/dev/") {
				return result, errors.New("unexpected /dev submount")
			}
			continue
		}
		if separator != 6 {
			return result, errors.New("device mount has propagation metadata")
		}
		options := strings.Split(fields[5], ",")
		sort.Strings(options)
		if !reflect.DeepEqual(options, []string{"noexec", "nosuid", "relatime", "rw"}) {
			return result, errors.New("device mount flags differ")
		}
		device := strings.Split(fields[2], ":")
		if len(device) != 2 {
			return result, errors.New("bad device mount identity")
		}
		major, err := strconv.ParseUint(device[0], 10, 32)
		if err != nil || strconv.FormatUint(major, 10) != device[0] {
			return result, errors.New("noncanonical device mount major")
		}
		minor, err := strconv.ParseUint(device[1], 10, 32)
		if err != nil || strconv.FormatUint(minor, 10) != device[1] {
			return result, errors.New("noncanonical device mount minor")
		}
		if fields[4] == "/dev" {
			devCount++
			if id != facts.Dev.MountID || uint32(major) != facts.Dev.DeviceMajor || uint32(minor) != facts.Dev.DeviceMinor || fields[separator+1] != "tmpfs" || fields[separator+2] != "tmpfs" || fields[3] != "/" {
				return result, errors.New("/dev identity differs")
			}
			continue
		}
		ptsCount++
		parent, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || parent == 0 || strconv.FormatUint(parent, 10) != fields[1] {
			return result, errors.New("noncanonical devpts parent mount")
		}
		super := strings.Split(fields[separator+3], ",")
		for index, option := range super {
			for _, prefix := range []string{"mode=", "ptmxmode="} {
				if strings.HasPrefix(option, prefix) {
					number, err := strconv.ParseUint(strings.TrimPrefix(option, prefix), 8, 32)
					if err != nil {
						return result, err
					}
					super[index] = prefix + strconv.FormatUint(number, 8)
				}
			}
		}
		sort.Strings(super)
		result.Mount = isolation.RootfsViewMountIdentity{MountID: id, ParentMountID: parent, DeviceMajor: uint32(major), DeviceMinor: uint32(minor), Root: fields[3], Target: fields[4], Filesystem: fields[separator+1], Source: fields[separator+2], MountOptions: options, SuperOptions: super}
	}
	if devCount != 1 || ptsCount != 1 {
		return result, errors.New("missing or duplicate device mounts")
	}
	return result, result.ValidateFor(plan, facts.Namespace)
}

// rootfulM5DevptsProbeSource is inert unless the opted-in VM imports and starts
// its compiled bytes. It performs only in-Attempt PTY work as UID/GID 65532.
const rootfulM5DevptsProbeSource = `package main

import (
 "bufio"
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "os/exec"
 "os/signal"
 "syscall"
 "time"

 "golang.org/x/sys/unix"
)

// fail emits an actionable workload failure and never fabricates successful facts.
func fail(format string, values ...any) { fmt.Fprintf(os.Stderr, "M5_DEVPTS_FAILURE "+format+"\n", values...); os.Exit(91) }

// inspect opens one fixed in-Attempt object and reads statx plus its filesystem.
func inspect(path string) map[string]any {
 fd,err:=unix.Open(path,unix.O_PATH|unix.O_CLOEXEC,0); if err!=nil { fail("open %s: %v",path,err) }; defer unix.Close(fd)
 var stat unix.Statx_t
 required:=unix.STATX_TYPE|unix.STATX_MODE|unix.STATX_UID|unix.STATX_GID|unix.STATX_INO|unix.STATX_MNT_ID
 if err:=unix.Statx(fd,"",unix.AT_EMPTY_PATH,required,&stat); err!=nil || stat.Mask&uint32(required)!=uint32(required) { fail("statx %s: mask=%x err=%v",path,stat.Mask,err) }
 var fs unix.Statfs_t; if err:=unix.Fstatfs(fd,&fs); err!=nil { fail("fstatfs %s: %v",path,err) }
 return map[string]any{"mount_id":stat.Mnt_id,"device_major":stat.Dev_major,"device_minor":stat.Dev_minor,"inode":stat.Ino,"mode":stat.Mode,"uid":stat.Uid,"gid":stat.Gid,"rdevice_major":stat.Rdev_major,"rdevice_minor":stat.Rdev_minor,"filesystem_magic":int64(fs.Type)}
}

// master allocates one close-on-exec PTY master from this Attempt's relative ptmx link.
func master() (int,int,error) {
 fd,err:=unix.Open("/dev/ptmx",unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC,0); if err!=nil { return -1,-1,err }
 if err:=unix.IoctlSetPointerInt(fd,unix.TIOCSPTLCK,0); err!=nil { unix.Close(fd); return -1,-1,err }
 number,err:=unix.IoctlGetInt(fd,unix.TIOCGPTN); if err!=nil { unix.Close(fd); return -1,-1,err }; return fd,number,nil
}

// slave obtains the peer descriptor directly, avoiding user-controlled pathname lookup.
func slave(master int) int {
 fd,_,errno:=unix.Syscall(unix.SYS_IOCTL,uintptr(master),unix.TIOCGPTPEER,uintptr(unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC))
 if errno!=0 { fail("TIOCGPTPEER: %v",errno) }; return int(fd)
}

// await polls the master for a bounded correctness marker without delay-threshold assertions.
func await(fd int, output *[]byte, marker string) {
 deadline:=time.Now().Add(15*time.Second)
 for !bytes.Contains(*output,[]byte(marker)) {
  if !time.Now().Before(deadline) { fail("PTY deadline waiting %s output=%q",marker,*output) }
  events:=[]unix.PollFd{{Fd:int32(fd),Events:unix.POLLIN}}
  if _,err:=unix.Poll(events,250); err!=nil && !errors.Is(err,unix.EINTR) { fail("poll PTY: %v",err) }
  var data [2048]byte; n,err:=unix.Read(fd,data[:]); if n>0 { *output=append(*output,data[:n]...) }
  if err!=nil && !errors.Is(err,unix.EAGAIN) && !errors.Is(err,unix.EINTR) && !bytes.Contains(*output,[]byte(marker)) { fail("read PTY: %v output=%q",err,*output) }
 }
}

// writeMaster sends exact terminal input bytes and rejects partial writes.
func writeMaster(fd int, payload []byte) { n,err:=unix.Write(fd,payload); if err!=nil || n!=len(payload) { fail("PTY write=%d err=%v",n,err) } }

// terminal checks ordinary stdin, real SIGWINCH resize and foreground Ctrl-C
// using one direct child; this is a kernel smoke test, not an Executor protocol.
func terminal() {
 fd,_,err:=master(); if err!=nil { fail("terminal master: %v",err) }; defer unix.Close(fd)
 peer:=slave(fd)
 termios,err:=unix.IoctlGetTermios(peer,unix.TCGETS); if err!=nil { fail("get termios: %v",err) }
 termios.Lflag|=unix.ISIG|unix.ICANON; termios.Cc[unix.VINTR]=3
 if err:=unix.IoctlSetTermios(peer,unix.TCSETS,termios); err!=nil { fail("set termios: %v",err) }
 file:=os.NewFile(uintptr(peer),"pty-slave")
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second); defer cancel()
 child:=exec.CommandContext(ctx,"/bin/mydocker-m4b-probe","pty-child")
 child.Stdin,child.Stdout,child.Stderr=file,file,file
 child.SysProcAttr=&syscall.SysProcAttr{Setsid:true,Setctty:true,Ctty:0}
 if err:=child.Start(); err!=nil { file.Close(); fail("PTY child start: %v",err) }; if err:=file.Close(); err!=nil { fail("close parent slave: %v",err) }
 if err:=unix.SetNonblock(fd,true); err!=nil { fail("nonblock master: %v",err) }
 output:=[]byte{}
 await(fd,&output,"PTY_CHILD_READY")
 writeMaster(fd,[]byte("probe-input\n")); await(fd,&output,"PTY_INPUT_RECEIVED"); fmt.Println("M5_PTY_STDIN_OK")
 if err:=unix.IoctlSetWinsize(fd,unix.TIOCSWINSZ,&unix.Winsize{Row:37,Col:101}); err!=nil { fail("resize: %v",err) }
 await(fd,&output,"PTY_SIZE_37_101"); fmt.Println("M5_PTY_RESIZE_OK")
 writeMaster(fd,[]byte{3}); await(fd,&output,"PTY_INTERRUPT_RECEIVED")
 if err:=child.Wait(); err!=nil { fail("PTY child wait: %v output=%q",err,output) }; fmt.Println("M5_PTY_CTRL_C_OK")
}

// terminalChild requires an actual controlling terminal and reports only
// signals delivered by the kernel's foreground terminal handling.
func terminalChild() {
 if _,err:=unix.IoctlGetTermios(0,unix.TCGETS); err!=nil { fail("child stdin is not a tty: %v",err) }
 signals:=make(chan os.Signal,4); signal.Notify(signals,syscall.SIGWINCH,syscall.SIGINT); defer signal.Stop(signals)
 fmt.Println("PTY_CHILD_READY")
 line,err:=bufio.NewReader(os.Stdin).ReadString('\n'); if err!=nil || line!="probe-input\n" { fail("child input=%q err=%v",line,err) }; fmt.Println("PTY_INPUT_RECEIVED")
 resized:=false
 for received:=range signals { switch received {
 case syscall.SIGWINCH:
  size,err:=unix.IoctlGetWinsize(0,unix.TIOCGWINSZ); if err!=nil || size.Row!=37 || size.Col!=101 { fail("child resize=%+v err=%v",size,err) }; resized=true; fmt.Println("PTY_SIZE_37_101")
 case syscall.SIGINT:
  if !resized { fail("SIGINT arrived before resize") }; fmt.Println("PTY_INTERRUPT_RECEIVED"); return
 } }
}

// main keeps 32 masters live after proving quota and reclamation, allowing
// a second Sandbox to independently fill its own devpts instance concurrently.
func main() {
 if os.Getuid()!=65532 || os.Getgid()!=65532 { fail("unexpected identity %d:%d",os.Getuid(),os.Getgid()) }
 if len(os.Args)!=2 { fail("expected fixed mode") }; mode:=os.Args[1]
 if mode=="pty-child" { terminalChild(); return }
 if mode=="legacy" { for _,path:=range []string{"/dev/pts","/dev/ptmx"} { if _,err:=os.Lstat(path); !errors.Is(err,os.ErrNotExist) { fail("legacy path exists %s: %v",path,err) } }; fmt.Println("M5_DEVPTS_LEGACY_ABSENT"); return }
 if mode!="hold" { fail("unexpected mode %q",mode) }
 terminal()
 dev,pts,ptmx:=inspect("/dev"),inspect("/dev/pts"),inspect("/dev/pts/ptmx")
 link,err:=os.Readlink("/dev/ptmx"); if err!=nil { fail("read ptmx link: %v",err) }
 mountinfo,err:=os.ReadFile("/proc/self/mountinfo"); if err!=nil { fail("mountinfo: %v",err) }
 var namespace unix.Stat_t; if err:=unix.Stat("/proc/self/ns/mnt",&namespace); err!=nil { fail("mount namespace: %v",err) }
 masters:=make([]int,0,32); numbers:=map[int]bool{}; first:=-1; var slaveStat unix.Stat_t
 for index:=0;index<32;index++ {
  fd,number,err:=master(); if err!=nil { fail("PTY %d: %v",index,err) }; masters=append(masters,fd)
  if numbers[number] { fail("duplicate PTY index %d",number) }; numbers[number]=true
  if index==0 { first=number; peer:=slave(fd); if err:=unix.Fstat(peer,&slaveStat); err!=nil { fail("slave fstat: %v",err) }; if err:=unix.Close(peer); err!=nil { fail("close slave: %v",err) } }
 }
 extra,_,err:=master(); if err==nil { unix.Close(extra); fail("33rd PTY exceeded hard bound") }; if !errors.Is(err,unix.ENOSPC) { fail("33rd PTY returned %v, want ENOSPC",err) }
 if err:=unix.Close(masters[0]); err!=nil { fail("release capacity: %v",err) }
 reclaimed,number,err:=master(); if err!=nil || number!=first { fail("capacity not reclaimed: index=%d err=%v",number,err) }; masters[0]=reclaimed
 if slaveStat.Uid!=65532 || slaveStat.Gid!=65532 || slaveStat.Mode!=0020600 { fail("slave ownership/mode %d:%d %o",slaveStat.Uid,slaveStat.Gid,slaveStat.Mode) }
 facts:=map[string]any{"uid":os.Getuid(),"gid":os.Getgid(),"namespace":namespace.Ino,"dev":dev,"devpts":pts,"ptmx":ptmx,"link":link,"mountinfo":string(mountinfo),"slave_uid":slaveStat.Uid,"slave_gid":slaveStat.Gid,"slave_mode":slaveStat.Mode,"first_index":first,"held":len(masters),"overflow_errno":int(unix.ENOSPC),"reclaimed":true}
 payload,err:=json.Marshal(facts); if err!=nil { fail("marshal facts: %v",err) }; fmt.Printf("M5_DEVPTS_FACTS %s\n",payload)
 for { time.Sleep(time.Second) }
}
`
