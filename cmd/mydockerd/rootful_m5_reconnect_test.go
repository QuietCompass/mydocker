//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
)

const rootfulM5ReconnectProbePath = "/bin/mydocker-m5-reconnect-probe"
const rootfulM5ReconnectControl = "/m5-reconnect-control"
const rootfulM5ReconnectScope = "M5-same-boot-supervisor-reconnect-v1-increment"

// rootfulM5ReconnectEnvironment preserves operator declarations beside raw
// read-only VM identity; declarations alone never authorize a privileged run.
type rootfulM5ReconnectEnvironment struct {
	Scope         string                 `json:"scope"`
	Candidate     string                 `json:"candidate_commit"`
	RunID         string                 `json:"run_id"`
	EnvironmentID string                 `json:"environment_id"`
	VMUUID        string                 `json:"vm_uuid"`
	Raw           map[string]string      `json:"raw_identity"`
	Paths         rootfulTestEnvironment `json:"paths"`
	M5Complete    bool                   `json:"m5_complete"`
	HostileReady  bool                   `json:"hostile_workload_ready"`
	Performance   bool                   `json:"performance_claim"`
}

// TestRootfulM5ReconnectAcceptance runs two serial Attempts in one Sandbox.
// Only a verified same-process daemon reopen releases the trusted fixture's
// exit handshake; no second Start or successful-path Kill is issued.
func TestRootfulM5ReconnectAcceptance(t *testing.T) {
	if value := os.Getenv("MYDOCKER_ROOTFUL_M5_RECONNECT"); value == "" {
		t.Skip("reconnect acceptance requires its explicit disposable-VM opt-in")
	} else if value != "1" {
		t.Fatal("MYDOCKER_ROOTFUL_M5_RECONNECT must equal 1")
	}
	environment, manager := preflightRootfulM5(t)
	identity := preflightRootfulM5Reconnect(t, environment)
	runRoot := filepath.Join(environment.WorkRoot, "m5r-"+identity.RunID)
	runtimeRoot := filepath.Join(environment.WorkRoot, "r5r")
	preflightContext, cancelPreflight := context.WithTimeout(context.Background(), 30*time.Second)
	processInventory, inventoryErr := readRootfulM5ReconnectProcesses(preflightContext, "/proc")
	mountInfo, hostNamespace, mountErr := readRootfulM5ReconnectHostMountInfo(preflightContext)
	cancelPreflight()
	if err := errors.Join(inventoryErr, mountErr, validateRootfulM5ReconnectProcesses(processInventory)); err != nil {
		t.Fatalf("reconnect read-only residue preflight: %v", err)
	}
	if err := validateRootfulM5ReconnectMounts(parseRootfulM5WorkspaceMountInfo(t, string(mountInfo)), environment, nil); err != nil {
		t.Fatalf("reconnect mount preflight: %v", err)
	}
	for _, path := range []string{runRoot, runtimeRoot, filepath.Join(runRoot, "state"), filepath.Join(runRoot, "socket")} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeRootfulM5OutputEvidence(t, runRoot, "environment", identity)
	writeRootfulM5OutputEvidence(t, runRoot, "preflight-process-inventory", processInventory)
	writeRootfulM5ReconnectRaw(t, filepath.Join(runRoot, "preflight-host-mountinfo.txt"), mountInfo)
	writeRootfulM5ReconnectRaw(t, filepath.Join(runRoot, "preflight-host-mountns.txt"), []byte(hostNamespace+"\n"))
	prepareRootfulM5ReconnectProbe(t, environment, runRoot)
	config := daemonConfig{statePath: filepath.Join(runRoot, "state", "state.json"), runtimeRoot: runtimeRoot,
		socketPath: filepath.Join(runRoot, "socket", "api.sock"), cgroupRoot: environment.CgroupRoot, shimPath: environment.Shim, shutdown: 10 * time.Second,
		preparedRootFS: map[provider.OpaqueID]isolation.RootfsConfig{rootfulSourceID: {AllowedRoot: filepath.Dir(environment.Rootfs), Rootfs: environment.Rootfs}}}
	harness := &rootfulDaemonHarness{config: config, requestTimeout: rootfulM5RequestTimeout, args: []string{
		"--state", config.statePath, "--runtime-root", config.runtimeRoot, "--socket", config.socketPath, "--cgroup-root", config.cgroupRoot,
		"--shim", config.shimPath, "--prepared-rootfs", string(rootfulSourceID) + "=" + environment.Rootfs, "--shutdown-timeout", config.shutdown.String()}}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	shared := rootfulScenarioOperations("m5r")
	current := &rootfulM5Scenario{harness: harness, ctx: ctx, ops: shared, sandbox: "sandbox-m5r", container: "container-m5r-a"}
	cleaned := false
	// This runs before exact fixture removal, and retains post-cleanup raw state
	// even on a failed assertion. Failure cleanup cannot make the suite pass.
	t.Cleanup(func() {
		cleanupRootfulScenario(harness, current.sandbox, current.container, current.ops, &cleaned)
		if payload, err := os.ReadFile(config.statePath); err == nil {
			if err := os.WriteFile(filepath.Join(runRoot, "cleanup-state.raw.json"), payload, 0600); err != nil {
				t.Error(err)
			}
		} else {
			t.Errorf("retain cleanup state: %v", err)
		}
	})
	if err := harness.Start(ctx); err != nil {
		t.Fatal(err)
	}
	capabilities, err := harness.Client().Capabilities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, runRoot, "capabilities", capabilities)
	if _, err := harness.Client().CreateSandbox(ctx, shared.createSandbox, v1.CreateSandboxRequest{SandboxID: current.sandbox,
		Spec: v1.SandboxSpec{Hostname: "m5r", Network: v1.NetworkIntent{Mode: "none"}}}); err != nil {
		t.Fatal(err)
	}
	var history []rootfulM5OwnerHistory
	var required []string
	for index, name := range []string{"first_attempt_natural_exit_after_reopen", "next_attempt_natural_exit_after_reopen"} {
		letter := string(rune('a' + index))
		ops := rootfulScenarioOperations("m5r-" + letter)
		ops.createSandbox, ops.stopSandbox, ops.deleteSandbox = shared.createSandbox, shared.stopSandbox, shared.deleteSandbox
		current = &rootfulM5Scenario{harness: harness, ctx: ctx, ops: ops, sandbox: "sandbox-m5r", container: "container-m5r-" + letter, attempt: "attempt-m5r-" + letter}
		if !t.Run(name, func(t *testing.T) {
			owners := runRootfulM5ReconnectAttempt(t, current, environment, manager, runRoot, letter, identity)
			if index == 0 {
				history = append(history, owners...)
			} else {
				if !reflect.DeepEqual(history[0].process, owners[0].process) || !reflect.DeepEqual(history[0].digests, owners[0].digests) {
					t.Fatal("next Attempt replaced the shared keeper")
				}
				history = append(history, owners[1])
			}
		}) {
			return
		}
		required = append(required, ops.createContainer, ops.startContainer, ops.deleteContainer)
	}
	if _, err := harness.Client().StopSandbox(ctx, shared.stopSandbox, current.sandbox); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.Client().DeleteSandbox(ctx, shared.deleteSandbox, current.sandbox); err != nil {
		t.Fatal(err)
	}
	assertRootfulOperationEvents(t, harness.Client(), append(required, shared.createSandbox, shared.stopSandbox, shared.deleteSandbox))
	if err := harness.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	retainRootfulM5ReconnectState(t, harness, runRoot, "final-state")
	var ownedNamespaces []isolation.NamespaceEvidence
	for _, owner := range history {
		ownedNamespaces = append(ownedNamespaces, owner.namespaces...)
	}
	writeRootfulM5OutputEvidence(t, runRoot, "cleanup-owned-namespaces", ownedNamespaces)
	finalInventory, inventoryErr := readRootfulM5ReconnectProcesses(ctx, "/proc")
	writeRootfulM5OutputEvidence(t, runRoot, "cleanup-process-inventory", finalInventory)
	finalMounts, finalNamespace, mountErr := readRootfulM5ReconnectHostMountInfo(ctx)
	writeRootfulM5ReconnectRaw(t, filepath.Join(runRoot, "cleanup-host-mountinfo.txt"), finalMounts)
	writeRootfulM5ReconnectRaw(t, filepath.Join(runRoot, "cleanup-host-mountns.txt"), []byte(finalNamespace+"\n"))
	if err := errors.Join(inventoryErr, mountErr, validateRootfulM5ReconnectProcesses(finalInventory)); err != nil {
		t.Fatalf("reconnect final residue inventory: %v", err)
	}
	if finalNamespace != hostNamespace {
		t.Fatal("final mountinfo was not read in the original host mount namespace")
	}
	if err := validateRootfulM5ReconnectMounts(parseRootfulM5WorkspaceMountInfo(t, string(finalMounts)), environment, ownedNamespaces); err != nil {
		t.Fatal(err)
	}
	assertRootfulM5RetiredHistory(t, current, history)
	for _, letter := range []string{"a", "b"} {
		assertRootfulCgroupsAbsent(t, manager, current.sandbox, "attempt-m5r-"+letter)
	}
	if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(config.socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("API socket residue: %v", err)
	}
	writeRootfulM5OutputEvidence(t, runRoot, "cleanup", map[string]any{"scope": rootfulM5ReconnectScope, "attempt_count": 2, "owner_count": 3,
		"public_delete_complete": true, "strong_process_absent": true, "namespace_references_absent": true, "cgroups_absent": true,
		"exact_probe_argv0_absent": true, "owned_host_mounts_absent": true, "owned_nsfs_mounts_absent": true, "host_mount_namespace_unchanged": true,
		"control_sockets_absent": true, "daemon_stopped": true, "m5_complete": false, "hostile_workload_ready": false, "performance_claim": false})
	cleaned = true
	t.Logf("M5_RECONNECT_COMPLETE scope=%s evidence=%s runtime=%s", rootfulM5ReconnectScope, runRoot, runtimeRoot)
}

// preflightRootfulM5Reconnect requires declared fresh KVM identity and absent
// fixture roots before the first mkdir, Go build, mount or lifecycle mutation.
func preflightRootfulM5Reconnect(t *testing.T, environment rootfulTestEnvironment) rootfulM5ReconnectEnvironment {
	t.Helper()
	result := rootfulM5ReconnectEnvironment{Scope: rootfulM5ReconnectScope, Paths: environment, Raw: map[string]string{}}
	for _, entry := range []struct {
		suffix  string
		target  *string
		pattern string
	}{
		{"COMMIT", &result.Candidate, `^[0-9a-f]{40}$`}, {"RUN_ID", &result.RunID, `^[a-z0-9][a-z0-9-]{0,47}$`},
		{"ENVIRONMENT_ID", &result.EnvironmentID, `^[a-z0-9][a-z0-9-]{0,95}$`},
		{"VM_UUID", &result.VMUUID, `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`},
	} {
		*entry.target = os.Getenv("MYDOCKER_ROOTFUL_M5_RECONNECT_" + entry.suffix)
		if !regexp.MustCompile(entry.pattern).MatchString(*entry.target) {
			t.Fatalf("invalid reconnect declaration %s", entry.suffix)
		}
	}
	if !validRootfulM5ReconnectVMUUID(result.VMUUID) {
		t.Fatal("reconnect VM UUID must be canonical and nonzero")
	}
	for name, path := range map[string]string{"sys_vendor": "/sys/class/dmi/id/sys_vendor", "product_name": "/sys/class/dmi/id/product_name", "product_uuid": "/sys/class/dmi/id/product_uuid", "boot_id": "/proc/sys/kernel/random/boot_id"} {
		payload, err := os.ReadFile(path)
		if err != nil || len(payload) == 0 || len(payload) > 4096 {
			t.Fatalf("read VM %s: %v", name, err)
		}
		result.Raw[name] = string(payload)
	}
	if strings.TrimSpace(result.Raw["sys_vendor"]) != "QEMU" || !strings.Contains(strings.ToLower(result.Raw["product_name"]), "q35") ||
		!strings.EqualFold(strings.TrimSpace(result.Raw["product_uuid"]), result.VMUUID) ||
		!regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(strings.TrimSpace(result.Raw["boot_id"])) {
		t.Fatal("reconnect requires the declared fresh QEMU Q35 VM and a valid boot identity")
	}
	runRoot := filepath.Join(environment.WorkRoot, "m5r-"+result.RunID)
	runtimeRoot := filepath.Join(environment.WorkRoot, "r5r")
	for _, path := range []string{runRoot, runtimeRoot, filepath.Join(environment.Rootfs, rootfulM5ReconnectControl), filepath.Join(environment.Rootfs, rootfulM5ReconnectProbePath)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reconnect fixture path must be absent: %s: %v", path, err)
		}
	}
	for _, path := range []string{filepath.Join(runRoot, "socket", "api.sock"), filepath.Join(runtimeRoot, "owners", strings.Repeat("a", 64), "control.sock")} {
		if len(path) >= 108 {
			t.Fatalf("reconnect socket exceeds Linux bound: %s", path)
		}
	}
	return result
}

// validRootfulM5ReconnectVMUUID rejects a missing or placeholder DMI identity
// while preserving the kernel's permissible uppercase hexadecimal spelling.
func validRootfulM5ReconnectVMUUID(value string) bool {
	return value != "00000000-0000-0000-0000-000000000000" && regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`).MatchString(value)
}

// rootfulM5ReconnectProcess preserves exact cmdline bytes, including empty
// kernel-thread records and explicit vanished PIDs, without UTF-8 conversion.
type rootfulM5ReconnectProcess struct {
	PID        int      `json:"pid"`
	State      string   `json:"state"`
	CmdlineHex string   `json:"cmdline_hex"`
	ArgvHex    []string `json:"argv_hex"`
	ExactProbe bool     `json:"exact_probe_argv0"`
}

// rootfulM5ReconnectProcessInventory marks a whole numeric-PID scan complete
// only after every read succeeds or the corresponding process has disappeared.
type rootfulM5ReconnectProcessInventory struct {
	SchemaVersion uint32                      `json:"schema_version"`
	Processes     []rootfulM5ReconnectProcess `json:"processes"`
	Complete      bool                        `json:"complete"`
	Diagnostic    string                      `json:"diagnostic,omitempty"`
}

// decodeRootfulM5ReconnectCommand requires complete NUL framing and compares
// only argv[0]; the test process mentioning the probe in another arg is allowed.
func decodeRootfulM5ReconnectCommand(raw []byte) ([]string, bool, error) {
	argv := []string{}
	if len(raw) > 1<<20 {
		return nil, false, errors.New("proc cmdline exceeds 1 MiB")
	}
	if len(raw) == 0 {
		return argv, false, nil
	}
	if raw[len(raw)-1] != 0 {
		return nil, false, errors.New("proc cmdline has incomplete NUL framing")
	}
	parts := bytes.Split(raw[:len(raw)-1], []byte{0})
	for _, part := range parts {
		argv = append(argv, hex.EncodeToString(part))
	}
	return argv, bytes.Equal(parts[0], []byte(rootfulM5ReconnectProbePath)), nil
}

// readRootfulM5ReconnectProcesses inventories all numeric /proc entries with
// bounded raw reads. Permission, framing, close, cancellation and overflow errors
// retain a partial diagnostic inventory and can never authorize absence.
func readRootfulM5ReconnectProcesses(ctx context.Context, procRoot string) (result rootfulM5ReconnectProcessInventory, resultErr error) {
	result = rootfulM5ReconnectProcessInventory{SchemaVersion: 1, Processes: []rootfulM5ReconnectProcess{}}
	defer func() {
		if resultErr != nil {
			result.Diagnostic = resultErr.Error()
		}
	}()
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return result, err
	}
	var total int
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || strconv.Itoa(pid) != entry.Name() {
			continue
		}
		if len(result.Processes) >= 65536 {
			return result, errors.New("proc inventory exceeds process count bound")
		}
		record := rootfulM5ReconnectProcess{PID: pid, State: "read", ArgvHex: []string{}}
		raw, err := readRootfulM5ReconnectBounded(filepath.Join(procRoot, entry.Name(), "cmdline"), 1<<20)
		record.CmdlineHex = hex.EncodeToString(raw)
		total += len(raw)
		if total > 32<<20 {
			result.Processes = append(result.Processes, record)
			return result, errors.New("proc inventory exceeds aggregate byte bound")
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			record.State = "vanished"
			result.Processes = append(result.Processes, record)
			continue
		}
		if err == nil {
			record.ArgvHex, record.ExactProbe, err = decodeRootfulM5ReconnectCommand(raw)
		}
		result.Processes = append(result.Processes, record)
		if err != nil {
			return result, fmt.Errorf("read proc %d cmdline: %w", pid, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	result.Complete = true
	return result, nil
}

// validateRootfulM5ReconnectProcesses rejects any remaining exact probe, even
// with an unexpected mode; an empty or partial inventory is not an absence proof.
func validateRootfulM5ReconnectProcesses(inventory rootfulM5ReconnectProcessInventory) error {
	if inventory.SchemaVersion != 1 || !inventory.Complete || inventory.Diagnostic != "" || len(inventory.Processes) == 0 {
		return errors.New("incomplete reconnect process inventory")
	}
	for _, process := range inventory.Processes {
		if process.ExactProbe {
			return fmt.Errorf("reconnect probe remains at PID %d", process.PID)
		}
	}
	return nil
}

// readRootfulM5ReconnectBounded reaches EOF within its explicit limit and reports
// close errors; it never treats an interrupted or oversized proc read as empty.
func readRootfulM5ReconnectBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	payload, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	closeErr := file.Close()
	// A disappeared process cannot mask a simultaneous close or bound error;
	// only an otherwise successful close permits ENOENT/ESRCH classification.
	if closeErr != nil {
		return payload, fmt.Errorf("bounded read close failure: %v; read error: %v", closeErr, readErr)
	}
	if int64(len(payload)) > limit {
		return payload, fmt.Errorf("read exceeds byte bound; read error: %v", readErr)
	}
	return payload, readErr
}

// readRootfulM5ReconnectHostMountInfo captures the complete host table between
// two matching current-thread namespace observations, without entering a namespace.
func readRootfulM5ReconnectHostMountInfo(ctx context.Context) ([]byte, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	before, err := os.Readlink("/proc/thread-self/ns/mnt")
	if err != nil {
		return nil, "", err
	}
	if !regexp.MustCompile(`^mnt:\[[1-9][0-9]*\]$`).MatchString(before) {
		return nil, before, errors.New("invalid host mount namespace identity")
	}
	payload, readErr := readRootfulM5ReconnectBounded("/proc/thread-self/mountinfo", 16<<20)
	after, afterErr := os.Readlink("/proc/thread-self/ns/mnt")
	if before != after {
		afterErr = errors.Join(afterErr, errors.New("mount namespace changed while reading mountinfo"))
	}
	if len(payload) == 0 || payload[len(payload)-1] != '\n' || bytes.IndexByte(payload, 0) >= 0 {
		readErr = errors.Join(readErr, errors.New("incomplete mountinfo framing"))
	}
	return payload, before, errors.Join(readErr, afterErr, ctx.Err())
}

// validateRootfulM5ReconnectMounts checks every parsed record, rejecting mounts
// or bind sources under this dedicated work/rootfs/cgroup scope and nsfs pins
// of every namespace captured from the two Attempts and shared keeper.
func validateRootfulM5ReconnectMounts(mounts []rootfulM5WorkspaceMount, environment rootfulTestEnvironment, namespaces []isolation.NamespaceEvidence) error {
	if len(mounts) == 0 {
		return errors.New("empty host mount table")
	}
	wanted := map[string]bool{}
	for _, namespace := range namespaces {
		if !namespace.Type.Valid() || namespace.Inode == 0 {
			return errors.New("invalid owned namespace inventory")
		}
		kind := string(namespace.Type)
		if namespace.Type == isolation.NamespaceMount {
			kind = "mnt"
		}
		if namespace.Type == isolation.NamespaceNetwork {
			kind = "net"
		}
		wanted[fmt.Sprintf("%s:[%d]", kind, namespace.Inode)] = true
	}
	for _, mount := range mounts {
		if !filepath.IsAbs(mount.target) || filepath.Clean(mount.target) != mount.target {
			return errors.New("invalid host mount target")
		}
		for _, field := range []string{mount.target, mount.root, mount.source} {
			if strings.IndexByte(field, 0) >= 0 {
				return errors.New("NUL in mountinfo field")
			}
			for _, root := range []string{environment.WorkRoot, environment.Rootfs, environment.CgroupRoot} {
				if root == "" || root == "/" || filepath.Clean(root) != root || !filepath.IsAbs(root) {
					return errors.New("invalid reconnect mount inventory scope")
				}
				if field == root || strings.HasPrefix(field, root+"/") {
					return fmt.Errorf("owned host mount/bind residue: mount %d target %q field %q", mount.id, mount.target, field)
				}
			}
		}
		if mount.fs == "nsfs" && (wanted[strings.TrimPrefix(mount.root, "/")] || wanted[strings.TrimPrefix(mount.source, "/")]) {
			return fmt.Errorf("owned namespace remains mounted: mount %d root %q target %q", mount.id, mount.root, mount.target)
		}
	}
	return nil
}

// writeRootfulM5ReconnectRaw preserves exact readback bytes under a fresh name;
// incomplete final inventory is retained before its gate reports failure.
func writeRootfulM5ReconnectRaw(t *testing.T, path string, payload []byte) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, writeErr := file.Write(payload)
	if n != len(payload) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
}

// TestRootfulM5ReconnectResidueContracts uses only raw strings and temp files;
// it exercises probe discrimination, incomplete inventories, bound reads and
// foreign-path nsfs pins without reading host /proc or issuing a mount syscall.
func TestRootfulM5ReconnectResidueContracts(t *testing.T) {
	for _, test := range []struct {
		name, raw  string
		match, bad bool
	}{
		{"rw", rootfulM5ReconnectProbePath + "\x00rw\x00", true, false},
		{"unexpected_mode", rootfulM5ReconnectProbePath + "\x00other\x00", true, false},
		{"argument_only", "/bin/sh\x00" + rootfulM5ReconnectProbePath + "\x00", false, false},
		{"similar_name", rootfulM5ReconnectProbePath + "-other\x00", false, false},
		{"binary", "/bin/other\x00\xff\x00", false, false},
		{"kernel_thread", "", false, false}, {"truncated", rootfulM5ReconnectProbePath, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			argv, match, err := decodeRootfulM5ReconnectCommand([]byte(test.raw))
			if (err != nil) != test.bad || match != test.match {
				t.Fatalf("argv=%v match=%t err=%v", argv, match, err)
			}
		})
	}
	if validRootfulM5ReconnectVMUUID("00000000-0000-0000-0000-000000000000") || !validRootfulM5ReconnectVMUUID("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE") {
		t.Fatal("VM UUID placeholder boundary")
	}
	procRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(procRoot, "101"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "101", "cmdline"), []byte("/bin/other\x00"), 0600); err != nil {
		t.Fatal(err)
	}
	inventory, err := readRootfulM5ReconnectProcesses(context.Background(), procRoot)
	if err != nil || validateRootfulM5ReconnectProcesses(inventory) != nil || inventory.Processes[0].CmdlineHex != hex.EncodeToString([]byte("/bin/other\x00")) {
		t.Fatalf("temp proc inventory: %+v %v", inventory, err)
	}
	inventory.Processes[0].ExactProbe = true
	if validateRootfulM5ReconnectProcesses(inventory) == nil {
		t.Fatal("probe residue accepted")
	}
	inventory.Processes[0].ExactProbe = false
	inventory.Complete = false
	if validateRootfulM5ReconnectProcesses(inventory) == nil {
		t.Fatal("partial inventory accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := readRootfulM5ReconnectProcesses(ctx, procRoot); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled inventory accepted")
	}
	if _, err := readRootfulM5ReconnectBounded(filepath.Join(procRoot, "101", "cmdline"), 2); err == nil {
		t.Fatal("bounded read overflow accepted")
	}
	environment := rootfulTestEnvironment{WorkRoot: "/mrc", Rootfs: "/fixture", CgroupRoot: "/sys/fs/cgroup/reconnect"}
	namespaces := []isolation.NamespaceEvidence{{Type: isolation.NamespaceMount, Inode: 777}}
	baseline := "20 1 8:1 / / rw,relatime - ext4 /dev/vda1 rw\n"
	for _, test := range []struct {
		name, line string
		bad        bool
	}{
		{"clean", "", false},
		{"target", "21 20 0:2 / /mrc/r5r rw - tmpfs tmpfs rw\n", true},
		{"root_bind", "21 20 8:1 /fixture /unrelated rw - ext4 /dev/vda1 rw\n", true},
		{"escaped_target", `21 20 0:2 / /mrc/name\040with\040spaces rw - tmpfs tmpfs rw` + "\n", true},
		{"namespace_pin", "21 20 0:4 mnt:[777] /unrelated rw - nsfs nsfs rw\n", true},
		{"foreign_namespace", "21 20 0:4 mnt:[778] /unrelated rw - nsfs nsfs rw\n", false},
		{"similar_scope", "21 20 0:2 / /mrc-other rw - tmpfs tmpfs rw\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateRootfulM5ReconnectMounts(parseRootfulM5WorkspaceMountInfo(t, baseline+test.line), environment, namespaces)
			if (err != nil) != test.bad {
				t.Fatalf("mount residue result: %v", err)
			}
		})
	}
}

// prepareRootfulM5ReconnectProbe compiles only after all VM gates, installs one
// exact static test inode, and creates a root-owned non-writable handshake dir.
func prepareRootfulM5ReconnectProbe(t *testing.T, environment rootfulTestEnvironment, root string) {
	t.Helper()
	source, binary := filepath.Join(root, "m5-reconnect-probe.go"), filepath.Join(root, "m5-reconnect-probe")
	if err := os.WriteFile(source, []byte(rootfulM5ReconnectProbeSource), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", binary, source)
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "CGO_ENABLED=") && !strings.HasPrefix(value, "GOTOOLCHAIN=") {
			command.Env = append(command.Env, value)
		}
	}
	command.Env = append(command.Env, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build reconnect probe: %v: %s", err, output)
	}
	if err := requireRootOwnedRegular(binary, true); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	installed := filepath.Join(environment.Rootfs, rootfulM5ReconnectProbePath)
	if err := requireNoSymlinkTraversal(filepath.Dir(installed), "reconnect probe directory"); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5ReconnectFixture(t, installed, payload, 0755)
	actual, err := os.ReadFile(installed)
	if err != nil || !bytes.Equal(actual, payload) {
		t.Fatalf("installed reconnect binary differs: %v", err)
	}
	control := filepath.Join(environment.Rootfs, rootfulM5ReconnectControl)
	if err := os.Mkdir(control, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(control, 0755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(control)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		current, err := os.Lstat(control)
		if err != nil || !os.SameFile(info, current) {
			t.Errorf("control directory changed; no cleanup: %v", err)
			return
		}
		if err := os.Remove(control); err != nil {
			t.Error(err)
		}
	})
	writeRootfulM5OutputEvidence(t, root, "probe-hashes", map[string]string{"source_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(rootfulM5ReconnectProbeSource))), "binary_sha256": fmt.Sprintf("%x", sha256.Sum256(payload)), "installed_path": installed, "control_path": control})
}

// writeRootfulM5ReconnectFixture creates a unique trusted fixture, checks the
// complete write and sync, and later removes only that exact recorded inode.
func writeRootfulM5ReconnectFixture(t *testing.T, path string, payload []byte, mode os.FileMode) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(info, current) {
			t.Errorf("fixture replaced; no cleanup: %s: %v", path, err)
			return
		}
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
	})
	n, writeErr := file.Write(payload)
	if n != len(payload) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, file.Chmod(mode), file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
}

// rootfulM5ReconnectLive contains strong kernel facts and byte hashes, never
// retained pidfds; all read-only descriptors close before the daemon is stopped.
type rootfulM5ReconnectLive struct {
	Owner          ownership.OwnerKey            `json:"owner"`
	ConfigSHA256   string                        `json:"config_sha256"`
	LaunchSHA256   string                        `json:"launch_sha256"`
	ConfigEvidence string                        `json:"config_evidence_sha256"`
	Process        isolation.ProcessEvidence     `json:"process"`
	Namespaces     []isolation.NamespaceEvidence `json:"namespaces"`
	Child          *isolation.ProcessEvidence    `json:"child,omitempty"`
}

// captureRootfulM5ReconnectLive revalidates the original config/ready journal,
// namespace handles and the sole workload child's executable inode and cgroup.
func captureRootfulM5ReconnectLive(t *testing.T, scenario *rootfulM5Scenario, environment rootfulTestEnvironment) []rootfulM5ReconnectLive {
	t.Helper()
	return captureRootfulM5LiveExecutable(t, scenario, environment, rootfulM5ReconnectProbePath)
}

// captureRootfulM5LiveExecutable binds both owner records and the sole actual
// workload child to the installed executable selected by the trusted fixture.
func captureRootfulM5LiveExecutable(t *testing.T, scenario *rootfulM5Scenario, environment rootfulTestEnvironment, executablePath string) []rootfulM5ReconnectLive {
	t.Helper()
	var result []rootfulM5ReconnectLive
	for _, entry := range []struct {
		op, target string
		kind       operation.TargetKind
		mode       shim.Mode
		namespaces []isolation.NamespaceType
	}{
		{scenario.ops.createSandbox, scenario.sandbox, operation.TargetSandbox, shim.ModeKeeper, []isolation.NamespaceType{isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork}},
		{scenario.ops.createContainer, scenario.container, operation.TargetContainer, shim.ModeInit, []isolation.NamespaceType{isolation.NamespacePID, isolation.NamespaceMount}},
	} {
		owner, err := ownership.NewOwnerKey(operation.OperationID(entry.op), operation.Target{Kind: entry.kind, ID: entry.target}, domain.InitialGeneration)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(scenario.harness.config.runtimeRoot, "owners", owner.Token)
		config, err := shim.LoadRuntimeConfig(filepath.Join(dir, "shim.json"))
		if err != nil {
			t.Fatal(err)
		}
		digest, err := shim.RuntimeConfigEvidence(config)
		if err != nil || digest != config.WrapperEvidence || config.Owner != owner || config.Mode != entry.mode {
			t.Fatalf("reconnect config authority: %v", err)
		}
		configBytes, _, err := readRootfulM5HistoryFile(filepath.Join(dir, "shim.json"))
		if err != nil {
			t.Fatal(err)
		}
		launchBytes, _, err := readRootfulM5HistoryFile(filepath.Join(dir, "launch.json"))
		if err != nil {
			t.Fatal(err)
		}
		launch, err := decodeRootfulM5Launch(launchBytes, config)
		if err != nil {
			t.Fatal(err)
		}
		namespaces, err := captureRootfulM5Namespaces(scenario.ctx, *launch.ProcessEvidence, entry.namespaces)
		if err != nil {
			t.Fatal(err)
		}
		proof := rootfulM5ReconnectLive{Owner: owner, ConfigSHA256: fmt.Sprintf("%x", sha256.Sum256(configBytes)), LaunchSHA256: fmt.Sprintf("%x", sha256.Sum256(launchBytes)), ConfigEvidence: digest, Process: *launch.ProcessEvidence, Namespaces: namespaces}
		if entry.mode == shim.ModeInit {
			if string(config.AttemptID) != scenario.attempt || !reflect.DeepEqual(config.Process.Argv, scenario.process.Argv) {
				t.Fatal("reconnect init input differs")
			}
			// The tracer starts its child on a locked Go OS thread, which may
			// not be the thread-group leader. Read the exact owned cgroup's
			// process inventory instead of only the leader's children file.
			children, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", proof.Process.CgroupPath, "cgroup.procs"))
			if err != nil {
				t.Fatal(err)
			}
			pids := strings.Fields(string(children))
			if len(pids) != 2 || len(children) > 4096 {
				t.Fatalf("expected init and one workload in the exact Attempt cgroup, got %q", children)
			}
			pid, initCount := 0, 0
			for _, value := range pids {
				member, err := strconv.Atoi(value)
				if err != nil || member <= 0 || strconv.Itoa(member) != value {
					t.Fatalf("malformed Attempt cgroup member: %q", value)
				}
				if member == proof.Process.PID {
					initCount++
				} else {
					pid = member
				}
			}
			if initCount != 1 || pid == 0 {
				t.Fatal("Attempt cgroup does not contain the exact init and one other process")
			}
			exePath := fmt.Sprintf("/proc/%d/exe", pid)
			executable, err := os.Readlink(exePath)
			if err != nil {
				t.Fatal(err)
			}
			installed, err := os.Stat(filepath.Join(environment.Rootfs, executablePath))
			if err != nil {
				t.Fatal(err)
			}
			actual, err := os.Stat(exePath)
			if err != nil || !os.SameFile(installed, actual) {
				t.Fatalf("workload executable inode differs: %v", err)
			}
			handle, err := isolation.CaptureProcessHandle(scenario.ctx, isolation.NewSystemOps(), pid, isolation.ProcessOwner{CgroupPath: proof.Process.CgroupPath, Executable: executable})
			if err != nil {
				t.Fatal(err)
			}
			child, readErr := handle.Evidence()
			if err := errors.Join(readErr, handle.Close()); err != nil {
				t.Fatal(err)
			}
			proof.Child = &child
		}
		result = append(result, proof)
	}
	return result
}

// runRootfulM5ReconnectAttempt proves a retained Running workload survives a
// normal daemon restart, then exits naturally after an explicit host handshake.
func runRootfulM5ReconnectAttempt(t *testing.T, scenario *rootfulM5Scenario, environment rootfulTestEnvironment, manager *cgroupv2.Manager, root, letter string, identity rootfulM5ReconnectEnvironment) []rootfulM5OwnerHistory {
	t.Helper()
	nonce := fmt.Sprintf("%x", sha256.Sum256([]byte(identity.Candidate+":"+identity.RunID+":"+letter)))
	scenario.create(t, []string{rootfulM5ReconnectProbePath, letter, nonce}, true)
	created, err := scenario.harness.Client().GetContainer(scenario.ctx, scenario.container)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, letter+"-created", created)
	start, err := startM5Container(scenario.ctx, scenario.harness.Client().StartContainer, scenario.ops.startContainer, scenario.container, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, letter+"-start", start)
	waitRootfulM5ReconnectPrefix(t, scenario, letter, nonce)
	before := readRootfulM5Output(t, scenario, root, letter+"-before", false)
	wantOut, wantErr := rootfulM5ReconnectBytes(letter, nonce, false)
	if !bytes.Equal(before.Stdout, wantOut) || !bytes.Equal(before.Stderr, wantErr) {
		t.Fatal("initial binary prefix differs")
	}
	live := captureRootfulM5ReconnectLive(t, scenario, environment)
	if live[1].Process.BootID != strings.TrimSpace(identity.Raw["boot_id"]) || live[1].Child.BootID != live[1].Process.BootID {
		t.Fatal("workload boot differs from declared VM")
	}
	writeRootfulM5OutputEvidence(t, root, letter+"-live-before", live)
	pending := requireRootfulM5ReconnectRunning(t, scenario, root, letter+"-pending-before", start.Container)
	initialOp, err := scenario.harness.Client().GetOperation(scenario.ctx, scenario.ops.startContainer)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, letter+"-start-operation", initialOp)
	retainRootfulM5ReconnectState(t, scenario.harness, root, letter+"-state-before")
	if err := scenario.harness.Stop(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	retainRootfulM5ReconnectState(t, scenario.harness, root, letter+"-state-daemon-stopped")
	if err := scenario.harness.Start(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	_ = requireRootfulM5ReconnectRunning(t, scenario, root, letter+"-pending-reopened", pending.Container)
	afterLive := captureRootfulM5ReconnectLive(t, scenario, environment)
	writeRootfulM5OutputEvidence(t, root, letter+"-live-reopened", afterLive)
	if !reflect.DeepEqual(live, afterLive) {
		t.Fatal("daemon reopen replaced the original workload, keeper, init or namespace")
	}
	after := readRootfulM5Output(t, scenario, root, letter+"-reopened-unsealed", false)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("daemon reopen changed pending raw output")
	}
	reopenedOp, err := scenario.harness.Client().GetOperation(scenario.ctx, scenario.ops.startContainer)
	if err != nil || !reflect.DeepEqual(initialOp, reopenedOp) {
		t.Fatalf("original Start operation changed: %v", err)
	}
	writeRootfulM5OutputEvidence(t, root, letter+"-reopened-start-operation", reopenedOp)
	retainRootfulM5ReconnectState(t, scenario.harness, root, letter+"-state-reopened")
	// The non-root workload cannot create or change its release file. It has
	// emitted the complete prefix and remains alive until this post-reopen step.
	publishRootfulM5ReconnectRelease(t, filepath.Join(environment.Rootfs, rootfulM5ReconnectControl), letter, []byte(nonce+"\n"))
	writeRootfulM5OutputEvidence(t, root, letter+"-release", map[string]string{"attempt_id": scenario.attempt, "nonce": nonce, "content_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(nonce+"\n")))})
	wait := waitRootfulM5Output(t, scenario, root, letter+"-natural")
	if wait.Container.Status.Outcome.Presence != "captured" || wait.Container.Status.Outcome.ExitCode == nil || *wait.Container.Status.Outcome.ExitCode != 23 || len(wait.Container.Status.Conditions) != 0 {
		t.Fatalf("reconnected natural exit is not exact captured 23: %s", mustRootfulM5JSON(t, wait))
	}
	complete := readRootfulM5Output(t, scenario, root, letter+"-complete", true)
	wantOut, wantErr = rootfulM5ReconnectBytes(letter, nonce, true)
	if !bytes.Equal(complete.Stdout, wantOut) || !bytes.Equal(complete.Stderr, wantErr) || complete.Completion.Completion.StdoutSequence < 2 || complete.Completion.Completion.StderrSequence < 2 {
		t.Fatal("reconnected binary stream loss, transcode or incomplete framing")
	}
	owners := captureRootfulM5History(t, scenario, false)
	if owners[1].process != live[1].Process {
		t.Fatal("terminal history replaced init identity")
	}
	if err := requireRootfulM5ProcessAbsent("/proc", *live[1].Child); err != nil {
		t.Fatal(err)
	}
	retainRootfulM5ReconnectState(t, scenario.harness, root, letter+"-state-terminal")
	if _, err := scenario.harness.Client().DeleteContainer(scenario.ctx, scenario.ops.deleteContainer, scenario.container); err != nil {
		t.Fatal(err)
	}
	if err := validateRootfulM5HistoryDirectory(owners[1]); err != nil {
		t.Fatal(err)
	}
	if err := requireRootfulM5ProcessAbsent("/proc", owners[1].process); err != nil {
		t.Fatal(err)
	}
	if err := requireRootfulM5NamespacesUnreferenced(scenario.ctx, "/proc", owners[1].namespaces); err != nil {
		t.Fatal(err)
	}
	path, err := manager.AttemptPath(domain.SandboxID(scenario.sandbox), domain.AttemptID(scenario.attempt))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired Attempt cgroup remains: %v", err)
	}
	retainRootfulM5ReconnectState(t, scenario.harness, root, letter+"-state-deleted")
	t.Logf("M5_RECONNECT_ATTEMPT_COMPLETE attempt=%s exit=23 same_process=true", scenario.attempt)
	return owners
}

// publishRootfulM5ReconnectRelease makes the complete synced nonce visible in
// one no-replacement link operation. The probe must never observe an empty or
// partially written release file between O_EXCL creation and Write.
func publishRootfulM5ReconnectRelease(t *testing.T, directory, letter string, payload []byte) {
	t.Helper()
	pending, path := filepath.Join(directory, "."+letter+".pending"), filepath.Join(directory, letter)
	writeRootfulM5ReconnectFixture(t, pending, payload, 0444)
	info, err := os.Lstat(pending)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Link(pending, path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(info, current) {
			t.Errorf("release replaced; no cleanup: %v", err)
			return
		}
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
	})
	parent, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(parent.Sync(), parent.Close()); err != nil {
		t.Fatal(err)
	}
}

// requireRootfulM5ReconnectRunning checks the public exact-Attempt wait without
// mutation; a fresh daemon must retain the original verified identity and spec.
func requireRootfulM5ReconnectRunning(t *testing.T, scenario *rootfulM5Scenario, root, name string, expected v1.Container) v1.WaitContainerResponse {
	t.Helper()
	response, err := scenario.harness.Client().WaitContainer(scenario.ctx, scenario.container, scenario.attempt, 0)
	if err != nil || response.Satisfied || response.Container.Status.Phase != "running" || len(response.Container.Status.Conditions) != 0 || response.Container.Status.ProcessIdentity == nil ||
		!reflect.DeepEqual(response.Container.Status.ProcessIdentity, expected.Status.ProcessIdentity) || !reflect.DeepEqual(response.Container.Spec, expected.Spec) {
		t.Fatalf("original Attempt failed to reconnect as Running: %+v %v", response, err)
	}
	writeRootfulM5OutputEvidence(t, root, name, response)
	return response
}

// rootfulM5ReconnectBytes independently defines exact per-stream prefixes and
// suffixes including NUL/non-UTF8; frame boundaries are intentionally unspecified.
func rootfulM5ReconnectBytes(letter, nonce string, complete bool) ([]byte, []byte) {
	stdout := append(rootfulM5OutputBytes(2*65536+17, 7), []byte("\nM5_RECONNECT_READY "+letter+" "+nonce+"\n")...)
	stderr := rootfulM5OutputBytes(2*65536+9, 199)
	if complete {
		stdout = append(stdout, rootfulM5OutputBytes(65536+31, 41)...)
		stderr = append(stderr, rootfulM5OutputBytes(65536+23, 123)...)
	}
	return stdout, stderr
}

// waitRootfulM5ReconnectPrefix polls complete newline records plus both binary
// prefixes; a partial pipe frame can never be mistaken for probe readiness.
func waitRootfulM5ReconnectPrefix(t *testing.T, scenario *rootfulM5Scenario, letter, nonce string) {
	t.Helper()
	wantOut, wantErr := rootfulM5ReconnectBytes(letter, nonce, false)
	var stdout, stderr []byte
	var cursor v1.LogCursor
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	reads := m5ReconnectLogRead{ContainerID: scenario.container, AttemptID: scenario.attempt}
	defer func() { t.Logf("M5_RECONNECT_PREFIX_READS %s", mustRootfulM5JSON(t, reads)) }()
	for {
		page, err := readM5LogPage(scenario.ctx, &reads, cursor, 64, ticker.C, scenario.harness.Client().Logs, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		for _, frame := range page.Frames {
			if frame.Stream == "stdout" {
				stdout = append(stdout, frame.Payload...)
			} else if frame.Stream == "stderr" {
				stderr = append(stderr, frame.Payload...)
			} else {
				t.Fatal("unknown stream")
			}
		}
		if !bytes.HasPrefix(wantOut, stdout) || !bytes.HasPrefix(wantErr, stderr) {
			t.Fatal("unexpected pre-release output or duplicate execution")
		}
		if bytes.Equal(wantOut, stdout) && bytes.Equal(wantErr, stderr) {
			return
		}
		cursor = page.NextCursor
		select {
		case <-scenario.ctx.Done():
			t.Fatal(scenario.ctx.Err())
		case <-ticker.C:
		}
	}
}

// retainRootfulM5ReconnectState copies the actual atomic state envelope bytes
// for later independent checksum, owner, receipt and operation verification.
func retainRootfulM5ReconnectState(t *testing.T, harness *rootfulDaemonHarness, root, name string) {
	t.Helper()
	payload, _, err := readRootfulM5HistoryFile(harness.config.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(payload) {
		t.Fatal("state envelope is invalid JSON")
	}
	file, err := os.OpenFile(filepath.Join(root, name+".raw.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, writeErr := file.Write(payload)
	if n != len(payload) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
}

// rootfulM5ReconnectProbeSource is a static test-only workload. File polling is
// a bounded explicit handshake, not evidence that daemon recovery has finished.
const rootfulM5ReconnectProbeSource = `package main
import("bytes";"fmt";"os";"time")
// emit writes the complete deterministic binary stream or exits distinctly.
func emit(file *os.File,n,seed int){p:=make([]byte,n);for i:=range p{p[i]=byte(i*31+seed)};for len(p)>0{k,e:=file.Write(p);if e!=nil||k==0{os.Exit(91)};p=p[k:]}}
// main waits for a unique root-owned release nonce after emitting both prefixes.
func main(){if len(os.Args)!=3||(os.Args[1]!="a"&&os.Args[1]!="b")||len(os.Args[2])!=64||os.Getuid()!=65532||os.Getgid()!=65532{os.Exit(92)}
path:="/m5-reconnect-control/"+os.Args[1];if _,e:=os.Lstat(path);!os.IsNotExist(e){os.Exit(93)}
emit(os.Stdout,2*65536+17,7);emit(os.Stderr,2*65536+9,199)
if _,e:=fmt.Fprintf(os.Stdout,"\nM5_RECONNECT_READY %s %s\n",os.Args[1],os.Args[2]);e!=nil{os.Exit(94)}
deadline:=time.Now().Add(4*time.Minute)
for {p,e:=os.ReadFile(path);if e==nil{if !bytes.Equal(p,[]byte(os.Args[2]+"\n")){os.Exit(95)};break};if !os.IsNotExist(e)||time.Now().After(deadline){os.Exit(96)};time.Sleep(10*time.Millisecond)}
emit(os.Stdout,65536+31,41);emit(os.Stderr,65536+23,123);os.Exit(23)}
`
