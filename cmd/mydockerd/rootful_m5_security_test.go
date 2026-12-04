//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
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
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/daemon"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/lifecycle"
	"mydocker/internal/logstore"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/server"
	"mydocker/internal/shim"
	"mydocker/internal/slim"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
	clientpkg "mydocker/pkg/client"
)

const (
	rootfulM5ProbePath = "/bin/mydocker-m5-security-probe"
	// These are bounded correctness budgets, never latency acceptance limits.
	rootfulM5RequestTimeout  = 45 * time.Second
	rootfulM5ScenarioTimeout = 3 * time.Minute
)

// TestRootfulM5RestrictedSecurityAcceptance verifies the first security slice
// through public lifecycle APIs only after every disposable-VM read-only gate.
// It does not establish the remaining M5 LSM, workspace, PTY or hostile-code contract.
func TestRootfulM5RestrictedSecurityAcceptance(t *testing.T) {
	environment, manager := preflightRootfulM5(t)
	runRoot, err := os.MkdirTemp(environment.WorkRoot, "m5-run-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Logf("M5 security evidence root (retained): %s", runRoot)
	prepareRootfulM5Probe(t, environment, runRoot)
	scenarios := []struct {
		name string
		run  func(*testing.T)
	}{
		{"restricted_policy_denials_and_descendant_inheritance", func(t *testing.T) { runRootfulM5Policy(t, environment, runRoot, manager) }},
		{"fast_exit_and_legacy_compatibility", func(t *testing.T) { runRootfulM5FastAndLegacy(t, environment, runRoot, manager) }},
		{"daemon_reopen_signal_and_descendant_cleanup", func(t *testing.T) { runRootfulM5Signal(t, environment, runRoot, manager) }},
		{"missing_executable_unknown_and_exact_replay", func(t *testing.T) { runRootfulM5Unknown(t, environment, runRoot, manager) }},
	}
	for _, scenario := range scenarios {
		if !t.Run(scenario.name, scenario.run) {
			return
		}
	}
}

// preflightRootfulM5 performs no mutation: the existing explicit disposable
// gate, owned paths, delegated controllers and kernel security support must all pass.
func preflightRootfulM5(t *testing.T) (rootfulTestEnvironment, *cgroupv2.Manager) {
	t.Helper()
	environment, manager := inspectRootfulM5Environment(t)
	t.Cleanup(func() {
		if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
			t.Errorf("M5 cgroup residue: %v", err)
		}
	})
	return environment, manager
}

// inspectRootfulM5Environment checks the disposable guest and initially empty cgroup root.
// Each caller must separately check its expected end-of-phase resource inventory.
func inspectRootfulM5Environment(t *testing.T) (rootfulTestEnvironment, *cgroupv2.Manager) {
	t.Helper()
	environment, enabled, err := loadRootfulTestEnvironment(os.LookupEnv)
	if err != nil {
		t.Fatalf("M5 safety gate before mutation: %v", err)
	}
	if !enabled {
		t.Skip("M5 requires the documented explicitly opted-in disposable rootful VM")
	}
	config := isolation.DefaultPreflightConfig()
	config.CgroupRoot = environment.CgroupRoot
	config.ForPrivilegedTest, config.AllowPrivilegedTest, config.DisposableEnvironment = true, true, true
	if err := isolation.ValidatePrivilegedTest(config); err != nil {
		t.Fatal(err)
	}
	report, err := isolation.PreflightSystem(context.Background(), config)
	if err != nil || !report.PrivilegedTestAllowed || !report.Rootful || !report.CgroupV2 || !report.Pidfd {
		t.Fatalf("M5 read-only system preflight: report=%+v error=%v", report, err)
	}
	if err := validateRootfulTestPaths(environment); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"r5p", "r5f", "r5s", "r5u", "r5l"} {
		if _, err := os.Lstat(filepath.Join(environment.WorkRoot, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reserved M5 runtime %s is not absent: %v", name, err)
		}
	}
	manager, err := cgroupv2.NewManager(cgroupv2.Config{Root: environment.CgroupRoot}, cgroupv2.OSFileSystem{}, cgroupv2.LinuxHostProbe{})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Preflight(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := (slim.OSProcessFactory{}).Preflight(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
		t.Fatal(err)
	}
	if err := inspectRootfulM5Kernel(); err != nil {
		t.Fatalf("M5 read-only security preflight before mutation: %v", err)
	}
	return environment, manager
}

// inspectRootfulM5Kernel requires an unfiltered privileged tracer and a kernel
// configured for exact seccomp filter readback, without installing any filter.
func inspectRootfulM5Kernel() error {
	if runtime.GOARCH != "amd64" {
		return errors.New("M5 requires amd64")
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	fields := make(map[string]string)
	for _, line := range strings.Split(string(status), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if key != "Seccomp" && key != "CapEff" {
			continue
		}
		if !ok || fields[key] != "" {
			return errors.New("ambiguous tracer security status")
		}
		fields[key] = strings.TrimSpace(value)
	}
	capabilities, err := strconv.ParseUint(fields["CapEff"], 16, 64)
	if err != nil || capabilities&(1<<unix.CAP_SYS_ADMIN) == 0 || fields["Seccomp"] != "0" {
		return fmt.Errorf("tracer requires seccomp=0 and CAP_SYS_ADMIN: %v", fields)
	}
	var name unix.Utsname
	if err := unix.Uname(&name); err != nil {
		return err
	}
	release := unix.ByteSliceToString(name.Release[:])
	data, err := os.ReadFile("/boot/config-" + release)
	if errors.Is(err, os.ErrNotExist) {
		file, openErr := os.Open("/proc/config.gz")
		if openErr != nil {
			return fmt.Errorf("kernel config unavailable: %w", openErr)
		}
		defer file.Close()
		reader, gzipErr := gzip.NewReader(file)
		if gzipErr != nil {
			return gzipErr
		}
		defer reader.Close()
		data, err = io.ReadAll(io.LimitReader(reader, (4<<20)+1))
	}
	if err != nil {
		return err
	}
	if len(data) > 4<<20 {
		return errors.New("kernel config exceeds bound")
	}
	for _, option := range []string{"CONFIG_SECCOMP=y", "CONFIG_SECCOMP_FILTER=y", "CONFIG_CHECKPOINT_RESTORE=y"} {
		if strings.Count("\n"+string(data), "\n"+option+"\n") != 1 {
			return fmt.Errorf("kernel lacks exact %s", option)
		}
	}
	return nil
}

// prepareRootfulM5Probe builds the fixed source only in the gated VM and
// publishes one exclusive rootfs inode; cleanup never removes a replacement.
func prepareRootfulM5Probe(t *testing.T, environment rootfulTestEnvironment, runRoot string) {
	t.Helper()
	sourcePath, binaryPath := filepath.Join(runRoot, "m5-security-probe.go"), filepath.Join(runRoot, "m5-security-probe")
	if err := os.WriteFile(sourcePath, []byte(rootfulM5ProbeSource), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", binaryPath, sourcePath)
	// The test package runs beneath this module; dependency resolution uses
	// the candidate's pinned go.mod, never a generated replacement module.
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "CGO_ENABLED=") && !strings.HasPrefix(value, "GOTOOLCHAIN=") {
			command.Env = append(command.Env, value)
		}
	}
	command.Env = append(command.Env, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build M5 probe: %v: %s", err, output)
	}
	if err := requireRootOwnedRegular(binaryPath, true); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	destinationPath := filepath.Join(environment.Rootfs, strings.TrimPrefix(rootfulM5ProbePath, "/"))
	if err := requireNoSymlinkTraversal(filepath.Dir(destinationPath), "M5 probe directory"); err != nil {
		t.Fatal(err)
	}
	destination, err := os.OpenFile(destinationPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	info, err := destination.Stat()
	if err != nil {
		_ = destination.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		current, err := os.Lstat(destinationPath)
		if err != nil || !os.SameFile(info, current) {
			t.Errorf("M5 probe inode changed; no cleanup: %v", err)
			return
		}
		if err := os.Remove(destinationPath); err != nil {
			t.Errorf("remove exact M5 probe: %v", err)
		}
	})
	written, writeErr := destination.Write(payload)
	if written != len(payload) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, destination.Chmod(0o755), destination.Sync(), destination.Close()); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	installed, err := os.ReadFile(destinationPath)
	if err != nil || sha256.Sum256(installed) != digest {
		t.Fatalf("installed M5 probe differs from compiled bytes: %v", err)
	}
	sourceDigest := sha256.Sum256([]byte(rootfulM5ProbeSource))
	t.Logf("M5 fixed probe SHA-256=%s source SHA-256=%s source=%s", hex.EncodeToString(digest[:]), hex.EncodeToString(sourceDigest[:]), sourcePath)
}

// rootfulM5Scenario holds public identities and one correctness deadline;
// only its public client is used to create, recover, signal or delete resources.
type rootfulM5Scenario struct {
	harness                     *rootfulDaemonHarness
	ctx                         context.Context
	ops                         rootfulOperationSet
	sandbox, container, attempt string
	cleaned                     bool
	process                     v1.ProcessSpec
}

// newRootfulM5Scenario starts a production daemon with a private short runtime
// path and registers public-API-only cleanup before making any lifecycle request.
func newRootfulM5Scenario(t *testing.T, environment rootfulTestEnvironment, runRoot, name string) *rootfulM5Scenario {
	t.Helper()
	scenario := &rootfulM5Scenario{harness: newRootfulDaemonHarness(t, environment, runRoot, name),
		ops: rootfulScenarioOperations(name), sandbox: "sandbox-" + name, container: "container-" + name, attempt: "attempt-" + name}
	scenario.harness.requestTimeout = rootfulM5RequestTimeout
	ctx, cancel := context.WithTimeout(context.Background(), rootfulM5ScenarioTimeout)
	scenario.ctx = ctx
	t.Cleanup(cancel)
	t.Cleanup(func() {
		cleanupRootfulScenario(scenario.harness, scenario.sandbox, scenario.container, scenario.ops, &scenario.cleaned)
	})
	if err := scenario.harness.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := scenario.harness.Client().CreateSandbox(ctx, scenario.ops.createSandbox, v1.CreateSandboxRequest{
		SandboxID: scenario.sandbox, Spec: v1.SandboxSpec{Hostname: name, Network: v1.NetworkIntent{Mode: "none"}},
	}); err != nil {
		t.Fatal(err)
	}
	return scenario
}

// create binds the numeric profile to the persisted public process projection
// and never silently substitutes legacy execution for a restricted request.
func (scenario *rootfulM5Scenario) create(t *testing.T, argv []string, restricted bool) {
	t.Helper()
	process := v1.ProcessSpec{Argv: argv, WorkingDirectory: "/"}
	if restricted {
		process.Security = &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	}
	response, err := scenario.harness.Client().CreateContainer(scenario.ctx, scenario.ops.createContainer, scenario.sandbox,
		v1.CreateContainerRequest{ContainerID: scenario.container, AttemptID: scenario.attempt, RootFS: string(rootfulSourceID), Process: process})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(response.Container.Spec.Process.Security, process.Security) {
		t.Fatalf("persisted profile differs: %+v", response.Container.Spec.Process)
	}
	scenario.process = process
}

// finish verifies symmetric public cleanup, successful operation events and
// independent active-resource absence. Exact immutable launch/terminal/log
// history is retained by production Delete and must remain valid, not be erased.
func (scenario *rootfulM5Scenario) finish(t *testing.T, manager *cgroupv2.Manager, includeKill, failedStart bool) {
	t.Helper()
	history := captureRootfulM5History(t, scenario, failedStart)
	client := scenario.harness.Client()
	if _, err := client.DeleteContainer(scenario.ctx, scenario.ops.deleteContainer, scenario.container); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StopSandbox(scenario.ctx, scenario.ops.stopSandbox, scenario.sandbox); err != nil {
		t.Fatal(err)
	}
	if _, err := client.DeleteSandbox(scenario.ctx, scenario.ops.deleteSandbox, scenario.sandbox); err != nil {
		t.Fatal(err)
	}
	operations := scenario.ops.required(includeKill)
	if failedStart {
		filtered := operations[:0]
		for _, id := range operations {
			if id != scenario.ops.startContainer {
				filtered = append(filtered, id)
			}
		}
		operations = filtered
	}
	assertRootfulOperationEvents(t, client, operations)
	assertRootfulCgroupsAbsent(t, manager, scenario.sandbox, scenario.attempt)
	assertRootfulM5RetiredHistory(t, scenario, history)
	scenario.cleaned = true
	if err := scenario.harness.Stop(scenario.ctx); err != nil {
		t.Fatal(err)
	}
}

// rootfulM5LaunchHistory mirrors the private slim launch-journal v1 wire
// order solely to verify its canonical checksum; no production loader is exported.
type rootfulM5LaunchHistory struct {
	SchemaVersion         uint32                     `json:"schema_version"`
	Owner                 ownership.OwnerKey         `json:"owner"`
	Mode                  shim.Mode                  `json:"mode"`
	SandboxID             domain.SandboxID           `json:"sandbox_id"`
	AttemptID             domain.AttemptID           `json:"attempt_id,omitempty"`
	ConfigEvidenceSHA256  string                     `json:"config_evidence_sha256"`
	Phase                 string                     `json:"phase"`
	ProcessEvidence       *isolation.ProcessEvidence `json:"process_evidence,omitempty"`
	ProcessEvidenceSHA256 string                     `json:"process_evidence_sha256,omitempty"`
	ChecksumSHA256        string                     `json:"checksum_sha256"`
}

// rootfulM5OwnerHistory contains only value evidence; capture closes every
// process/namespace descriptor before public deletion so the test cannot pin resources.
type rootfulM5OwnerHistory struct {
	paths      slim.ArtifactPaths
	process    isolation.ProcessEvidence
	namespaces []isolation.NamespaceEvidence
	files      map[string]os.FileInfo
	digests    map[string][sha256.Size]byte
}

// decodeRootfulM5Launch verifies the exact ready-journal schema, owner/config
// binding and both checksums without adopting a bare retained PID as authority.
func decodeRootfulM5Launch(payload []byte, config shim.RuntimeConfig) (rootfulM5LaunchHistory, error) {
	var journal rootfulM5LaunchHistory
	if len(payload) > 64<<10 {
		return journal, errors.New("launch journal exceeds the production bound")
	}
	if err := strictjson.Decode(payload, &journal); err != nil {
		return journal, err
	}
	if journal.SchemaVersion != 1 || journal.Phase != "ready" || journal.Owner != config.Owner ||
		journal.Mode != config.Mode || journal.SandboxID != config.SandboxID || journal.AttemptID != config.AttemptID ||
		journal.ConfigEvidenceSHA256 != config.WrapperEvidence || journal.ProcessEvidence == nil {
		return journal, errors.New("retained ready launch does not match the validated runtime config")
	}
	if err := journal.ProcessEvidence.Validate(); err != nil {
		return journal, err
	}
	processDigest, err := ownership.EvidenceDigest(*journal.ProcessEvidence)
	if err != nil || processDigest != journal.ProcessEvidenceSHA256 {
		return journal, fmt.Errorf("retained process evidence digest mismatch: %v", err)
	}
	wantedChecksum := journal.ChecksumSHA256
	journal.ChecksumSHA256 = ""
	digest, err := ownership.EvidenceDigest(journal)
	journal.ChecksumSHA256 = wantedChecksum
	if err != nil || digest != wantedChecksum {
		return journal, fmt.Errorf("retained launch checksum mismatch: %v", err)
	}
	return journal, nil
}

// captureRootfulM5History binds the two deterministic successful Create owners,
// validates real config/terminal/log readers and captures live namespace identities.
// The resulting files are immutable stopped history, not active resource receipts.
func captureRootfulM5History(t *testing.T, scenario *rootfulM5Scenario, failedStart bool) []rootfulM5OwnerHistory {
	t.Helper()
	var result []rootfulM5OwnerHistory
	for _, role := range []struct {
		mode       shim.Mode
		op, target string
		kind       operation.TargetKind
		namespaces []isolation.NamespaceType
	}{
		{shim.ModeKeeper, scenario.ops.createSandbox, scenario.sandbox, operation.TargetSandbox, []isolation.NamespaceType{isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork}},
		{shim.ModeInit, scenario.ops.createContainer, scenario.container, operation.TargetContainer, []isolation.NamespaceType{isolation.NamespacePID, isolation.NamespaceMount}},
	} {
		owner, err := ownership.NewOwnerKey(operation.OperationID(role.op), operation.Target{Kind: role.kind, ID: role.target}, domain.InitialGeneration)
		if err != nil {
			t.Fatal(err)
		}
		directory := filepath.Join(scenario.harness.config.runtimeRoot, "owners", owner.Token)
		paths := slim.ArtifactPaths{OwnerRoot: directory, Config: filepath.Join(directory, "shim.json"), LaunchJournal: filepath.Join(directory, "launch.json"),
			ControlSocket: filepath.Join(directory, "control.sock"), Terminal: filepath.Join(directory, "terminal.json"), Log: filepath.Join(directory, "workload.log")}
		if err := paths.ValidateFor(scenario.harness.config.runtimeRoot, owner); err != nil {
			t.Fatal(err)
		}
		if err := validateRootfulM5PrivatePath(directory, true); err != nil {
			t.Fatal(err)
		}
		config, err := shim.LoadRuntimeConfig(paths.Config)
		if err != nil {
			t.Fatal(err)
		}
		configDigest, err := shim.RuntimeConfigEvidence(config)
		if err != nil || config.WrapperEvidence != configDigest || config.Owner != owner || config.Mode != role.mode ||
			string(config.SandboxID) != scenario.sandbox || config.ControlSocket != paths.ControlSocket {
			t.Fatalf("M5 retained config owner/path/evidence mismatch: %+v error=%v", config, err)
		}
		files := []string{paths.Config, paths.LaunchJournal}
		var retainedTerminal shim.TerminalRecord
		if role.mode == shim.ModeInit {
			version := shim.SchemaVersion
			if scenario.process.Security != nil {
				version = shim.RestrictedRuntimeConfigVersion
			}
			if config.SchemaVersion != version || string(config.ContainerID) != scenario.container || string(config.AttemptID) != scenario.attempt ||
				config.TerminalPath != paths.Terminal || config.LogPath != paths.Log || !reflect.DeepEqual(config.Process.Argv, scenario.process.Argv) ||
				config.Process.WorkingDirectory != scenario.process.WorkingDirectory || !reflect.DeepEqual(config.Process.Security, rootfulM5DomainSecurity(scenario.process.Security)) {
				t.Fatalf("M5 retained init config differs from the requested Attempt: %+v", config)
			}
			terminalStore, err := shim.NewFileTerminalStore(paths.Terminal)
			if err != nil {
				t.Fatal(err)
			}
			terminal, present, err := terminalStore.Load()
			wantedReason := shim.TerminalChildExit
			if failedStart {
				wantedReason = shim.TerminalStartUnknown
			}
			if err != nil || !present || terminal.Owner != owner || terminal.ContainerID != config.ContainerID || terminal.AttemptID != config.AttemptID ||
				terminal.WrapperEvidence != config.WrapperEvidence || terminal.Reason != wantedReason {
				t.Fatalf("M5 retained terminal identity/checksum/reason mismatch: %+v present=%t error=%v", terminal, present, err)
			}
			retainedTerminal = terminal
			files = append(files, paths.Terminal, paths.Log)
		} else if config.SchemaVersion != shim.SchemaVersion {
			t.Fatal("M5 keeper must retain legacy config v1")
		}
		history := rootfulM5OwnerHistory{paths: paths, files: make(map[string]os.FileInfo), digests: make(map[string][sha256.Size]byte)}
		for _, path := range files {
			payload, info, err := readRootfulM5HistoryFile(path)
			if err != nil {
				t.Fatal(err)
			}
			history.files[path], history.digests[path] = info, sha256.Sum256(payload)
			if path == paths.LaunchJournal {
				journal, err := decodeRootfulM5Launch(payload, config)
				if err != nil {
					t.Fatal(err)
				}
				history.process = *journal.ProcessEvidence
			}
		}
		if role.mode == shim.ModeInit {
			if _, err := validateRootfulM5HistoryLog(scenario.ctx, paths.Log, config, retainedTerminal, history.files[paths.Log].Size()); err != nil {
				t.Fatalf("stopped M5 history log: %v", err)
			}
		}
		history.namespaces, err = captureRootfulM5Namespaces(scenario.ctx, history.process, role.namespaces)
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, history)
	}
	return result
}

// validateRootfulM5HistoryLog accepts exact committed v1 history or one actual
// v2 footer bound to the validated config/terminal. Completion performs a full
// data-prefix and EOF scan plus fresh synchronization; it never writes a seal.
func validateRootfulM5HistoryLog(ctx context.Context, path string, config shim.RuntimeConfig, terminal shim.TerminalRecord, size int64) (*logstore.SealRecord, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	digest, err := shim.RuntimeConfigEvidence(config)
	if err != nil || digest != config.WrapperEvidence || config.Mode != shim.ModeInit || config.LogPath != path {
		return nil, errors.Join(errors.New("history log config binding differs"), err)
	}
	if err := terminal.Validate(); err != nil {
		return nil, err
	}
	if terminal.Owner != config.Owner || terminal.ContainerID != config.ContainerID || terminal.AttemptID != config.AttemptID || terminal.WrapperEvidence != config.WrapperEvidence {
		return nil, errors.New("history terminal differs from exact config owner")
	}
	identity := logstore.Identity{ContainerID: config.ContainerID, AttemptID: config.AttemptID}
	reader, err := logstore.OpenReader(path, identity)
	if err != nil {
		return nil, err
	}
	frames, err := reader.Read(0, 0)
	if err != nil {
		return nil, err
	}
	var committedSize uint64
	for _, frame := range frames {
		// The legacy wire has 48 prefix, 68 fixed body and 40 commit bytes.
		committedSize += uint64(48 + 68 + 40 + len(frame.Identity.ContainerID) + len(frame.Identity.AttemptID) + len(frame.Payload))
	}
	seal, err := reader.Completion(ctx, logstore.SealRequest{Owner: config.Owner, Identity: identity,
		WrapperEvidenceSHA256: config.WrapperEvidence, TerminalSHA256: terminal.ChecksumSHA256})
	if err != nil {
		return nil, err
	}
	current, err := os.Lstat(path)
	if err != nil || current.Size() != size {
		return nil, errors.Join(errors.New("history log size changed during validation"), err)
	}
	if seal == nil {
		if size < 0 || committedSize != uint64(size) {
			return nil, errors.New("stopped M5 history contains an uncommitted log tail")
		}
		return nil, nil
	}
	if terminal.Reason != shim.TerminalChildExit || seal.DataBytes != committedSize || size <= 0 || uint64(size) <= committedSize {
		return nil, errors.New("history footer is incompatible with terminal or committed prefix")
	}
	return seal, nil
}

// rootfulM5DomainSecurity compares API and private bootstrap numeric identity
// without treating the different named API/domain struct types as unequal.
func rootfulM5DomainSecurity(spec *v1.ExecutionSecuritySpec) *domain.ExecutionSecuritySpec {
	if spec == nil {
		return nil
	}
	return &domain.ExecutionSecuritySpec{Profile: spec.Profile, UID: spec.UID, GID: spec.GID}
}

// validateRootfulM5PrivatePath refuses replacement links, wrong types, loose
// modes and foreign filesystem ownership before reading retained test evidence.
func validateRootfulM5PrivatePath(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if directory {
		mode = os.ModeDir | 0o700
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode() != mode || stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("M5 history path has unsafe type/mode/owner: %s", path)
	}
	return nil
}

// readRootfulM5HistoryFile bounds read-only hashing and rejects symlink/inode
// substitution before and after opening; no retained artifact is repaired or removed.
func readRootfulM5HistoryFile(path string) (_ []byte, _ os.FileInfo, resultErr error) {
	if err := validateRootfulM5PrivatePath(path, false); err != nil {
		return nil, nil, err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, nil, fmt.Errorf("M5 history file changed at open: %s: %v", path, err)
	}
	payload, err := io.ReadAll(io.LimitReader(file, (8<<20)+1))
	if err != nil || len(payload) > 8<<20 {
		return nil, nil, fmt.Errorf("M5 history read failed/exceeded bound: %s: %v", path, err)
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() || int64(len(payload)) != after.Size() {
		return nil, nil, fmt.Errorf("M5 history changed during read: %s: %v", path, err)
	}
	return payload, after, nil
}

// captureRootfulM5Namespaces uses pidfd-backed identity restoration and nsfs
// validation, then closes all descriptors before returning serializable evidence.
func captureRootfulM5Namespaces(ctx context.Context, process isolation.ProcessEvidence, kinds []isolation.NamespaceType) (_ []isolation.NamespaceEvidence, resultErr error) {
	handle, err := isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), process)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, handle.Close()) }()
	var result []isolation.NamespaceEvidence
	for _, kind := range kinds {
		namespace, err := isolation.OpenNamespaceHandle(ctx, handle, kind)
		if err != nil {
			return nil, err
		}
		evidence, evidenceErr := namespace.Evidence()
		if err := errors.Join(evidenceErr, namespace.Close()); err != nil {
			return nil, err
		}
		result = append(result, evidence)
	}
	return result, nil
}

// assertRootfulM5RetiredHistory accepts only exact immutable stopped history,
// rejecting control sockets, gate/stream records, unknown owners and any remaining
// process or namespace reference independently of successful public Delete replies.
func assertRootfulM5RetiredHistory(t *testing.T, scenario *rootfulM5Scenario, history []rootfulM5OwnerHistory) {
	t.Helper()
	ownersRoot := filepath.Join(scenario.harness.config.runtimeRoot, "owners")
	if err := validateRootfulM5PrivatePath(ownersRoot, true); err != nil {
		t.Fatal(err)
	}
	owners, err := os.ReadDir(ownersRoot)
	if err != nil || len(owners) != len(history) {
		t.Fatalf("unexpected M5 retained owners: %v error=%v", owners, err)
	}
	allowedOwners := make(map[string]bool)
	var namespaces []isolation.NamespaceEvidence
	for _, owner := range history {
		allowedOwners[filepath.Base(owner.paths.OwnerRoot)] = true
		if err := validateRootfulM5HistoryDirectory(owner); err != nil {
			t.Fatal(err)
		}
		for path := range owner.files {
			t.Logf("M5 retained stopped history %s SHA-256=%x", path, owner.digests[path])
		}
		if err := requireRootfulM5ProcessAbsent("/proc", owner.process); err != nil {
			t.Fatal(err)
		}
		namespaces = append(namespaces, owner.namespaces...)
	}
	for _, owner := range owners {
		if !allowedOwners[owner.Name()] {
			t.Fatalf("M5 foreign owner residue: %s", owner.Name())
		}
	}
	if err := requireRootfulM5NamespacesUnreferenced(scenario.ctx, "/proc", namespaces); err != nil {
		t.Fatal(err)
	}
}

// validateRootfulM5HistoryDirectory admits only the previously validated exact
// file set and unchanged inodes/bytes; a socket, gate, stream or replacement fails.
func validateRootfulM5HistoryDirectory(owner rootfulM5OwnerHistory) error {
	if err := validateRootfulM5PrivatePath(owner.paths.OwnerRoot, true); err != nil {
		return err
	}
	entries, err := os.ReadDir(owner.paths.OwnerRoot)
	if err != nil || len(entries) != len(owner.files) {
		return fmt.Errorf("M5 active/unknown artifact residue: %s entries=%v error=%v", owner.paths.OwnerRoot, entries, err)
	}
	for _, entry := range entries {
		path := filepath.Join(owner.paths.OwnerRoot, entry.Name())
		before, allowed := owner.files[path]
		if !allowed {
			return fmt.Errorf("M5 unexpected retained artifact: %s", path)
		}
		payload, after, err := readRootfulM5HistoryFile(path)
		if err != nil || !os.SameFile(before, after) || sha256.Sum256(payload) != owner.digests[path] {
			return fmt.Errorf("M5 immutable history changed: %s error=%v", path, err)
		}
	}
	return nil
}

// requireRootfulM5ProcessAbsent distinguishes exit/PID reuse by boot/start-time
// identity; the same process with changed executable/cgroup is still a failure.
func requireRootfulM5ProcessAbsent(procRoot string, expected isolation.ProcessEvidence) error {
	boot, err := os.ReadFile(filepath.Join(procRoot, "sys/kernel/random/boot_id"))
	if err != nil || strings.TrimSpace(string(boot)) != expected.BootID {
		return fmt.Errorf("M5 boot identity changed or unreadable: %v", err)
	}
	payload, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(expected.PID), "stat"))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
		return nil
	}
	if err != nil {
		return err
	}
	text := string(payload)
	end := strings.LastIndex(text, ")")
	if end < 1 || strings.Index(text, "(") < 1 {
		return errors.New("M5 process stat is malformed")
	}
	fields := strings.Fields(text[end+1:])
	if len(fields) < 20 {
		return errors.New("M5 process stat is truncated")
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 {
		return errors.New("M5 process start time is invalid")
	}
	if start == expected.StartTime {
		return fmt.Errorf("M5 owner process remains, including possible identity drift: PID %d", expected.PID)
	}
	return nil
}

// requireRootfulM5NamespacesUnreferenced scans every visible task's namespace
// membership and FD links in the disposable VM, including thread-local leaks.
// Only disappearing procfs entries are skipped; ambiguous reads fail the gate.
func requireRootfulM5NamespacesUnreferenced(ctx context.Context, procRoot string, namespaces []isolation.NamespaceEvidence) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	wanted := make(map[string]bool)
	for _, namespace := range namespaces {
		kind := string(namespace.Type)
		if namespace.Type == isolation.NamespaceMount {
			kind = "mnt"
		}
		if namespace.Type == isolation.NamespaceNetwork {
			kind = "net"
		}
		wanted[fmt.Sprintf("%s:[%d]", kind, namespace.Inode)] = true
	}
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
			for _, directory := range []string{"ns", "fd"} {
				path := filepath.Join(taskRoot, task.Name(), directory)
				entries, err := os.ReadDir(path)
				if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
					continue
				}
				if err != nil {
					return err
				}
				for _, entry := range entries {
					link := filepath.Join(path, entry.Name())
					target, err := os.Readlink(link)
					if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
						continue
					}
					if err != nil {
						return err
					}
					if wanted[target] {
						return fmt.Errorf("M5 namespace remains referenced: %s -> %s", link, target)
					}
				}
			}
		}
	}
	return nil
}

// TestRootfulM5HistoryJournalFixture uses the actual R3 keeper journal shape
// and canonical checksum, without loading or acting on its historical host PID.
func TestRootfulM5HistoryJournalFixture(t *testing.T) {
	const payload = `{"schema_version":1,"owner":{"operation_id":"op-rootful-m5-policy-create-sandbox","target":{"kind":"sandbox","id":"sandbox-m5-policy"},"generation":1,"token":"d554cd7ccbbf03e7bf45277514161f74c2c73bd061765741a44c2d84f3b9546f"},"mode":"keeper","sandbox_id":"sandbox-m5-policy","config_evidence_sha256":"8aa3a0cd61d7cd2bfa148cf3294759a195dcab109d2bce6c696b0278961b078b","phase":"ready","process_evidence":{"pid":6821,"boot_id":"369a75c7-9634-4453-95e3-bf4d51b663e7","start_time_ticks":32386,"cgroup_path":"/mydocker-rootful-test-m5-security/sandbox-99fb77db58b1caac6e6e74f637c43ab3e67448175d78b0e2dd96eb8ad8d2381a/keeper","executable":"/mrt/bin/mydocker-shim"},"process_evidence_sha256":"869cd75a9f1ac9190d61f3bae79f1dd7907ec3b59df864ad48fd94c180dbb140","checksum_sha256":"7cd072a0914206951b54222faf86e070e5eee0ce6b764ec37be4f188c6cbf841"}`
	owner, err := ownership.NewOwnerKey("op-rootful-m5-policy-create-sandbox", operation.Target{Kind: operation.TargetSandbox, ID: "sandbox-m5-policy"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	config := shim.RuntimeConfig{SchemaVersion: 1, Owner: owner, Mode: shim.ModeKeeper, SandboxID: "sandbox-m5-policy", WrapperEvidence: "8aa3a0cd61d7cd2bfa148cf3294759a195dcab109d2bce6c696b0278961b078b"}
	if _, err := decodeRootfulM5Launch([]byte(payload), config); err != nil {
		t.Fatalf("actual R3 ready history must be accepted: %v", err)
	}
	for name, malformed := range map[string]string{
		"duplicate":      strings.Replace(payload, `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1),
		"unknown":        strings.Replace(payload, `"phase":"ready"`, `"phase":"ready","extra":false`, 1),
		"case_alias":     strings.Replace(payload, `"phase"`, `"Phase"`, 1),
		"trailing":       payload + `{}`,
		"null_process":   strings.Replace(payload, `"process_evidence":{`, `"process_evidence":null,"unexpected":{`, 1),
		"schema":         strings.Replace(payload, `"schema_version":1`, `"schema_version":2`, 1),
		"phase":          strings.Replace(payload, `"phase":"ready"`, `"phase":"release_authorized"`, 1),
		"owner":          strings.Replace(payload, `"generation":1`, `"generation":2`, 1),
		"process_digest": strings.Replace(payload, `"pid":6821`, `"pid":6822`, 1),
		"checksum":       strings.Replace(payload, `7cd072a0`, `8cd072a0`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeRootfulM5Launch([]byte(malformed), config); err == nil {
				t.Fatal("malformed history accepted")
			}
		})
	}
}

// TestRootfulM5HistoryArtifactWhitelist checks private temporary files only:
// valid immutable history survives, while metadata changes and active artifacts fail.
func TestRootfulM5HistoryArtifactWhitelist(t *testing.T) {
	for _, mutation := range []string{"none", "control.sock", "start-gate.json", "streams.json", "unknown", "missing", "bytes", "mode", "symlink", "inode"} {
		t.Run(mutation, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0o700); err != nil {
				t.Fatal(err)
			}
			history := rootfulM5OwnerHistory{paths: slim.ArtifactPaths{OwnerRoot: root}, files: make(map[string]os.FileInfo), digests: make(map[string][sha256.Size]byte)}
			for _, name := range []string{"launch.json", "shim.json", "terminal.json", "workload.log"} {
				path := filepath.Join(root, name)
				rootfulM5WriteHistoryFixture(t, path, []byte(name))
				payload, info, err := readRootfulM5HistoryFile(path)
				if err != nil {
					t.Fatal(err)
				}
				history.files[path], history.digests[path] = info, sha256.Sum256(payload)
			}
			path := filepath.Join(root, "launch.json")
			switch mutation {
			case "none":
			case "control.sock", "start-gate.json", "streams.json", "unknown":
				rootfulM5WriteHistoryFixture(t, filepath.Join(root, mutation), []byte("unexpected"))
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "bytes":
				rootfulM5WriteHistoryFixture(t, path, []byte("Launch.json"))
			case "mode":
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			case "symlink", "inode":
				backup := filepath.Join(t.TempDir(), "original")
				if err := os.Rename(path, backup); err != nil {
					t.Fatal(err)
				}
				if mutation == "symlink" {
					if err := os.Symlink(backup, path); err != nil {
						t.Fatal(err)
					}
				} else {
					rootfulM5WriteHistoryFixture(t, path, []byte("launch.json"))
				}
			}
			err := validateRootfulM5HistoryDirectory(history)
			if (err == nil) != (mutation == "none") {
				t.Fatalf("history mutation %q error=%v", mutation, err)
			}
		})
	}
}

// rootfulM5WriteHistoryFixture writes only caller-owned temporary test data;
// it is never used to edit daemon artifacts or clean resources during acceptance.
func rootfulM5WriteHistoryFixture(t *testing.T, path string, payload []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestRootfulM5HistoryProcessNamespaceAbsence uses a fake proc tree to ensure
// same-process identity drift, live task membership and leaked nsfs FDs fail;
// only real absence/PID reuse and unrelated namespaces pass, including no cancel bypass.
func TestRootfulM5HistoryProcessNamespaceAbsence(t *testing.T) {
	root := t.TempDir()
	expected := isolation.ProcessEvidence{PID: 31, BootID: "369a75c7-9634-4453-95e3-bf4d51b663e7", StartTime: 42, CgroupPath: "/test/keeper", Executable: "/bin/shim"}
	rootfulM5WriteHistoryFixture(t, filepath.Join(root, "sys/kernel/random/boot_id"), []byte(expected.BootID+"\n"))
	if err := requireRootfulM5ProcessAbsent(root, expected); err != nil {
		t.Fatal(err)
	}
	fields := make([]string, 20)
	for index := range fields {
		fields[index] = "0"
	}
	fields[0], fields[19] = "S", "42"
	statPath := filepath.Join(root, "31/stat")
	rootfulM5WriteHistoryFixture(t, statPath, []byte("31 (arbitrary changed exe) "+strings.Join(fields, " ")))
	if err := requireRootfulM5ProcessAbsent(root, expected); err == nil {
		t.Fatal("same boot/PID/start time accepted as absent")
	}
	fields[19] = "43"
	rootfulM5WriteHistoryFixture(t, statPath, []byte("31 (new process) "+strings.Join(fields, " ")))
	if err := requireRootfulM5ProcessAbsent(root, expected); err != nil {
		t.Fatalf("verified PID reuse: %v", err)
	}
	rootfulM5WriteHistoryFixture(t, statPath, []byte("malformed"))
	if err := requireRootfulM5ProcessAbsent(root, expected); err == nil {
		t.Fatal("malformed proc evidence accepted")
	}
	namespaces := []isolation.NamespaceEvidence{{Type: isolation.NamespaceNetwork, Inode: 777, Owner: expected}, {Type: isolation.NamespaceMount, Inode: 778, Owner: expected}}
	for _, directory := range []string{"ns", "fd"} {
		if err := os.MkdirAll(filepath.Join(root, "31/task/32", directory), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, location := range []string{"ns/net", "fd/7"} {
		path := filepath.Join(root, "31/task/32", location)
		if err := os.Symlink("net:[777]", path); err != nil {
			t.Fatal(err)
		}
		if err := requireRootfulM5NamespacesUnreferenced(context.Background(), root, namespaces); err == nil {
			t.Fatalf("owned namespace at %s accepted", location)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("net:[999]", path); err != nil {
			t.Fatal(err)
		}
		if err := requireRootfulM5NamespacesUnreferenced(context.Background(), root, namespaces); err != nil {
			t.Fatalf("unrelated namespace: %v", err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := requireRootfulM5NamespacesUnreferenced(canceled, root, namespaces); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled inventory error=%v", err)
	}
}

// requireRootfulM5Exit retains public output before validating terminal outcome;
// a short verified exec may stop before Start replies, and failures need raw diagnostics.
func requireRootfulM5Exit(t *testing.T, scenario *rootfulM5Scenario, code int32) []byte {
	t.Helper()
	client := scenario.harness.Client()
	if _, err := startM5Container(scenario.ctx, client.StartContainer, scenario.ops.startContainer, scenario.container, t.Logf); err != nil {
		t.Fatal(err)
	}
	terminal := waitRootfulContainerPhase(t, client, scenario.container, "stopped", rootfulM5RequestTimeout)
	logs := collectRootfulLogs(t, client, scenario.container, scenario.attempt)
	t.Logf("M5 public workload output %s:\n%s", scenario.container, logs)
	if terminal.Status.Outcome.Presence != "captured" || terminal.Status.Outcome.ExitCode == nil || *terminal.Status.Outcome.ExitCode != code || terminal.Status.Outcome.Signal != "" {
		t.Fatalf("M5 exit = %s, want captured %d", mustRootfulM5JSON(t, terminal.Status.Outcome), code)
	}
	return logs
}

// mustRootfulM5JSON preserves actual pointed-to outcome values in retained
// failure output instead of printing pointer addresses for exit code and duration.
func mustRootfulM5JSON(t *testing.T, value any) string {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

// runRootfulM5Policy verifies real restrictions and exact descendant inheritance
// through the fixed probe, including denied access to privileged PID1 artifacts.
func runRootfulM5Policy(t *testing.T, environment rootfulTestEnvironment, runRoot string, manager *cgroupv2.Manager) {
	scenario := newRootfulM5Scenario(t, environment, runRoot, "m5-policy")
	scenario.create(t, []string{rootfulM5ProbePath, "policy"}, true)
	logs := requireRootfulM5Exit(t, scenario, 23)
	for _, marker := range []string{"M5_FACTS parent ", "M5_FACTS child ", "M5_STDIN_EOF parent", "M5_STDIN_EOF child", "M5_DENIALS_COMPLETE", "M5_STDOUT_COMPLETE", "M5_STDERR_COMPLETE"} {
		if bytes.Count(logs, []byte(marker)) != 1 {
			t.Fatalf("missing or duplicate %s in %q", marker, logs)
		}
	}
	for _, role := range []string{"parent", "child"} {
		for _, path := range []string{"fd", "root", "mem", "environ"} {
			if !bytes.Contains(logs, []byte("M5_PROC_DENIED "+role+" "+path+"\n")) {
				t.Fatalf("missing PID1 %s/%s refusal", role, path)
			}
		}
	}
	scenario.finish(t, manager, false, false)
}

// runRootfulM5FastAndLegacy verifies the final-exec barrier for a tiny shell,
// unchanged nil-security execution, and API rejection before invalid starts.
func runRootfulM5FastAndLegacy(t *testing.T, environment rootfulTestEnvironment, runRoot string, manager *cgroupv2.Manager) {
	fast := newRootfulM5Scenario(t, environment, runRoot, "m5-fast")
	fast.create(t, []string{"/bin/sh", "-c", "exit 7"}, true)
	_ = requireRootfulM5Exit(t, fast, 7)
	fast.finish(t, manager, false, false)
	legacy := newRootfulM5Scenario(t, environment, runRoot, "m5-legacy")
	for index, security := range []v1.ExecutionSecuritySpec{{Profile: "unknown", UID: 65532, GID: 65532}, {Profile: "restricted-v1", UID: 0, GID: 65532}, {Profile: "restricted-v1", UID: 65532, GID: 0}} {
		_, err := legacy.harness.Client().CreateContainer(legacy.ctx, fmt.Sprintf("op-m5-invalid-%d", index), legacy.sandbox,
			v1.CreateContainerRequest{ContainerID: fmt.Sprintf("container-m5-invalid-%d", index), AttemptID: fmt.Sprintf("attempt-m5-invalid-%d", index), RootFS: string(rootfulSourceID),
				Process: v1.ProcessSpec{Argv: []string{"/bin/sh", "-c", "exit 99"}, WorkingDirectory: "/", Security: &security}})
		// CreateContainer validates this malformed request locally before HTTP.
		var apiError *v1.Error
		if !errors.As(err, &apiError) || apiError.Code != v1.CodeInvalidArgument {
			t.Fatalf("invalid security %d error=%v", index, err)
		}
		_, getErr := legacy.harness.Client().GetContainer(legacy.ctx, fmt.Sprintf("container-m5-invalid-%d", index))
		if _, err := rootfulM5RemoteFailure(getErr, http.StatusNotFound, v1.CodeNotFound, ""); err != nil {
			t.Fatalf("invalid security metadata absence is not verified: %v", err)
		}
	}
	legacy.create(t, []string{"/bin/sh", "-c", `uid_seen=; while read -r key uid rest; do case "$key" in Uid:) [ "$uid" = 0 ] || exit 90; uid_seen=1; break;; esac; done < /proc/self/status; [ "$uid_seen" = 1 ] || exit 91; printf 'M5_LEGACY_UID=0\n'; exit 9`}, false)
	if logs := requireRootfulM5Exit(t, legacy, 9); !bytes.Contains(logs, []byte("M5_LEGACY_UID=0")) {
		t.Fatalf("legacy workload output missing: %q", logs)
	}
	legacy.finish(t, manager, false, false)
}

// runRootfulM5Signal proves policy-bearing workloads survive daemon reopen and
// SIGTERM to the root plus PID1 descendant cleanup closes inherited output pipes.
func runRootfulM5Signal(t *testing.T, environment rootfulTestEnvironment, runRoot string, manager *cgroupv2.Manager) {
	scenario := newRootfulM5Scenario(t, environment, runRoot, "m5-signal")
	scenario.create(t, []string{rootfulM5ProbePath, "hold"}, true)
	client := scenario.harness.Client()
	started, err := startM5Container(scenario.ctx, client.StartContainer, scenario.ops.startContainer, scenario.container, t.Logf)
	if err != nil || started.Container.Status.Phase != "running" {
		t.Fatalf("M5 hold start: %+v %v", started, err)
	}
	waitRootfulLogMarker(t, client, scenario.container, scenario.attempt, "M5_HOLD_READY", rootfulM5RequestTimeout)
	waitRootfulLogMarker(t, client, scenario.container, scenario.attempt, "M5_DESCENDANT_READY", rootfulM5RequestTimeout)
	assertRootfulCgroupPopulated(t, manager, scenario.sandbox, scenario.attempt)
	if err := scenario.harness.Stop(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	if err := scenario.harness.Start(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	client = scenario.harness.Client()
	recovered, err := client.GetContainer(scenario.ctx, scenario.container)
	if err != nil || recovered.Container.Status.Phase != "running" || !reflect.DeepEqual(recovered.Container.Spec.Process.Security, started.Container.Spec.Process.Security) {
		t.Fatalf("M5 recovered policy/phase: %+v error=%v", recovered, err)
	}
	if _, err := startM5Container(scenario.ctx, client.StartContainer, scenario.ops.startContainer, scenario.container, t.Logf); err != nil {
		t.Fatalf("replay successful start: %v", err)
	}
	logs := collectRootfulLogs(t, client, scenario.container, scenario.attempt)
	if bytes.Count(logs, []byte("M5_HOLD_READY")) != 1 {
		t.Fatalf("start replay duplicated workload: %q", logs)
	}
	terminal, err := killM5Container(scenario.ctx, client.KillContainer, client.WaitContainer, scenario.ops.killContainer, scenario.container, scenario.attempt, v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}, t.Logf)
	if err != nil || terminal.Container.Status.Outcome.Presence != "captured" || terminal.Container.Status.Outcome.Signal != "SIGTERM" || terminal.Container.Status.Outcome.ExitCode != nil {
		t.Fatalf("M5 signal terminal (requires complete descendant/output cleanup): %+v error=%v", terminal, err)
	}
	t.Logf("M5 public signal workload output:\n%s", collectRootfulLogs(t, client, scenario.container, scenario.attempt))
	scenario.finish(t, manager, true, false)
}

// runRootfulM5Unknown proves missing final exec cannot publish Running or a
// known outcome, and durable replay/reopen never reopens the consumed start gate.
func runRootfulM5Unknown(t *testing.T, environment rootfulTestEnvironment, runRoot string, manager *cgroupv2.Manager) {
	const absent = "/bin/mydocker-m5-intentionally-absent"
	if _, err := os.Lstat(filepath.Join(environment.Rootfs, strings.TrimPrefix(absent, "/"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing-exec fixture is not absent: %v", err)
	}
	scenario := newRootfulM5Scenario(t, environment, runRoot, "m5-unknown")
	scenario.create(t, []string{absent}, true)
	client := scenario.harness.Client()
	_, firstErr := client.StartContainer(scenario.ctx, scenario.ops.startContainer, scenario.container)
	firstAPI, contractErr := rootfulM5RemoteFailure(firstErr, http.StatusInternalServerError, v1.CodeInternal, scenario.ops.startContainer)
	if contractErr != nil {
		t.Fatalf("missing-exec start requires durable internal failure: %v", contractErr)
	}
	first, err := client.GetContainer(scenario.ctx, scenario.container)
	if err != nil || first.Container.Status.Phase != "stopped" || first.Container.Status.Outcome.Presence != "unknown" || first.Container.Status.Outcome.ExitCode != nil || first.Container.Status.Outcome.Signal != "" {
		t.Fatalf("missing-exec must be stopped/unknown: %+v %v", first, err)
	}
	operation, err := client.GetOperation(scenario.ctx, scenario.ops.startContainer)
	if err != nil || operation.Operation.State != "failed" || operation.Operation.Result != "failed" {
		t.Fatalf("missing-exec operation: %+v %v", operation, err)
	}
	assertRootfulM5FailedStartEvents(t, scenario)
	if err := scenario.harness.Stop(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	if err := scenario.harness.Start(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	client = scenario.harness.Client()
	_, replayErr := client.StartContainer(scenario.ctx, scenario.ops.startContainer, scenario.container)
	replayAPI, contractErr := rootfulM5RemoteFailure(replayErr, http.StatusInternalServerError, v1.CodeInternal, scenario.ops.startContainer)
	// RequestID identifies this HTTP call; durable replay preserves ErrorDetail
	// and OperationID, while each client call receives fresh request correlation.
	if contractErr != nil || firstAPI.Error != replayAPI.Error || firstAPI.OperationID != replayAPI.OperationID {
		t.Fatalf("failed start replay differs: first=%+v replay=%+v error=%v", firstAPI, replayAPI, contractErr)
	}
	replayed, err := client.GetContainer(scenario.ctx, scenario.container)
	if err != nil || !reflect.DeepEqual(first.Container, replayed.Container) {
		t.Fatalf("failed terminal changed after reopen/replay: %+v %v", replayed, err)
	}
	operationAfter, err := client.GetOperation(scenario.ctx, scenario.ops.startContainer)
	if err != nil || !reflect.DeepEqual(operation.Operation, operationAfter.Operation) {
		t.Fatalf("failed operation changed: %+v %v", operationAfter, err)
	}
	_, retryErr := client.StartContainer(scenario.ctx, "op-m5-unknown-new-start", scenario.container)
	if _, err := rootfulM5RemoteFailure(retryErr, http.StatusPreconditionFailed, v1.CodeFailedPrecondition, "op-m5-unknown-new-start"); err != nil {
		t.Fatalf("new operation must reject consumed Attempt: %v", err)
	}
	assertRootfulM5FailedStartEvents(t, scenario)
	logs := collectRootfulLogs(t, client, scenario.container, scenario.attempt)
	if bytes.Contains(logs, []byte("M5_FACTS")) {
		t.Fatalf("missing executable somehow ran probe: %q", logs)
	}
	t.Logf("M5 missing-exec public error=%+v outcome=%+v logs=%q", firstAPI, first.Container.Status.Outcome, logs)
	scenario.finish(t, manager, false, true)
}

// rootfulM5RemoteFailure requires a validated HTTP failure with the exact
// status, code and operation binding. Local validation, transport errors and
// retryable failures cannot substitute for the durable terminal facts tested here.
func rootfulM5RemoteFailure(err error, status int, code v1.ErrorCode, operationID string) (v1.ErrorEnvelope, error) {
	var remote *clientpkg.RemoteError
	if !errors.As(err, &remote) || remote == nil {
		return v1.ErrorEnvelope{}, fmt.Errorf("expected remote HTTP %d/%s, got %T: %v", status, code, err, err)
	}
	if err := remote.Envelope.Validate(); err != nil {
		return v1.ErrorEnvelope{}, fmt.Errorf("remote envelope is invalid: %w", err)
	}
	correlation := v1.RequestContext{RequestID: remote.Envelope.RequestID, OperationID: remote.Envelope.OperationID}
	var correlationErr error
	if operationID == "" {
		correlationErr = correlation.ValidateRead()
	} else {
		correlationErr = correlation.ValidateMutation()
	}
	if remote.StatusCode != status || remote.Code() != code || remote.Envelope.OperationID != operationID || remote.Envelope.Error.Retryable || correlationErr != nil {
		return v1.ErrorEnvelope{}, fmt.Errorf("remote failure contract differs: HTTP=%d envelope=%+v correlation=%v", remote.StatusCode, remote.Envelope, correlationErr)
	}
	return remote.Envelope, nil
}

// rootfulM5ErrorContractService exposes only deterministic error-producing
// read/start methods beneath the real server; no runtime provider is constructed.
type rootfulM5ErrorContractService struct {
	server.Service
	calls        atomic.Int32
	correlations chan v1.RequestContext
}

// GetContainer maps real metadata absence through the production daemon error
// adapter and records the read's operation-free request correlation.
func (service *rootfulM5ErrorContractService) GetContainer(_ context.Context, correlation v1.RequestContext, _ v1.GetContainerRequest) (v1.ContainerResponse, error) {
	service.calls.Add(1)
	service.correlations <- correlation
	return v1.ContainerResponse{}, daemon.MapError(state.ErrNotFound)
}

// StartContainer reconstructs a stable durable failure for repeated operation
// identity, and a distinct failed precondition for a new start of the same Attempt.
func (service *rootfulM5ErrorContractService) StartContainer(_ context.Context, correlation v1.RequestContext, _ v1.StartContainerRequest) (v1.ContainerResponse, error) {
	service.calls.Add(1)
	service.correlations <- correlation
	reason := operation.ReasonInternal
	if correlation.OperationID == "op-m5-contract-new-start" {
		reason = operation.ReasonPrecondition
	}
	return v1.ContainerResponse{}, daemon.MapError(&lifecycle.OperationFailureError{OperationID: operation.OperationID(correlation.OperationID), Reason: reason})
}

// TestRootfulM5ClientErrorContract uses the actual UDS server, daemon error
// mapper and pkg/client decoder. It exercises no rootful gate or host provider,
// and distinguishes client-local validation from remote absence and start replay.
func TestRootfulM5ClientErrorContract(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	service := &rootfulM5ErrorContractService{correlations: make(chan v1.RequestContext, 4)}
	socket := filepath.Join(directory, "api.sock")
	endpoint, err := server.New(server.Config{SocketPath: socket, SocketMode: 0o600}, service)
	if err != nil {
		t.Fatal(err)
	}
	if err := endpoint.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := endpoint.Shutdown(ctx); err != nil {
			t.Errorf("stop pure UDS error fixture: %v", err)
		}
	})
	client, err := clientpkg.New(clientpkg.Config{SocketPath: socket, Timeout: 5 * time.Second, TransportRetries: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, invalid := range []struct {
		security v1.ExecutionSecuritySpec
		field    string
	}{
		{v1.ExecutionSecuritySpec{Profile: "unknown", UID: 65532, GID: 65532}, "process.security.profile"},
		{v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 0, GID: 65532}, "process.security.uid"},
		{v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 0}, "process.security.gid"},
	} {
		_, invalidErr := client.CreateContainer(ctx, "op-m5-contract-invalid", "sandbox-contract", v1.CreateContainerRequest{
			ContainerID: "container-contract", AttemptID: "attempt-contract", RootFS: "prepared-contract",
			Process: v1.ProcessSpec{Argv: []string{"/bin/sh"}, WorkingDirectory: "/", Security: &invalid.security},
		})
		var local *v1.Error
		var remote *clientpkg.RemoteError
		if !errors.As(invalidErr, &local) || local.Code != v1.CodeInvalidArgument || local.Field != invalid.field || errors.As(invalidErr, &remote) || service.calls.Load() != 0 {
			t.Fatalf("invalid security must fail locally before HTTP: %T %v calls=%d", invalidErr, invalidErr, service.calls.Load())
		}
	}
	_, missingErr := client.GetContainer(ctx, "container-contract")
	missing, err := rootfulM5RemoteFailure(missingErr, http.StatusNotFound, v1.CodeNotFound, "")
	if err != nil {
		t.Fatal(err)
	}
	var local *v1.Error
	if errors.As(missingErr, &local) {
		t.Fatal("HTTP not_found was incorrectly classified as client-local validation")
	}
	_, firstErr := client.StartContainer(ctx, "op-m5-contract-start", "container-contract")
	first, err := rootfulM5RemoteFailure(firstErr, http.StatusInternalServerError, v1.CodeInternal, "op-m5-contract-start")
	if err != nil {
		t.Fatal(err)
	}
	_, replayErr := client.StartContainer(ctx, "op-m5-contract-start", "container-contract")
	replay, err := rootfulM5RemoteFailure(replayErr, http.StatusInternalServerError, v1.CodeInternal, "op-m5-contract-start")
	if err != nil || first.Error != replay.Error || first.OperationID != replay.OperationID || first.RequestID == replay.RequestID {
		t.Fatalf("durable replay must retain detail/operation and refresh HTTP request identity: first=%+v replay=%+v error=%v", first, replay, err)
	}
	_, retryErr := client.StartContainer(ctx, "op-m5-contract-new-start", "container-contract")
	retry, err := rootfulM5RemoteFailure(retryErr, http.StatusPreconditionFailed, v1.CodeFailedPrecondition, "op-m5-contract-new-start")
	if err != nil {
		t.Fatal(err)
	}
	if service.calls.Load() != 4 {
		t.Fatalf("remote errors triggered unexpected client retries: %d requests", service.calls.Load())
	}
	for _, envelope := range []v1.ErrorEnvelope{missing, first, replay, retry} {
		correlation := <-service.correlations
		if envelope.RequestID != correlation.RequestID || envelope.OperationID != correlation.OperationID {
			t.Fatalf("server/client error correlation changed: %+v, %+v", envelope, correlation)
		}
	}
}

// TestRootfulM5RemoteFailureRejectsWrongClassifications proves the acceptance
// matcher cannot turn a generic error, wrong HTTP fact or wrong identity into proof.
func TestRootfulM5RemoteFailureRejectsWrongClassifications(t *testing.T) {
	valid := clientpkg.RemoteError{StatusCode: http.StatusInternalServerError, Envelope: v1.ErrorEnvelope{
		Error:     v1.ErrorDetail{Code: v1.CodeInternal, Message: "the durable operation failed internally"},
		RequestID: "request-contract", OperationID: "op-contract",
	}}
	for name, err := range map[string]error{
		"nil": nil, "generic": errors.New("internal"), "local": v1.NewError(v1.CodeInternal, "", "internal"),
		"transport": &clientpkg.TransportError{Cause: io.EOF},
	} {
		t.Run(name, func(t *testing.T) {
			if _, contractErr := rootfulM5RemoteFailure(err, http.StatusInternalServerError, v1.CodeInternal, "op-contract"); contractErr == nil {
				t.Fatal("non-remote error satisfied a durable HTTP failure assertion")
			}
		})
	}
	for name, mutate := range map[string]func(*clientpkg.RemoteError){
		"status":    func(remote *clientpkg.RemoteError) { remote.StatusCode = http.StatusNotFound },
		"code":      func(remote *clientpkg.RemoteError) { remote.Envelope.Error.Code = v1.CodeNotFound },
		"operation": func(remote *clientpkg.RemoteError) { remote.Envelope.OperationID = "op-other" },
		"request":   func(remote *clientpkg.RemoteError) { remote.Envelope.RequestID = "" },
		"retryable": func(remote *clientpkg.RemoteError) { remote.Envelope.Error.Retryable = true },
		"message":   func(remote *clientpkg.RemoteError) { remote.Envelope.Error.Message = "" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := valid
			mutate(&changed)
			if _, err := rootfulM5RemoteFailure(&changed, http.StatusInternalServerError, v1.CodeInternal, "op-contract"); err == nil {
				t.Fatal("remote status/code/correlation drift was accepted")
			}
		})
	}
	if _, err := rootfulM5RemoteFailure(fmt.Errorf("wrapped: %w", &valid), http.StatusInternalServerError, v1.CodeInternal, "op-contract"); err != nil {
		t.Fatalf("wrapped valid remote failure was rejected: %v", err)
	}
}

// assertRootfulM5FailedStartEvents requires exactly one durable failed complete
// and rejects a Running observation or successful completion anywhere in that start.
func assertRootfulM5FailedStartEvents(t *testing.T, scenario *rootfulM5Scenario) {
	t.Helper()
	var after v1.ResumeToken
	complete := 0
	for {
		page, err := scenario.harness.Client().Events(scenario.ctx, after, 500)
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range page.Events {
			if event.OperationID != scenario.ops.startContainer {
				continue
			}
			if event.Stage == "complete" {
				complete++
				if event.Result != "failed" {
					t.Fatalf("missing-exec start completed as %s", event.Result)
				}
			}
			var detail map[string]json.RawMessage
			if len(event.Details) > 0 {
				if err := json.Unmarshal(event.Details, &detail); err != nil {
					t.Fatal(err)
				}
				if string(detail["kind"]) == `"attempt_running"` || string(detail["Running"]) == "true" || string(detail["running"]) == "true" {
					t.Fatalf("missing-exec start published Running: %s", event.Details)
				}
			}
		}
		after = page.NextResumeToken
		if !page.HasMore {
			break
		}
	}
	if complete != 1 {
		t.Fatalf("missing-exec start has %d complete events, want one", complete)
	}
}

// rootfulM5ProbeSource is an inert string until the explicitly gated VM suite
// builds it. It makes denial attempts only inside the restricted child namespace.
const rootfulM5ProbeSource = `package main
import (
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "os/exec"
 "strings"
 "strconv"
 "time"
 "golang.org/x/sys/unix"
)
// fail aborts the fixed probe with a diagnostic distinct from expected exits.
func fail(format string,args ...any) { fmt.Fprintf(os.Stderr,"M5_PROBE_FAILURE "+format+"\n",args...); os.Exit(91) }
// deny requires the kernel's explicit policy denial, never an unrelated invalid-argument error.
func deny(name string,err error) { if !errors.Is(err,unix.EPERM) { fail("%s returned %v, want EPERM",name,err) }; fmt.Println("M5_DENIED",name) }
// facts reads actual post-exec identity, capabilities, NNP, filters and rlimits.
func facts(role string) {
 data,err:=os.ReadFile("/proc/self/status"); if err!=nil { fail("status: %v",err) }
 values:=map[string]string{}
 for _,line:=range strings.Split(string(data),"\n") { key,value,ok:=strings.Cut(line,":"); if ok { values[key]=strings.Join(strings.Fields(value)," ") } }
 for _,key:=range []string{"Uid","Gid"} { if values[key]!="65532 65532 65532 65532" { fail("%s=%s",key,values[key]) } }
 if value,ok:=values["Groups"]; !ok || value!="" { fail("supplementary groups=%q",value) }
 for _,key:=range []string{"CapInh","CapPrm","CapEff","CapBnd","CapAmb"} { n,err:=strconv.ParseUint(values[key],16,64); if err!=nil || n!=0 { fail("%s=%s",key,values[key]) } }
 if values["NoNewPrivs"]!="1" || values["Seccomp"]!="2" || values["Seccomp_filters"]!="1" { fail("security=%v",values) }
 limits:=map[string][2]uint64{}
 for _,item:=range []struct{name string; resource int; value uint64}{{"nofile",unix.RLIMIT_NOFILE,1024},{"fsize",unix.RLIMIT_FSIZE,1<<30},{"core",unix.RLIMIT_CORE,0}} {
  var limit unix.Rlimit; if err:=unix.Getrlimit(item.resource,&limit); err!=nil || limit.Cur!=item.value || limit.Max!=item.value { fail("rlimit %s=%+v error=%v",item.name,limit,err) }; limits[item.name]=[2]uint64{limit.Cur,limit.Max}
 }
 payload,_:=json.Marshal(struct{Status map[string]string; Limits map[string][2]uint64}{values,limits}); fmt.Printf("M5_FACTS %s %s\n",role,payload)
 var input [1]byte; n,err:=os.Stdin.Read(input[:]); if n!=0 || err!=io.EOF { fail("stdin=%d %v",n,err) }; fmt.Println("M5_STDIN_EOF",role)
 for _,name:=range []string{"fd","root","mem","environ"} {
  path:="/proc/1/"+name
  if name=="fd" { _,err=os.ReadDir(path) } else { var file *os.File; file,err=os.Open(path); if err==nil { file.Close() } }
  if !errors.Is(err,unix.EACCES) && !errors.Is(err,unix.EPERM) { fail("PID1 %s access=%v",name,err) }; fmt.Println("M5_PROC_DENIED",role,name)
 }
 descriptors,err:=os.ReadDir("/proc/self/fd"); if err!=nil { fail("fd inventory: %v",err) }
 wakePipes:=map[string][]int{}
 for _,descriptor:=range descriptors {
  number,_:=strconv.Atoi(descriptor.Name()); if number<=2 { continue }; target,err:=os.Readlink("/proc/self/fd/"+descriptor.Name()); if errors.Is(err,os.ErrNotExist) { continue }; if err!=nil { fail("fd link: %v",err) }
  descriptorFlags,err:=unix.FcntlInt(uintptr(number),unix.F_GETFD,0); if err!=nil || descriptorFlags&unix.FD_CLOEXEC==0 { fail("runtime fd %d is not close-on-exec: %v",number,err) }
  if target=="anon_inode:[eventpoll]" || target=="anon_inode:[eventfd]" { continue }
  if !strings.HasPrefix(target,"pipe:[") || !strings.HasSuffix(target,"]") { fail("unexpected runtime fd %d=%s",number,target) }
  flags,err:=unix.FcntlInt(uintptr(number),unix.F_GETFL,0); if err!=nil || flags&unix.O_NONBLOCK==0 { fail("runtime wake pipe %d must be nonblocking: %v",number,err) }
  wakePipes[target]=append(wakePipes[target],flags&unix.O_ACCMODE)
 }
 // Go 1.22 uses one nonblocking CLOEXEC wake pipe; newer runtimes use eventfd.
 // PID1 independently proves stdio-only inheritance at the final exec stop.
 if len(wakePipes)>1 { fail("multiple runtime wake pipes: %v",wakePipes) }
 for target,ends:=range wakePipes { if len(ends)!=2 || !((ends[0]==unix.O_RDONLY && ends[1]==unix.O_WRONLY)||(ends[1]==unix.O_RDONLY && ends[0]==unix.O_WRONLY)) { fail("invalid runtime wake pipe %s: %v",target,ends) } }
 fmt.Println("M5_FD_INVENTORY_OK",role)
}
// denials attempts representative forbidden native syscalls without a valid host mutation target.
func denials() {
 deny("setuid_root",unix.Setresuid(0,0,0))
 caps:=[]unix.CapUserData{{Effective:1<<unix.CAP_SYS_ADMIN,Permitted:1<<unix.CAP_SYS_ADMIN},{}}
 deny("capset_root",unix.Capset(&unix.CapUserHeader{Version:unix.LINUX_CAPABILITY_VERSION_3},&caps[0]))
 deny("ptrace",unix.PtraceAttach(1))
 deny("mount",unix.Mount("none","/m5-nonexistent-mount","tmpfs",0,""))
 deny("unshare",unix.Unshare(unix.CLONE_NEWUSER))
 fd,err:=unix.Socket(unix.AF_NETLINK,unix.SOCK_RAW,unix.NETLINK_ROUTE); if err==nil { unix.Close(fd) }; deny("netlink",err)
 _,_,errno:=unix.Syscall(unix.SYS_BPF,unix.BPF_MAP_CREATE,0,0); deny("bpf",errno)
 deny("tiocsti",unix.IoctlSetInt(0,unix.TIOCSTI,65))
 deny("rlimit_change",unix.Prlimit(0,unix.RLIMIT_NOFILE,&unix.Rlimit{Cur:2048,Max:2048},nil))
 deny("rlimit_lower",unix.Prlimit(0,unix.RLIMIT_NOFILE,&unix.Rlimit{Cur:512,Max:1024},nil))
 deny("nnp_clear",unix.Prctl(unix.PR_SET_NO_NEW_PRIVS,0,0,0,0))
 fmt.Println("M5_DENIALS_COMPLETE")
}
// spawn inherits only stdio and fixed argv so child facts establish fork/exec policy inheritance.
func spawn(mode string) *exec.Cmd {
 command:=exec.Command("/bin/mydocker-m5-security-probe",mode)
 command.Stdin,command.Stdout,command.Stderr=os.Stdin,os.Stdout,os.Stderr
 if err:=command.Start(); err!=nil { fail("spawn descendant: %v",err) }; return command
}
// main separates normal nonzero exit, inherited child, and signal-cleanup workloads.
func main() {
 if len(os.Args)!=2 { fail("mode is required") }; mode:=os.Args[1]
 if mode=="child" || mode=="linger" { facts("child"); if mode=="child" { return }; fmt.Println("M5_DESCENDANT_READY"); for { time.Sleep(time.Second) } }
 facts("parent")
 if mode=="hold" { _=spawn("linger"); fmt.Println("M5_HOLD_READY"); for { time.Sleep(time.Second) } }
 if mode!="policy" { fail("unknown mode") }
 denials(); child:=spawn("child"); if err:=child.Wait(); err!=nil { fail("descendant: %v",err) }
 fmt.Fprintln(os.Stderr,"M5_STDERR_COMPLETE"); fmt.Println("M5_STDOUT_COMPLETE"); os.Exit(23)
}
`
