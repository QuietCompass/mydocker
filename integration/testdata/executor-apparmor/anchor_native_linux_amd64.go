//go:build mydocker_rootful && linux && amd64

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/security"
	"mydocker/internal/shim"
	"mydocker/internal/strictjson"
)

// init adds only explicitly named tagged fixture modes. The normal fixture's
// prepare/native commands and the ordinary shim build have no anchor test role.
func init() {
	if len(os.Args) < 2 || (os.Args[1] != "anchor-prepare" && os.Args[1] != "anchor-native" && os.Args[1] != "fixed-command-prepare" && os.Args[1] != "fixed-command-native" && os.Args[1] != "executor-session-prepare" && os.Args[1] != "executor-session-native" && os.Args[1] != "executor-tree-prepare" && os.Args[1] != "executor-tree-native" && os.Args[1] != "executor-tree-adoption-native" && os.Args[1] != "executor-tree-root-loss-native") {
		return
	}
	runtime.LockOSThread()
	if err := anchorEntry(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// anchorEntry keeps inert preparation distinct from explicitly authorized VM
// execution; the fixed config is generated, never supplied as arbitrary argv.
func anchorEntry(args []string) error {
	if len(args) == 0 || (args[0] != "anchor-prepare" && args[0] != "anchor-native" && args[0] != "fixed-command-prepare" && args[0] != "fixed-command-native" && args[0] != "executor-session-prepare" && args[0] != "executor-session-native" && args[0] != "executor-tree-prepare" && args[0] != "executor-tree-native" && args[0] != "executor-tree-adoption-native" && args[0] != "executor-tree-root-loss-native") {
		return errors.New("unknown anchor fixture command")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	out := flags.String("out", "", "new evidence directory")
	plan := flags.String("plan", "", "frozen plan.json")
	uuid := flags.String("vm-uuid", "", "fresh Q35 VM UUID")
	parser := flags.String("parser", "", "pinned parser")
	binary := flags.String("shim", "", "tagged static original shim")
	enabled := flags.Bool("enable-native", false, "authorize only the explicit disposable VM")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*out) || !canonicalUUID.MatchString(*uuid) {
		return errors.New("invalid anchor fixture arguments")
	}
	resource, err := anchorFixtureResource(*uuid)
	if err != nil {
		return err
	}
	if args[0] == "anchor-prepare" || args[0] == "fixed-command-prepare" || args[0] == "executor-session-prepare" || args[0] == "executor-tree-prepare" {
		if *enabled || *plan != "" {
			return errors.New("anchor preparation cannot authorize execution")
		}
		return prepare(*out, *uuid, resource.Config.WrapperEvidence, 65532, 65532, *parser, *binary)
	}
	if !*enabled || *plan == "" || *parser != "" || *binary != "" {
		return errors.New("anchor-native requires only --enable-native --plan --out --vm-uuid")
	}
	if args[0] == "fixed-command-native" {
		return runAnchorNativeMode(*plan, *out, *uuid, resource, true)
	}
	if args[0] == "executor-tree-adoption-native" {
		return runAnchorNativeTreeComponents(*plan, *out, *uuid, resource, false, false, true, "guard-loss")
	}
	if args[0] == "executor-tree-root-loss-native" {
		return runAnchorNativeTreeComponents(*plan, *out, *uuid, resource, false, false, true, "root-loss")
	}
	if args[0] == "executor-tree-native" {
		return runAnchorNativeTreeComponents(*plan, *out, *uuid, resource, false, false, true, "")
	}
	if args[0] == "executor-session-native" {
		return runAnchorNativeComponents(*plan, *out, *uuid, resource, false, true)
	}
	return runAnchorNative(*plan, *out, *uuid, resource)
}

// anchorFixtureResource deterministically reuses the existing complete resource
// binding schema. Its dummy argv is deliberately absent and is never executed.
// This fixture-owned binding is not public production E authorization.
func anchorFixtureResource(uuid string) (shim.WorkloadBootstrapPayload, error) {
	var result shim.WorkloadBootstrapPayload
	if !canonicalUUID.MatchString(uuid) || uuid == "00000000-0000-0000-0000-000000000000" {
		return result, errors.New("invalid fixture UUID")
	}
	container := "anchor-container-" + uuid
	owner, err := ownership.NewOwnerKey(operation.OperationID("anchor-operation-"+uuid), operation.Target{Kind: operation.TargetContainer, ID: container}, domain.InitialGeneration)
	if err != nil {
		return result, err
	}
	config := shim.RuntimeConfig{SchemaVersion: shim.SchemaVersion, Mode: shim.ModeInit, Owner: owner, SandboxID: domain.SandboxID("anchor-sandbox-" + uuid), ContainerID: domain.ContainerID(container), AttemptID: domain.AttemptID("anchor-attempt-" + uuid),
		ControlSocket: privateRoot + "/unused-control.sock", TerminalPath: privateRoot + "/unused-terminal.json", LogPath: privateRoot + "/unused.log",
		Process: domain.ProcessSpec{Argv: []string{"/this-resource-argv-is-never-executed"}, Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}}
	config, err = shim.BindRuntimeSecurity(config)
	if err != nil {
		return result, err
	}
	config.WrapperEvidence, err = shim.RuntimeConfigEvidence(config)
	if err != nil {
		return result, err
	}
	result = shim.WorkloadBootstrapPayload{SchemaVersion: 1, Config: config, Cgroup: "/mydocker-anchor-native-" + uuid + "/sandbox-" + hashBytes([]byte(config.SandboxID)) + "/attempt-" + hashBytes([]byte(config.AttemptID))}
	return result, result.Validate()
}

// anchorCaseRecord preserves the host PID/NSpid mapping separately from the
// child namespace identity. Host Wait owns only PID1; anchor Wait stays inside it.
type anchorCaseRecord struct {
	Case           string                  `json:"case"`
	HostPID        int                     `json:"host_pid"`
	HostStatus     string                  `json:"host_status_before_gate_raw"`
	ClonePIDFDInfo string                  `json:"clone_pidfd_info_raw"`
	PID1Reaped     bool                    `json:"pid1_reaped"`
	PIDFDClosed    bool                    `json:"pidfd_closed"`
	WaitError      string                  `json:"wait_error,omitempty"`
	Stdout         string                  `json:"stdout_raw"`
	Stderr         string                  `json:"stderr_raw"`
	Result         shim.NativeAnchorRecord `json:"pid1_result"`
}

// anchorNativeRecord distinguishes measured facts and cleanup from all larger
// lifecycle, hostile-command, closed-reference and milestone claims.
type anchorNativeRecord struct {
	PrivateNamespace      fixturePrivateMountNamespaceRecord `json:"private_mount_namespace"`
	ExecLeaf              execLeafRecord                     `json:"executable_leaf"`
	FeaturesSHA256        string                             `json:"actual_kernel_features_sha256"`
	FeaturesCaptured      bool                               `json:"actual_kernel_features_captured"`
	FeaturesValidated     bool                               `json:"actual_kernel_features_validated"`
	SchemaVersion         uint32                             `json:"schema_version"`
	Passed                bool                               `json:"passed"`
	Error                 string                             `json:"error,omitempty"`
	Preflight             map[string]string                  `json:"preflight"`
	PlanSHA256            string                             `json:"plan_sha256"`
	Resource              shim.WorkloadBootstrapPayload      `json:"resource_binding"`
	ParserDependencies    map[string]string                  `json:"parser_dependencies"`
	ParserArgs            []string                           `json:"parser_args"`
	Loaded                loadedSnapshot                     `json:"loaded_original"`
	CgroupLimits          map[string]string                  `json:"cgroup_limits_raw"`
	Cases                 []anchorCaseRecord                 `json:"cases"`
	CgroupRemoved         bool                               `json:"cgroup_removed"`
	ProfilesRemoved       bool                               `json:"profiles_removed"`
	PathsRemoved          bool                               `json:"paths_removed"`
	M5Complete            bool                               `json:"m5_complete"`
	ClosedReferenceDomain bool                               `json:"closed_reference_domain"`
}

// runAnchorNative reuses the pinned compiler and loaded-policy readback, then
// creates only the fixed trusted PID1/anchor path. Every mutation is downstream
// of the fresh VM preflight. Ambiguous leftovers stay for VM disposal.
func runAnchorNative(planPath, out, uuid string, resource shim.WorkloadBootstrapPayload) (err error) {
	return runAnchorNativeMode(planPath, out, uuid, resource, false)
}

// runAnchorNativeMode shares all existing fresh-VM, limits, immutable leaf and
// normal-cleanup gates; fixed mode adds only a protected same-byte C executable.
func runAnchorNativeMode(planPath, out, uuid string, resource shim.WorkloadBootstrapPayload, fixed bool) (err error) {
	return runAnchorNativeComponents(planPath, out, uuid, resource, fixed, false)
}

// runAnchorNativeComponents adds the complete session only behind explicit
// tagged selection; all old modes retain their exact preparation and predicates.
func runAnchorNativeComponents(planPath, out, uuid string, resource shim.WorkloadBootstrapPayload, fixed, session bool) error {
	return runAnchorNativeTreeComponents(planPath, out, uuid, resource, fixed, session, false, "")
}

// runAnchorNativeTreeComponents shares the immutable compiler/leaf/namespace
// setup; tree is a distinct real caller and must satisfy its own release gate.
func runAnchorNativeTreeComponents(planPath, out, uuid string, resource shim.WorkloadBootstrapPayload, fixed, session, tree bool, treeFault string) (err error) {
	plan, err := readPlan(planPath)
	if err != nil {
		return err
	}
	if plan.VMUUID != uuid || plan.Policy.Scope != resource.Config.WrapperEvidence || plan.Policy.UID != 65532 || plan.Policy.GID != 65532 {
		return errors.New("anchor fixture scope/VM differs")
	}
	record := anchorNativeRecord{SchemaVersion: 1, Resource: resource}
	record.Preflight, err = preflightNative(uuid)
	if err != nil {
		return err
	}
	assets, err := verifyPreparedAssets(planPath, plan)
	if err != nil {
		return err
	}
	if err = os.Mkdir(out, 0700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			record.Error = err.Error()
		}
		wantedCases := 3
		if fixed || session || tree {
			wantedCases = 1
		}
		record.Passed = err == nil && len(record.Cases) == wantedCases && record.CgroupRemoved && record.ProfilesRemoved && record.PathsRemoved && record.PrivateNamespace.Closed && record.PrivateNamespace.BaselineRestored && record.ExecLeaf.Unmounted && record.ExecLeaf.DirectoryRemoved && record.ExecLeaf.HandlesClosed
		raw, marshalErr := json.MarshalIndent(record, "", "  ")
		err = errors.Join(err, marshalErr)
		if marshalErr == nil {
			name := fixedResultName(fixed)
			if session {
				name = "executor-session-result.json"
			}
			err = errors.Join(err, writeNew(filepath.Join(out, name), append(raw, '\n'), 0600))
		}
	}()
	namespace, err := enterFixturePrivateMountNamespace(record.Preflight)
	if namespace != nil {
		defer func() {
			err = errors.Join(err, namespace.Close())
			record.PrivateNamespace = namespace.Facts()
		}()
	}
	if err != nil {
		return err
	}
	raw, err := boundedFile(planPath, 1<<20)
	if err != nil {
		return err
	}
	record.PlanSHA256 = hashBytes(raw)
	existing, err := profileDirectories([]string{plan.Policy.ExecutorProfile, plan.Policy.CommandProfile})
	if err != nil || len(existing) != 0 {
		return errors.Join(errors.New("anchor profiles already exist or cannot be inspected"), err)
	}
	features, err := captureAnchorNativeFeatures(out, &record, func() ([]byte, error) { return rawFeatureTree(aaRoot + "/features") })
	if err != nil {
		return err
	}
	record.ParserDependencies, err = parserDependencies(filepath.Dir(planPath))
	if err != nil {
		return err
	}
	compiled, args, err := compileNative(filepath.Dir(planPath), out, features)
	record.ParserArgs = args
	if err != nil {
		return err
	}
	if err = recheckDependencies(record.ParserDependencies); err != nil {
		return err
	}
	after, err := featureTree(aaRoot + "/features")
	if err != nil || !bytes.Equal(features, after) {
		return errors.Join(errors.New("kernel features changed"), err)
	}
	// Unlike the socket probe, the trusted anchor requires protected ancestors.
	if err = os.Mkdir(privateRoot, 0755); err != nil {
		return err
	}
	childrenReaped := true
	leaf, err := prepareExecLeaf(assets["probe"], plan.ProbeSHA256, namespace)
	if leaf != nil {
		defer func() {
			err = errors.Join(err, leaf.Close(childrenReaped))
			record.ExecLeaf = leaf.Facts()
		}()
	}
	if err != nil {
		return err
	}
	var fixedFile *os.File
	if fixed || session || tree {
		fixedFile, err = prepareFixedCommandExecutable(assets["probe"], plan.ProbeSHA256)
		if fixedFile != nil {
			defer func() { err = errors.Join(err, fixedFile.Close()) }()
		}
		if err != nil {
			return err
		}
	}
	if err = kernelWrite(aaRoot+"/.load", compiled); err != nil {
		return err
	}
	record.Loaded, err = snapshotLoaded(plan, compiled)
	if err != nil {
		return err
	}
	directories, limits, err := createAnchorFixtureCgroup(resource.Cgroup)
	record.CgroupLimits = limits
	if err != nil {
		return err
	}
	filters, err := security.ResolveExecutorFilters(security.ExecutorECV2)
	if err != nil {
		return err
	}
	namespaces, err := shim.NativeAnchorNamespaces()
	if err != nil {
		return err
	}
	input := shim.NativeAnchorInput{SchemaVersion: 1, VMUUID: uuid, Resource: resource, Profile: shim.AnchorExecutionProfile{Filters: filters, AppArmor: plan.Policy}, Original: shim.AnchorAppArmorOriginal{SourceSHA256: plan.Policy.SourceSHA256, PolicyFeatureSHA256: plan.Policy.PolicyFeatureSHA256, CompiledSHA256: hashBytes(compiled), Compiled: compiled, KernelFeatures: features}, InitialNamespaces: namespaces}
	scenarios := []string{"missing-original", "release", "abort"}
	if fixed || session || tree {
		scenarios = []string{"release"}
	}
	if treeFault != "" {
		if !tree || (treeFault != "guard-loss" && treeFault != "root-loss") {
			return errors.New("unknown tree failure fixture")
		}
		scenarios = []string{"abort"}
		input.TreeRootLoss = treeFault == "root-loss"
	}
	for _, scenario := range scenarios {
		if err = leaf.Verify(); err != nil {
			return err
		}
		input.Case = scenario
		childrenReaped = false
		result, runErr := runAnchorPID1TreeComponents(input, fixed, session, tree)
		record.Cases = append(record.Cases, result)
		childrenReaped = anchorCaseOriginalsReleased(result)
		if runErr != nil {
			return runErr
		}
		if !childrenReaped {
			return errors.New("anchor original cleanup unconfirmed before next case")
		}
	}
	// Cleanup requires every trusted fixed-role child to report its original
	// ownership released, plus the host's sole PID1 wait. Cgroup emptiness here is
	// an additional removal precondition, never an external-reference proof.
	for _, result := range record.Cases {
		if !anchorCaseOriginalsReleased(result) {
			return errors.New("anchor original cleanup unconfirmed")
		}
	}
	for index := len(directories) - 1; index >= 0; index-- {
		if err = os.Remove(directories[index]); err != nil {
			return err
		}
	}
	record.CgroupRemoved = true
	actual, err := snapshotLoaded(plan, compiled)
	if err != nil || !reflect.DeepEqual(actual, record.Loaded) {
		return errors.Join(errors.New("original loaded policy changed before removal"), err)
	}
	for _, name := range []string{plan.Policy.CommandProfile, plan.Policy.ExecutorProfile} {
		if err = kernelWrite(aaRoot+"/.remove", []byte(name)); err != nil {
			return err
		}
	}
	remaining, err := profileDirectories([]string{plan.Policy.ExecutorProfile, plan.Policy.CommandProfile})
	if err != nil || len(remaining) != 0 {
		return errors.Join(errors.New("anchor profiles remain"), err)
	}
	record.ProfilesRemoved = true
	if err = leaf.Close(childrenReaped); err != nil {
		return err
	}
	if fixed || session || tree {
		if err = removeFixedCommandExecutable(fixedFile); err != nil {
			return err
		}
	}
	if err = os.Remove(privateRoot); err != nil {
		return err
	}
	_, err = observeAbsent([]string{privateRoot, directories[0]})
	record.PathsRemoved = err == nil
	return err
}

// anchorCaseOriginalsReleased accepts only the controller's original PID1 wait,
// original pidfd consumption and the child's independently reported closed
// fixed-role ownership. Failed or missing observations retain the executable
// mount even when the VM's cgroup currently appears empty.
func anchorCaseOriginalsReleased(result anchorCaseRecord) bool {
	child := result.Result
	if child.ExecutorTree != nil {
		return executorTreeCaseReleased(result)
	}
	if child.ExecutorSession != nil {
		return executorSessionCaseReleased(result)
	}
	if child.FixedCommand != nil {
		return fixedCommandCaseReleased(result)
	}
	if !result.PID1Reaped || !result.PIDFDClosed || !child.Passed || child.Case != result.Case || !child.ProcMounted || !child.ProcUnmounted || !child.Birth.Closed || child.OwnedFiles != child.ClosedFiles {
		return false
	}
	switch result.Case {
	case "missing-original":
		return !child.Birth.ForkAttempted && !child.Birth.Forked && !child.Birth.Reaped && child.Birth.Identity == nil
	case "release", "abort":
		return child.Birth.ForkAttempted && child.Birth.Forked && child.Birth.Reaped && child.RetirementRefused
	default:
		return false
	}
}

// captureAnchorNativeFeatures reuses the original AA fixture's capture-before-
// validation mechanism. An unsupported document remains raw failure evidence;
// no synthetic replacement features are passed to the compiler.
func captureAnchorNativeFeatures(out string, record *anchorNativeRecord, observe func() ([]byte, error)) ([]byte, error) {
	var facts nativeRecord
	raw, err := captureNativeFeatures(out, &facts, observe)
	record.FeaturesSHA256, record.FeaturesCaptured, record.FeaturesValidated = facts.FeaturesSHA256, facts.FeaturesCaptured, facts.FeaturesValidated
	return raw, err
}

// createAnchorFixtureCgroup creates a fresh bounded subtree only after the VM
// gate. It never enables controllers in the host root; the disposable harness
// must already delegate cpu, memory and pids. Failure retains partial paths.
func createAnchorFixtureCgroup(relative string) ([]string, map[string]string, error) {
	var paths []string
	facts := map[string]string{}
	root := "/sys/fs/cgroup"
	available, err := kernelFile(root+"/cgroup.subtree_control", unix.CGROUP2_SUPER_MAGIC, 4096)
	if err != nil {
		return paths, facts, err
	}
	fields := " " + strings.Join(strings.Fields(string(available)), " ") + " "
	for _, controller := range []string{"cpu", "memory", "pids"} {
		if !strings.Contains(fields, " "+controller+" ") {
			return paths, facts, errors.New("VM must delegate cpu memory pids before anchor fixture")
		}
	}
	components := strings.Split(strings.TrimPrefix(relative, "/"), "/")
	if len(components) != 3 || !strings.HasPrefix(components[0], "mydocker-anchor-native-") {
		return paths, facts, errors.New("invalid dedicated anchor cgroup")
	}
	path := root
	for index, component := range components {
		path += "/" + component
		if err := os.Mkdir(path, 0755); err != nil {
			return paths, facts, err
		}
		paths = append(paths, path)
		for name, value := range map[string]string{"cpu.max": "50000 100000", "memory.max": "268435456", "memory.swap.max": "0", "pids.max": "64"} {
			if err := anchorCgroupWrite(path+"/"+name, []byte(value)); err != nil {
				return paths, facts, err
			}
			raw, err := kernelFile(path+"/"+name, unix.CGROUP2_SUPER_MAGIC, 4096)
			facts[path+"/"+name] = string(raw)
			if err != nil || strings.TrimSpace(string(raw)) != value {
				return paths, facts, errors.Join(errors.New("anchor cgroup cap readback differs"), err)
			}
		}
		if index < len(components)-1 {
			if err := anchorCgroupWrite(path+"/cgroup.subtree_control", []byte("+cpu +memory +pids")); err != nil {
				return paths, facts, err
			}
		}
	}
	return paths, facts, nil
}

// anchorOutput caps each pipe without silently truncating a diagnostic prefix.
type anchorOutput struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

// Write fails a copied pipe at its bound, preserving already observed bytes.
func (output *anchorOutput) Write(raw []byte) (int, error) {
	output.mu.Lock()
	defer output.mu.Unlock()
	if output.buffer.Len()+len(raw) > 1<<20 {
		return 0, errors.New("anchor output exceeded bound")
	}
	return output.buffer.Write(raw)
}

// runAnchorPID1 creates an actual new PID/mount/UTS/IPC/network namespace child
// directly in its original bounded Attempt cgroup. Only its clone pidfd is used
// for timeout signaling; the controller's Cmd.Wait owns PID1, never the anchor.
func runAnchorPID1(input shim.NativeAnchorInput) (record anchorCaseRecord, err error) {
	return runAnchorPID1Mode(input, false)
}

// runAnchorPID1Mode preserves clone-time host PID1 ownership for either explicit
// tagged component; it never waits for E or C from the controller namespace.
func runAnchorPID1Mode(input shim.NativeAnchorInput, fixed bool) (record anchorCaseRecord, err error) {
	return runAnchorPID1Components(input, fixed, false)
}

// runAnchorPID1Components keeps one real clone-time PID1 owner and one Cmd.Wait
// for the explicitly selected tagged component, never for E/A/C descendants.
func runAnchorPID1Components(input shim.NativeAnchorInput, fixed, session bool) (anchorCaseRecord, error) {
	return runAnchorPID1TreeComponents(input, fixed, session, false)
}

// runAnchorPID1TreeComponents keeps the one original controller wait and
// clone-time pidfd unchanged for all explicit tagged native components.
func runAnchorPID1TreeComponents(input shim.NativeAnchorInput, fixed, session, tree bool) (record anchorCaseRecord, err error) {
	record.Case = input.Case
	sealed, digest, err := shim.CreateNativeAnchorInputFile(input)
	if err != nil {
		return record, err
	}
	defer func() { err = errors.Join(err, sealed.Close()) }()
	cgroup, err := os.Open("/sys/fs/cgroup" + input.Resource.Cgroup)
	if err != nil {
		return record, err
	}
	defer func() { err = errors.Join(err, cgroup.Close()) }()
	gateRead, gateWrite, err := os.Pipe()
	if err != nil {
		return record, err
	}
	defer func() { err = errors.Join(err, closeFixtureFile(&gateRead)) }()
	defer func() { err = errors.Join(err, closeFixtureFile(&gateWrite)) }()
	pidfd := -1
	var stdout, stderr anchorOutput
	role := "native-anchor-pid1"
	if fixed {
		role = "native-fixed-command-pid1"
	}
	if session {
		role = "native-executor-session-pid1"
	}
	if tree {
		role = "native-executor-tree-pid1"
	}
	command := exec.Command(privateRoot+"/bin/executor", role, digest)
	command.Env = []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=1"}
	command.Stdout, command.Stderr = &stdout, &stderr
	command.ExtraFiles = []*os.File{sealed, gateRead}
	command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWPID | unix.CLONE_NEWNS | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWNET, PidFD: &pidfd, UseCgroupFD: true, CgroupFD: int(cgroup.Fd())}
	if err = command.Start(); err != nil {
		if pidfd >= 0 {
			err = errors.Join(err, unix.Close(pidfd))
		}
		return record, err
	}
	record.HostPID = command.Process.Pid
	waitResult := make(chan error, 1)
	go func() { waitResult <- command.Wait() }()
	defer func() { record.Stdout = string(stdout.snapshot()); record.Stderr = string(stderr.snapshot()) }()
	defer func() {
		if pidfd >= 0 {
			closeErr := unix.Close(pidfd)
			record.PIDFDClosed = closeErr == nil
			err = errors.Join(err, closeErr)
		}
	}()
	// Every post-start error signals only the original PID1 and waits for its
	// one existing waiter before reading output; no second consuming wait exists.
	defer func() {
		if record.PID1Reaped {
			return
		}
		err = errors.Join(err, closeFixtureFile(&gateWrite))
		var signalErr error
		if pidfd >= 0 {
			signalErr = unix.PidfdSendSignal(pidfd, unix.SIGTERM, nil, 0)
		}
		if errors.Is(signalErr, unix.ESRCH) {
			signalErr = nil
		}
		err = errors.Join(err, signalErr)
		select {
		case waitErr := <-waitResult:
			record.PID1Reaped = command.ProcessState != nil
			if waitErr != nil {
				record.WaitError = waitErr.Error()
			}
		case <-time.After(5 * time.Second):
			err = errors.Join(err, errors.New("original PID1 final wait unconfirmed"))
		}
	}()
	if pidfd < 0 {
		return record, errors.New("PID1 clone returned no original pidfd")
	}
	if err = closeFixtureFile(&gateRead); err != nil {
		return record, err
	}
	raw, readErr := kernelFile(fmt.Sprintf("/proc/%d/status", record.HostPID), unix.PROC_SUPER_MAGIC, 65536)
	record.HostStatus = string(raw)
	if readErr != nil {
		return record, readErr
	}
	fields, readErr := processFields(raw)
	if readErr != nil {
		return record, readErr
	}
	mapping := strings.Fields(fields["NSpid"])
	if len(mapping) != 2 || mapping[1] != "1" {
		return record, errors.New("actual PID1 host/NSpid mapping differs")
	}
	raw, readErr = kernelFile(fmt.Sprintf("/proc/self/fdinfo/%d", pidfd), unix.PROC_SUPER_MAGIC, 4096)
	record.ClonePIDFDInfo = string(raw)
	if readErr != nil {
		return record, readErr
	}
	if n, writeErr := gateWrite.Write([]byte{shim.LaunchReleaseByte}); writeErr != nil || n != 1 {
		return record, errors.Join(errors.New("PID1 gate release failed"), writeErr)
	}
	if err = closeFixtureFile(&gateWrite); err != nil {
		return record, err
	}
	budget := 45 * time.Second
	if session {
		budget = 75 * time.Second
	}
	select {
	case waitErr := <-waitResult:
		record.PID1Reaped = command.ProcessState != nil
		if waitErr != nil {
			record.WaitError = waitErr.Error()
			err = waitErr
		}
	case <-time.After(budget):
		return record, errors.New("fixed anchor PID1 exceeded deadline")
	}
	decodeErr := strictjson.Decode(stdout.snapshot(), &record.Result)
	if decodeErr != nil || !record.Result.Passed || record.Result.Case != input.Case || record.Result.M5Complete || record.Result.ClosedReferenceDomain {
		return record, errors.Join(err, decodeErr, errors.New("PID1 did not prove fixed anchor component case"))
	}
	if len(stderr.snapshot()) != 0 {
		return record, errors.Join(err, errors.New("PID1 emitted diagnostics"))
	}
	return record, err
}

// snapshot returns a copy even when a timed-out owned PID1 still has pipe writers;
// an unconfirmed reap can never race diagnostic collection or authorize cleanup.
func (output *anchorOutput) snapshot() []byte {
	output.mu.Lock()
	defer output.mu.Unlock()
	return append([]byte(nil), output.buffer.Bytes()...)
}

// anchorCgroupWrite writes only a verified cgroup-v2 control descriptor after
// exclusive subtree creation; it does not reuse the securityfs-only AA writer.
func anchorCgroupWrite(path string, raw []byte) (err error) {
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	var fs unix.Statfs_t
	if err = unix.Fstatfs(int(file.Fd()), &fs); err != nil {
		return err
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return errors.New("anchor cap target is not cgroup v2")
	}
	n, err := file.Write(raw)
	if err == nil && n != len(raw) {
		err = errors.New("partial anchor cgroup control write")
	}
	return err
}
