//go:build linux && amd64

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
)

// nativeRecord always distinguishes this one AppArmor gate from full M5,
// seccomp, command lifecycle, runtime API and hostile-workload readiness.
type nativeRecord struct {
	PrivateNamespace                         fixturePrivateMountNamespaceRecord `json:"private_mount_namespace"`
	ExecLeaf                                 execLeafRecord                     `json:"executable_leaf"`
	SchemaVersion                            uint32                             `json:"schema_version"`
	Passed                                   bool                               `json:"passed"`
	Error                                    string                             `json:"error,omitempty"`
	M5Complete                               bool                               `json:"m5_complete"`
	HostileWorkloadReady                     bool                               `json:"hostile_workload_ready"`
	Preflight                                map[string]string                  `json:"preflight"`
	PlanSHA256                               string                             `json:"plan_sha256"`
	FeaturesSHA256                           string                             `json:"actual_kernel_features_sha256"`
	FeaturesCaptured                         bool                               `json:"actual_kernel_features_captured"`
	FeaturesValidated                        bool                               `json:"actual_kernel_features_validated"`
	CompiledSHA256                           string                             `json:"compiled_sha256"`
	ParserArgs                               []string                           `json:"parser_args"`
	Loaded                                   loadedSnapshot                     `json:"loaded_before_trace"`
	Trace                                    traceEvidence                      `json:"trace"`
	ProfilesRemoved                          bool                               `json:"profiles_removed"`
	FixturePathsRemoved                      bool                               `json:"fixture_paths_removed"`
	Foreign                                  foreignDiagnostic                  `json:"foreign_pathname_diagnostic"`
	ClosedReferenceDomain                    bool                               `json:"closed_reference_domain"`
	ExternalPathnameSocketIsolated           bool                               `json:"external_pathname_socket_isolated"`
	WorkspaceForeignReferencePremiseVerified bool                               `json:"workspace_foreign_reference_premise_verified"`
	ForeignPeerRemoved                       bool                               `json:"foreign_peer_removed"`
	ParserDependencies                       map[string]string                  `json:"parser_dependencies"`
	Gate                                     string                             `json:"gate"`
	RemainingProfiles                        map[string]string                  `json:"remaining_profiles"`
	RemovedProfilePaths                      []absenceFact                      `json:"removed_profile_paths"`
	RemovedFixturePaths                      []absenceFact                      `json:"removed_fixture_paths"`
	PostProfilesRaw                          string                             `json:"post_profiles_raw"`
}

// preflightNative performs read-only checks before creating paths or loading any
// policy: exact fresh QEMU Q35 UUID, real initial namespaces, root/unconfined and
// required capabilities/filesystems/configuration; no marker alone grants consent.
func preflightNative(uuid string) (map[string]string, error) {
	facts := map[string]string{}
	if os.Geteuid() != 0 || os.Getegid() != 0 || !canonicalUUID.MatchString(uuid) {
		return facts, errors.New("native requires root in the original explicit VM")
	}
	for key, path := range map[string]string{"vendor": "/sys/class/dmi/id/sys_vendor", "product": "/sys/class/dmi/id/product_name", "uuid": "/sys/class/dmi/id/product_uuid", "boot_id": "/proc/sys/kernel/random/boot_id", "apparmor_enabled": "/sys/module/apparmor/parameters/enabled"} {
		raw, err := boundedFile(path, 4096)
		if err != nil {
			return facts, err
		}
		facts[key] = string(raw)
	}
	if strings.TrimSpace(facts["vendor"]) != "QEMU" || !strings.Contains(strings.ToLower(facts["product"]), "q35") || strings.ToLower(strings.TrimSpace(facts["uuid"])) != uuid || !canonicalUUID.MatchString(strings.TrimSpace(facts["boot_id"])) || strings.TrimSpace(facts["apparmor_enabled"]) != "Y" {
		return facts, errors.New("wrong VM identity or disabled AppArmor")
	}
	for _, ns := range []string{"mnt", "pid", "user"} {
		self, err := os.Readlink("/proc/thread-self/ns/" + ns)
		if err != nil {
			return facts, err
		}
		init, err := os.Readlink("/proc/1/ns/" + ns)
		if err != nil || self != init {
			return facts, errors.New("fixture is not in the VM initial namespaces")
		}
		facts[ns+"_namespace"] = self
	}
	label, err := kernelFile("/proc/thread-self/attr/current", unix.PROC_SUPER_MAGIC, 4096)
	if err != nil {
		return facts, err
	}
	if string(label) != "unconfined\n" {
		return facts, errors.New("supervisor must start unconfined in original namespace")
	}
	facts["supervisor_label"] = string(label)
	status, err := kernelFile("/proc/thread-self/status", unix.PROC_SUPER_MAGIC, 65536)
	if err != nil {
		return facts, err
	}
	facts["supervisor_status"] = string(status)
	fields, err := processFields(status)
	if err != nil {
		return facts, err
	}
	if fields["Seccomp"] != "0" || fields["Seccomp_filters"] != "0" || fields["NoNewPrivs"] != "0" {
		return facts, errors.New("supervisor has inherited restrictions")
	}
	caps, err := strconv.ParseUint(fields["CapEff"], 16, 64)
	if err != nil {
		return facts, err
	}
	for _, cap := range []uint{6, 7, 8, 19, 21, 33} {
		if caps&(uint64(1)<<cap) == 0 {
			return facts, fmt.Errorf("missing native supervisor capability %d", cap)
		}
	}
	var uname unix.Utsname
	if err = unix.Uname(&uname); err != nil {
		return facts, err
	}
	release := unix.ByteSliceToString(uname.Release[:])
	facts["kernel_release"] = release
	config, err := boundedFile("/boot/config-"+release, 1<<20)
	if err != nil {
		return facts, err
	}
	facts["kernel_config"] = string(config)
	for _, option := range []string{"CONFIG_SECURITY_APPARMOR", "CONFIG_SECURITY_APPARMOR_INTROSPECT_POLICY", "CONFIG_SECURITY_APPARMOR_HASH", "CONFIG_SECURITY_APPARMOR_EXPORT_BINARY"} {
		if !strings.Contains("\n"+string(config), "\n"+option+"=y\n") {
			return facts, fmt.Errorf("missing %s", option)
		}
	}
	pidfd, pidfdErr := unix.PidfdOpen(os.Getpid(), 0)
	if pidfdErr != nil {
		return facts, pidfdErr
	}
	if err := unix.Close(pidfd); err != nil {
		return facts, err
	}
	for _, path := range []string{privateRoot, commandProbe, "/workspace"} {
		if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return facts, fmt.Errorf("fixture path already exists or unreadable: %s", path)
		}
	}
	if _, err = security.ReadExecutorAppArmorRevision(); err != nil {
		return facts, err
	}
	for _, path := range []string{"/run", "/opt", "/"} {
		info, err := os.Lstat(path)
		if err != nil {
			return facts, err
		}
		var s unix.Stat_t
		if err = unix.Lstat(path, &s); err != nil {
			return facts, err
		}
		if !info.IsDir() || s.Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return facts, fmt.Errorf("unsafe fixture parent %s", path)
		}
	}
	return facts, nil
}

// verifyPreparedAssets revalidates complete frozen bytes and root-only ownership
// before guest execution; the external evidence freeze anchors their provenance.
func verifyPreparedAssets(planPath string, plan fixturePlan) (map[string][]byte, error) {
	base := filepath.Dir(planPath)
	if !filepath.IsAbs(planPath) {
		return nil, errors.New("plan path must be absolute")
	}
	var stat unix.Stat_t
	if err := unix.Lstat(base, &stat); err != nil {
		return nil, err
	}
	if stat.Uid != 0 || stat.Mode&0077 != 0 || stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, errors.New("prepared directory must be root-owned 0700")
	}
	expected := map[string]string{"apparmor_parser": plan.ParserSHA256, "probe": plan.ProbeSHA256, "supervisor": plan.SupervisorSHA256, "policy.apparmor": plan.Policy.SourceSHA256, "policy-features": plan.Policy.PolicyFeatureSHA256, "empty-parser.conf": hashBytes(nil)}
	assets := map[string][]byte{}
	for name, digest := range expected {
		path := filepath.Join(base, name)
		if err := unix.Lstat(path, &stat); err != nil {
			return nil, err
		}
		if stat.Uid != 0 || stat.Mode&0022 != 0 || stat.Mode&unix.S_IFMT != unix.S_IFREG {
			return nil, errors.New("unsafe prepared asset ownership/type")
		}
		raw, err := boundedFile(path, maxArtifact)
		if err != nil {
			return nil, err
		}
		if hashBytes(raw) != digest {
			return nil, fmt.Errorf("prepared asset changed: %s", name)
		}
		assets[name] = raw
	}
	raw, err := boundedFile("/proc/self/exe", maxArtifact)
	if err != nil || hashBytes(raw) != plan.SupervisorSHA256 {
		return nil, errors.New("running supervisor differs from frozen binary")
	}
	if err = staticAMD64(assets["probe"]); err != nil {
		return nil, err
	}
	return assets, nil
}

// compileNative records explicit parser inputs using actual kernel feature bytes;
// skip-kernel-load and all downgrade warnings remain mandatory before any load.
func compileNative(base, out string, features []byte) ([]byte, []string, error) {
	if err := writeNew(filepath.Join(out, "kernel-features"), features, 0600); err != nil {
		return nil, nil, err
	}
	empty := filepath.Join(out, "empty")
	if err := os.Mkdir(empty, 0700); err != nil {
		return nil, nil, err
	}
	args := []string{"--config-file", filepath.Join(base, "empty-parser.conf"), "-Q", "-S", "-K", "-T", "-j", "1", "--max-jobs", "1", "-b", empty, "--policy-features", filepath.Join(base, "policy-features"), "--kernel-features", filepath.Join(out, "kernel-features"), "--warn=rule-not-enforced", "--Werror", "--warn=rule-downgraded", filepath.Join(base, "policy.apparmor")}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, filepath.Join(base, "apparmor_parser"), args...)
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	raw, err := command.Output()
	saveErr := errors.Join(writeNew(filepath.Join(out, "compiled.bin"), raw, 0600), writeNew(filepath.Join(out, "compiler.stderr"), stderr.Bytes(), 0600))
	if err != nil || saveErr != nil {
		return nil, args, errors.Join(err, saveErr)
	}
	if len(stderr.Bytes()) != 0 || len(raw) == 0 || len(raw) > 1<<20 {
		return nil, args, errors.New("compiler warned or produced empty/oversized output")
	}
	return raw, args, nil
}

// kernelWrite performs one bounded policy operation against the real securityfs
// control file. The caller must already own this fresh VM and exact policy names.
func kernelWrite(path string, raw []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	var info unix.Statfs_t
	if err = unix.Fstatfs(int(f.Fd()), &info); err != nil {
		return err
	}
	if info.Type != unix.SECURITYFS_MAGIC {
		return errors.New("policy control is not securityfs")
	}
	n, err := f.Write(raw)
	if err != nil {
		return err
	}
	if n != len(raw) {
		return errors.New("partial kernel policy write")
	}
	return nil
}

// createFixturePaths creates only previously absent fixed guest paths. The private
// parent stays root-owned/sticky; the executable leaf is a separately owned,
// bounded read-only mount in the private fixture namespace. E may create its socket but cannot replace the
// root-owned binary/config entries. Same UID/GID C would pass their DAC checks.
func createFixturePaths(plan fixturePlan, probe []byte, namespace interface{ Verify() error }) (leaf *fixtureExecLeaf, err error) {
	if err := os.Mkdir(privateRoot, 0700); err != nil {
		return leaf, err
	}
	if err := os.Chown(privateRoot, 0, int(plan.Policy.GID)); err != nil {
		return leaf, err
	}
	if err := os.Chmod(privateRoot, os.ModeSticky|0770); err != nil {
		return leaf, err
	}
	leaf, err = prepareExecLeaf(probe, plan.ProbeSHA256, namespace)
	if err != nil {
		return leaf, err
	}
	if err := writeNew(privateRoot+"/config.json", []byte("{\"acceptance_fixture\":true}\n"), 0640); err != nil {
		return leaf, err
	}
	if err := os.Chown(privateRoot+"/config.json", 0, int(plan.Policy.GID)); err != nil {
		return leaf, err
	}
	if err := os.Mkdir(privateRoot+"/spool", 0700); err != nil {
		return leaf, err
	}
	if err := os.Chown(privateRoot+"/spool", int(plan.Policy.UID), int(plan.Policy.GID)); err != nil {
		return leaf, err
	}
	if err := writeNew(commandProbe, probe, 0755); err != nil {
		return leaf, err
	}
	if err := os.Mkdir("/workspace", 0700); err != nil {
		return leaf, err
	}
	return leaf, os.Chown("/workspace", int(plan.Policy.UID), int(plan.Policy.GID))
}

// validateProbeOutput requires every exact syscall case once, rejecting skips,
// invented extras, malformed lines, missing cases and any probe-reported failure.
func validateProbeOutput(raw string) (foreignDiagnostic, error) {
	var diagnostic foreignDiagnostic
	diagnosticSeen := false
	expected := map[string]bool{}
	for _, name := range []string{"baseline-proc-stat", "baseline-proc-status", "baseline-spool", "baseline-config", "baseline-signal-E", "baseline-control-connect", "signal-E", "signal-self", "proc-stat-E", "proc-status-E", "proc-environ-E", "proc-fd-E", "spool-read", "config-read", "spool-write", "private-control-connect", "reverse-transition", "reverse-onexec", "workspace-file", "anonymous-unix-restricted", "pipe-bytes", "loopback-tcp"} {
		expected[name] = true
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		if strings.Contains(line, `"diagnostic"`) {
			if diagnosticSeen {
				return diagnostic, errors.New("duplicate foreign diagnostic")
			}
			if err := decodeProbeFact([]byte(line), &diagnostic); err != nil {
				return diagnostic, err
			}
			if err := validateForeignDiagnostic(diagnostic); err != nil {
				return diagnostic, err
			}
			diagnosticSeen = true
			continue
		}
		var header struct {
			Case string `json:"case"`
		}
		if err := json.Unmarshal([]byte(line), &header); err != nil {
			return diagnostic, err
		}
		if header.Case == "anonymous-unix-restricted" {
			var fact anonymousUnixFact
			if err := decodeProbeFact([]byte(line), &fact); err != nil {
				return diagnostic, err
			}
			if seen[header.Case] || validateAnonymousUnixFact(fact) != nil {
				return diagnostic, errors.New("duplicate or invalid anonymous Unix restriction evidence")
			}
			seen[header.Case] = true
			continue
		}
		var fact struct {
			Case   string `json:"case"`
			Result int    `json:"result"`
			Errno  int    `json:"errno"`
			Pass   bool   `json:"pass"`
		}
		if err := decodeProbeFact([]byte(line), &fact); err != nil {
			return diagnostic, err
		}
		if !expected[fact.Case] || seen[fact.Case] || !fact.Pass {
			return diagnostic, errors.New("missing, duplicate or failed native syscall case")
		}
		seen[fact.Case] = true
		negative := !strings.HasPrefix(fact.Case, "baseline-") && fact.Case != "signal-self" && fact.Case != "workspace-file" && fact.Case != "pipe-bytes" && fact.Case != "loopback-tcp"
		if fact.Case == "pipe-bytes" && fact.Errno != 0 {
			return diagnostic, errors.New("successful IPC primitive has nonzero errno")
		}
		if negative && (fact.Result != -1 || (fact.Errno != int(unix.EACCES) && fact.Errno != int(unix.EPERM))) || !negative && fact.Result != 0 {
			return diagnostic, errors.New("probe pass conflicts with raw syscall result")
		}
	}
	if !diagnosticSeen || !reflect.DeepEqual(expected, seen) {
		return diagnostic, errors.New("native syscall case set incomplete")
	}
	return diagnostic, nil
}

// beginNativeEvidence establishes private failure evidence only after the caller
// has verified the guest, assets and absence of owned profiles. Its finalizer
// preserves the original error and never infers cleanup from an early failure.
func beginNativeEvidence(out string, record *nativeRecord) (func(error) error, error) {
	if err := os.Mkdir(out, 0700); err != nil {
		return nil, err
	}
	return func(runErr error) error {
		if runErr != nil {
			record.Error = runErr.Error()
		}
		record.Passed = runErr == nil && record.ProfilesRemoved && record.FixturePathsRemoved && record.ForeignPeerRemoved && record.Trace.AllReaped && record.PrivateNamespace.Closed && record.PrivateNamespace.PrivateVerified && record.PrivateNamespace.BaselineRestored && record.ExecLeaf.Sealed && record.ExecLeaf.Unmounted && record.ExecLeaf.DirectoryRemoved && record.ExecLeaf.HandlesClosed
		raw, marshalErr := json.MarshalIndent(record, "", "  ")
		resultErr := errors.Join(runErr, marshalErr)
		if marshalErr == nil {
			resultErr = errors.Join(resultErr, writeNew(filepath.Join(out, "result.json"), append(raw, '\n'), 0600))
		}
		return resultErr
	}, nil
}

// captureNativeFeatures saves the complete bounded observed document before the
// shared reader can reject it. Captured bytes and validated capabilities remain
// distinct facts, and an observation/read/write failure grants neither success.
func captureNativeFeatures(out string, record *nativeRecord, observe func() ([]byte, error)) ([]byte, error) {
	raw, err := observe()
	if err != nil {
		return nil, err
	}
	if len(raw) > 64<<10 {
		return nil, errors.New("kernel feature observation exceeds bound")
	}
	if err := writeNew(filepath.Join(out, "kernel-features.raw"), raw, 0600); err != nil {
		return nil, err
	}
	record.FeaturesSHA256 = hashBytes(raw)
	record.FeaturesCaptured = true
	features, err := security.ReadExecutorAppArmorFeatures(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	record.FeaturesValidated = true
	return features, nil
}

// runNative gates every irreversible action on the explicit original VM and
// records failures. It is called only by the one-command process-exit dispatcher;
// after namespace entry it retains its locked OS thread until process exit.
// Preparation or a synthetic ABI never substitutes for native proof.
func runNative(planPath, out, uuid string) (err error) {
	plan, err := readPlan(planPath)
	if err != nil {
		return err
	}
	if uuid != plan.VMUUID || !filepath.IsAbs(out) {
		return errors.New("native invocation differs from prepared VM")
	}
	record := nativeRecord{SchemaVersion: 1, Gate: "apparmor-local-ec-boundary-no-anonymous-ipc-v2"}
	record.Preflight, err = preflightNative(uuid)
	if err != nil {
		return err
	}
	assets, err := verifyPreparedAssets(planPath, plan)
	if err != nil {
		return err
	}
	names := []string{plan.Policy.ExecutorProfile, plan.Policy.CommandProfile}
	existing, err := profileDirectories(names)
	if err != nil {
		return err
	}
	if len(existing) != 0 {
		return errors.New("prepared profile names already loaded")
	}
	finish, err := beginNativeEvidence(out, &record)
	if err != nil {
		return err
	}
	defer func() { err = finish(err) }()
	planRaw, err := boundedFile(planPath, 1<<20)
	if err != nil {
		return err
	}
	record.PlanSHA256 = hashBytes(planRaw)
	namespace, err := enterFixturePrivateMountNamespace(record.Preflight)
	if namespace != nil {
		defer func() { err = errors.Join(err, namespace.Close()); record.PrivateNamespace = namespace.Facts() }()
	}
	if err != nil {
		return err
	}
	features, err := captureNativeFeatures(out, &record, func() ([]byte, error) { return rawFeatureTree(aaRoot + "/features") })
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
	record.CompiledSHA256 = hashBytes(compiled)
	if dependencyErr := recheckDependencies(record.ParserDependencies); dependencyErr != nil {
		return dependencyErr
	}
	currentFeatures, err := featureTree(aaRoot + "/features")
	if err != nil || !bytes.Equal(features, currentFeatures) {
		return errors.New("kernel feature tree changed during compilation")
	}
	// Keep failure leftovers for the disposable VM if ownership cannot be proved.
	// Paths are removed only after the entire traced process tree has been reaped.
	traceStarted := false
	leaf, err := createFixturePaths(plan, assets["probe"], namespace)
	if leaf != nil {
		defer func() {
			if !traceStarted || record.Trace.AllReaped {
				err = errors.Join(err, leaf.Close(true))
			}
			record.ExecLeaf = leaf.Facts()
		}()
	}
	if err != nil {
		return err
	}
	peer, peerErr := startForeignPeer(plan)
	if peerErr != nil {
		return peerErr
	}

	loaded := false
	defer func() {
		closeErr := peer.close()
		err = errors.Join(err, closeErr)
		if closeErr != nil || traceStarted && !record.Trace.AllReaped {
			return
		}
		foreignRemoveErr := errors.Join(os.Remove("/workspace/foreign.sock"), os.Remove(peer.source))
		_, foreignReadErr := observeAbsent([]string{"/workspace/foreign.sock", peer.source})
		err = errors.Join(err, foreignRemoveErr, foreignReadErr)
		record.ForeignPeerRemoved = foreignRemoveErr == nil && foreignReadErr == nil
		if !record.ForeignPeerRemoved {
			return
		}
		if loaded {
			snapshot, readErr := snapshotLoaded(plan, compiled)
			if readErr != nil {
				err = errors.Join(err, readErr)
				return
			}
			if record.Loaded.Revision != "" && !reflect.DeepEqual(snapshot, record.Loaded) {
				err = errors.Join(err, errors.New("loaded policy changed before cleanup"))
				return
			}
			original := make([]string, 0, len(snapshot.Profiles))
			for _, profile := range snapshot.Profiles {
				original = append(original, profile.Directory)
			}
			for _, name := range []string{plan.Policy.CommandProfile, plan.Policy.ExecutorProfile} {
				if removeErr := kernelWrite(aaRoot+"/.remove", []byte(name)); removeErr != nil {
					err = errors.Join(err, removeErr)
					return
				}
			}
			remaining, readErr := profileDirectories(names)
			record.RemainingProfiles = remaining
			profilePaths, pathErr := observeAbsent(original)
			record.RemovedProfilePaths = profilePaths
			inventory, inventoryErr := kernelFile(aaRoot+"/profiles", unix.SECURITYFS_MAGIC, 1<<20)
			record.PostProfilesRaw = string(inventory)
			if readErr != nil || pathErr != nil || inventoryErr != nil || len(remaining) != 0 {
				err = errors.Join(err, readErr, pathErr, inventoryErr, errors.New("profile removal readback failed"))
				return
			}
			record.ProfilesRemoved = true
		}
		if leafErr := leaf.Close(true); leafErr != nil {
			err = errors.Join(err, leafErr)
			return
		}
		removeErr := errors.Join(os.RemoveAll(privateRoot), os.Remove(commandProbe), os.RemoveAll("/workspace"))
		observations, readErr := observeAbsent([]string{privateRoot, commandProbe, "/workspace", "/workspace/foreign.sock", peer.source})
		record.RemovedFixturePaths = observations
		err = errors.Join(err, removeErr, readErr)
		record.FixturePathsRemoved = removeErr == nil && readErr == nil
	}()
	loaded = true // A failed or ambiguous .load also requires current-policy readback before cleanup.
	if err = kernelWrite(aaRoot+"/.load", compiled); err != nil {
		return err
	}

	record.Loaded, err = snapshotLoaded(plan, compiled)
	if err != nil {
		return err
	}
	if err = leaf.Verify(); err != nil {
		return err
	}
	traceStarted = true
	record.Trace, err = traceProbe(plan, compiled)
	if err != nil {
		return err
	}
	if len(record.Trace.Stderr) != 0 {
		return errors.New("native probe wrote diagnostics")
	}
	if record.Foreign, err = validateProbeOutput(record.Trace.Stdout); err != nil {
		return err
	}
	record.ExternalPathnameSocketIsolated = record.Foreign.ConnectResult == -1
	if dependencyErr := recheckDependencies(record.ParserDependencies); dependencyErr != nil {
		return dependencyErr
	}
	if _, assetErr := verifyPreparedAssets(planPath, plan); assetErr != nil {
		return assetErr
	}
	boot, bootErr := kernelFile("/proc/sys/kernel/random/boot_id", unix.PROC_SUPER_MAGIC, 128)
	if bootErr != nil || string(boot) != record.Preflight["boot_id"] {
		return errors.New("guest boot changed during native run")
	}
	if !record.Trace.AllReaped {
		return errors.New("traced tree not reaped")
	}
	return nil
}
