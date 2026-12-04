//go:build linux && amd64

package shim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/security"
)

// workloadBootstrapFixture produces a real policy-bound config with matching
// immutable evidence and cgroup identity, without creating any cgroup or process.
func workloadBootstrapFixture(t *testing.T) WorkloadBootstrapPayload {
	t.Helper()
	config := securityConfigFixture(t)
	config.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1001}
	config.Process.Argv = []string{"/bin/echo", "one argument with spaces", ""}
	config.Process.Environment = []domain.EnvVar{{Name: "VALUE", Value: "a=b c"}}
	config.Process.WorkingDirectory = "/workspace"
	var err error
	config, err = BindRuntimeSecurity(config)
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	sandboxHash := sha256.Sum256([]byte(config.SandboxID))
	attemptHash := sha256.Sum256([]byte(config.AttemptID))
	return WorkloadBootstrapPayload{SchemaVersion: 1, Config: config,
		Cgroup: "/delegated/sandbox-" + hex.EncodeToString(sandboxHash[:]) + "/attempt-" + hex.EncodeToString(attemptHash[:])}
}

// TestWorkloadBootstrapCarriesCompleteViewConfig verifies the sealed bootstrap
// codec preserves v3 intent while rejecting rehashed raw omissions that would
// otherwise decode to the same false-valued mount policy; it executes no child.
func TestWorkloadBootstrapCarriesCompleteViewConfig(t *testing.T) {
	payload := workloadBootstrapFixture(t)
	var err error
	payload.Config, err = BindRuntimeRootfsView(payload.Config, &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}, "sha256:"+strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	payload.Config.WrapperEvidence, err = RuntimeConfigEvidence(payload.Config)
	if err != nil {
		t.Fatal(err)
	}
	encoded, digest, err := encodeWorkloadBootstrapPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeWorkloadBootstrapPayload(encoded, digest)
	if err != nil || !reflect.DeepEqual(decoded, payload) {
		t.Fatalf("v3 bootstrap round trip: %+v, %v", decoded, err)
	}
	for _, test := range []struct {
		name  string
		path  []string
		value json.RawMessage
	}{
		{"missing explicit false", []string{"config", "effective_rootfs_view", "mount_nodev"}, nil},
		{"null explicit false", []string{"config", "effective_rootfs_view", "mount_nodev"}, json.RawMessage("null")},
		{"config downgrade", []string{"config", "schema_version"}, json.RawMessage("2")},
		{"missing image identity", []string{"config", "rootfs_view_image_digest"}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := editRuntimePolicyField(t, encoded, test.path, test.value)
			hash := sha256.Sum256(changed)
			if _, err := decodeWorkloadBootstrapPayload(changed, hex.EncodeToString(hash[:])); err == nil {
				t.Fatal("incomplete or downgraded nested view config was accepted")
			}
		})
	}
}

// TestWorkloadBootstrapCodecBindsConfigAndRejectsAmbiguousJSON verifies every
// pure input check before any irreversible credential or execution operation.
func TestWorkloadBootstrapCodecBindsConfigAndRejectsAmbiguousJSON(t *testing.T) {
	payload := workloadBootstrapFixture(t)
	encoded, digest, err := encodeWorkloadBootstrapPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeWorkloadBootstrapPayload(encoded, digest)
	if err != nil || !reflect.DeepEqual(decoded, payload) {
		t.Fatalf("payload round trip = %#v, %v", decoded, err)
	}
	if _, err := decodeWorkloadBootstrapPayload(append(encoded, ' '), digest); err == nil {
		t.Fatal("byte replacement was accepted")
	}
	for _, changed := range []string{
		strings.Replace(string(encoded), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1),
		strings.Replace(string(encoded), `"schema_version":1`, `"Schema_Version":1`, 1),
		strings.Replace(string(encoded), `"no_new_privileges":true,`, "", 1),
		strings.Replace(string(encoded), `"ambient":0`, `"ambient":0,"unexpected":0`, 1),
		strings.Replace(string(encoded), `"ambient":0`, `"ambient":null`, 1),
		strings.Replace(string(encoded), `"ambient":0`, `"ambient":false`, 1),
		string(encoded) + `{}`,
	} {
		hash := sha256.Sum256([]byte(changed))
		if _, err := decodeWorkloadBootstrapPayload([]byte(changed), hex.EncodeToString(hash[:])); err == nil {
			t.Fatal("ambiguous or incomplete payload JSON was accepted")
		}
	}
	mutations := map[string]func(*WorkloadBootstrapPayload){
		"schema":          func(p *WorkloadBootstrapPayload) { p.SchemaVersion++ },
		"legacy":          func(p *WorkloadBootstrapPayload) { p.Config.SchemaVersion = 1 },
		"keeper":          func(p *WorkloadBootstrapPayload) { p.Config.Mode = ModeKeeper },
		"missing policy":  func(p *WorkloadBootstrapPayload) { p.Config.EffectiveSecurity = nil },
		"config bytes":    func(p *WorkloadBootstrapPayload) { p.Config.Process.Argv = []string{"/bin/other"} },
		"root cgroup":     func(p *WorkloadBootstrapPayload) { p.Cgroup = "/" },
		"relative cgroup": func(p *WorkloadBootstrapPayload) { p.Cgroup = "relative" },
		"unclean cgroup":  func(p *WorkloadBootstrapPayload) { p.Cgroup = "/delegated/../" + p.Cgroup },
		"foreign cgroup":  func(p *WorkloadBootstrapPayload) { p.Cgroup += "0" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := payload
			mutate(&changed)
			if _, _, err := encodeWorkloadBootstrapPayload(changed); err == nil {
				t.Fatal("invalid payload could be encoded")
			}
		})
	}
}

// TestWorkloadBootstrapMemfdSealsAreEffective uses only anonymous unprivileged
// memory files to prove content, length and executable-mode changes are refused.
func TestWorkloadBootstrapMemfdSealsAreEffective(t *testing.T) {
	payload := workloadBootstrapFixture(t)
	file, digest, err := createWorkloadBootstrapFile(payload)
	if err != nil {
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("kernel lacks non-executable memfd sealing: %v", err)
		}
		t.Fatal(err)
	}
	defer file.Close()
	actual, err := readWorkloadBootstrapFile(file, digest, uint32(os.Geteuid()))
	if err != nil || !reflect.DeepEqual(actual, payload) {
		t.Fatalf("sealed memfd readback = %#v, %v", actual, err)
	}
	if _, err := file.WriteAt([]byte("x"), 0); !errors.Is(err, unix.EPERM) {
		t.Fatalf("sealed write error = %v, want EPERM", err)
	}
	if err := file.Truncate(1); !errors.Is(err, unix.EPERM) {
		t.Fatalf("sealed shrink error = %v, want EPERM", err)
	}
	if err := file.Truncate(maxWorkloadBootstrapBytes); !errors.Is(err, unix.EPERM) {
		t.Fatalf("sealed grow error = %v, want EPERM", err)
	}
	if err := file.Chmod(0700); !errors.Is(err, unix.EPERM) {
		t.Fatalf("sealed executable mode change = %v, want EPERM", err)
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_FUTURE_WRITE); !errors.Is(err, unix.EPERM) {
		t.Fatalf("sealed seal-set change = %v, want EPERM", err)
	}
	if _, err := readWorkloadBootstrapFile(file, digest, uint32(os.Geteuid())+1); err == nil {
		t.Fatal("foreign owner was accepted")
	}
	if _, err := readWorkloadBootstrapFile(file, strings.Repeat("0", 64), uint32(os.Geteuid())); err == nil {
		t.Fatal("wrong byte digest was accepted")
	}
}

// TestWorkloadBootstrapRejectsIncompleteSealsAndFileShapes prevents an ordinary
// private file or partly sealed memfd from masquerading as immutable config.
func TestWorkloadBootstrapRejectsIncompleteSealsAndFileShapes(t *testing.T) {
	payload := workloadBootstrapFixture(t)
	encoded, digest, err := encodeWorkloadBootstrapPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, missing := range []int{unix.F_SEAL_WRITE, unix.F_SEAL_GROW, unix.F_SEAL_SHRINK, unix.F_SEAL_SEAL, unix.F_SEAL_EXEC} {
		t.Run(fmt.Sprintf("missing_seal_%d", missing), func(t *testing.T) {
			fd, err := unix.MemfdCreate("mydocker-test-incomplete", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
			if err != nil {
				t.Fatal(err)
			}
			file := os.NewFile(uintptr(fd), "incomplete-workload-config")
			defer file.Close()
			if err := file.Chmod(0600); err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write(encoded); err != nil {
				t.Fatal(err)
			}
			if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, workloadBootstrapSeals&^missing); err != nil {
				if errors.Is(err, unix.EINVAL) {
					t.Skipf("kernel lacks executable-mode seals: %v", err)
				}
				t.Fatal(err)
			}
			if _, err := readWorkloadBootstrapFile(file, digest, uint32(os.Geteuid())); err == nil {
				t.Fatal("missing immutable seal was accepted")
			}
		})
	}
	file, err := os.CreateTemp(t.TempDir(), "regular-config-")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.Write(encoded); err != nil {
		t.Fatal(err)
	}
	if _, err := readWorkloadBootstrapFile(file, digest, uint32(os.Geteuid())); err == nil {
		t.Fatal("ordinary regular file was accepted as a sealed anonymous payload")
	}
}

// fakeWorkloadBootstrapSystem records protocol order and models failures without
// closing inherited host descriptors, changing credentials, chdir or exec.
type fakeWorkloadBootstrapSystem struct {
	payload       WorkloadBootstrapPayload
	ids           [4]int
	environment   []string
	actualCgroup  string
	calls         []string
	fail          string
	failures      []WorkloadBootstrapFailure
	executable    string
	argv, environ []string
}

var errFakeWorkloadBootstrap = errors.New("injected workload bootstrap failure")

// call records attempted actions and fails before their simulated side effects.
func (system *fakeWorkloadBootstrapSystem) call(name string) error {
	system.calls = append(system.calls, name)
	if system.fail == name {
		return errFakeWorkloadBootstrap
	}
	return nil
}

// Identity supplies root leader facts without observing or changing the host.
func (system *fakeWorkloadBootstrapSystem) Identity() (int, int, int, int) {
	return system.ids[0], system.ids[1], system.ids[2], system.ids[3]
}

// Environment returns a copy so helper validation cannot change the fixture.
func (system *fakeWorkloadBootstrapSystem) Environment() []string {
	return append([]string(nil), system.environment...)
}

// CloseOnExec records descriptor protection without changing actual FD flags.
func (system *fakeWorkloadBootstrapSystem) CloseOnExec(fd int) error {
	return system.call(fmt.Sprintf("cloexec:%d", fd))
}

// Close records consumed authority without closing any host descriptor.
func (system *fakeWorkloadBootstrapSystem) Close(fd int) error {
	return system.call(fmt.Sprintf("close:%d", fd))
}

// WaitRelease models the established exact-byte-plus-EOF release contract.
func (system *fakeWorkloadBootstrapSystem) WaitRelease(fd int) error {
	return system.call(fmt.Sprintf("release:%d", fd))
}

// ReadPayload returns immutable fixture input only after the simulated release.
func (system *fakeWorkloadBootstrapSystem) ReadPayload(fd int, _ string) (WorkloadBootstrapPayload, error) {
	return system.payload, system.call(fmt.Sprintf("payload:%d", fd))
}

// Cgroup returns independently configured readback rather than the payload value.
func (system *fakeWorkloadBootstrapSystem) Cgroup(int) (string, error) {
	return system.actualCgroup, system.call("cgroup")
}

// Apply verifies the supplied policy without invoking any real security syscall.
func (system *fakeWorkloadBootstrapSystem) Apply(policy security.Policy) error {
	if err := system.call("apply"); err != nil {
		return err
	}
	return policy.ValidateFor(*system.payload.Config.Process.Security)
}

// Chdir models the structured directory step without changing test process cwd.
func (system *fakeWorkloadBootstrapSystem) Chdir(string) error { return system.call("chdir") }

// Exec records structured arguments; returning nil is deliberately invalid so
// the helper's impossible-success-return branch is tested without executing code.
func (system *fakeWorkloadBootstrapSystem) Exec(executable string, argv, environment []string) error {
	system.executable, system.argv, system.environ = executable, argv, environment
	return system.call("exec")
}

// WriteFailure records bounded structured failure evidence, never a success message.
func (system *fakeWorkloadBootstrapSystem) WriteFailure(failure WorkloadBootstrapFailure) error {
	system.failures = append(system.failures, failure)
	return failure.Validate()
}

// newFakeWorkloadBootstrap creates an independently observable valid helper context.
func newFakeWorkloadBootstrap(payload WorkloadBootstrapPayload) *fakeWorkloadBootstrapSystem {
	return &fakeWorkloadBootstrapSystem{payload: payload, ids: [4]int{77, 77, 0, 0},
		environment: workloadBootstrapEnvironment(), actualCgroup: payload.Cgroup}
}

// TestWorkloadBootstrapOrdersGateConfigClosePolicyAndExec checks that neither
// untrusted bytes nor irreversible actions precede release, and no config FD survives Apply.
func TestWorkloadBootstrapOrdersGateConfigClosePolicyAndExec(t *testing.T) {
	payload := workloadBootstrapFixture(t)
	_, digest, err := encodeWorkloadBootstrapPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	system := newFakeWorkloadBootstrap(payload)
	if err := runWorkloadBootstrap(digest, system); err == nil || !strings.Contains(err.Error(), "unexpectedly returned") {
		t.Fatalf("simulated returning exec = %v", err)
	}
	want := []string{"cloexec:3", "cloexec:4", "cloexec:5", "cloexec:6", "close:3", "release:6", "payload:4", "close:4", "cgroup", "apply", "chdir", "exec"}
	if !reflect.DeepEqual(system.calls, want) {
		t.Fatalf("bootstrap order = %v, want %v", system.calls, want)
	}
	if system.executable != payload.Config.Process.Argv[0] || !reflect.DeepEqual(system.argv, payload.Config.Process.Argv) ||
		!reflect.DeepEqual(system.environ, []string{"VALUE=a=b c"}) {
		t.Fatalf("structured workload input changed: %s %#v %#v", system.executable, system.argv, system.environ)
	}
	for _, fail := range want {
		t.Run(fail, func(t *testing.T) {
			system := newFakeWorkloadBootstrap(payload)
			system.fail = fail
			if err := runWorkloadBootstrap(digest, system); !errors.Is(err, errFakeWorkloadBootstrap) {
				t.Fatalf("failure %s lost its error: %v", fail, err)
			}
			last := system.calls[len(system.calls)-1]
			if last != fail && !(fail == "payload:4" && last == "close:4") {
				t.Fatalf("failure %s continued to %s", fail, last)
			}
			if len(system.failures) != 1 || system.failures[0].PayloadSHA256 != digest {
				t.Fatal("missing or unbound failure-only evidence")
			}
		})
	}
}

// TestWorkloadBootstrapRejectsForeignContextBeforeApply verifies leader/root,
// environment, cgroup and effective-policy drift never reach enforcement or exec.
func TestWorkloadBootstrapRejectsForeignContextBeforeApply(t *testing.T) {
	payload := workloadBootstrapFixture(t)
	_, digest, _ := encodeWorkloadBootstrapPayload(payload)
	for _, mutation := range []string{"pid1", "nonleader", "real uid", "effective uid", "environment", "cgroup", "config"} {
		t.Run(mutation, func(t *testing.T) {
			system := newFakeWorkloadBootstrap(payload)
			switch mutation {
			case "pid1":
				system.ids[0], system.ids[1] = 1, 1
			case "nonleader":
				system.ids[1]++
			case "real uid":
				system.ids[2]++
			case "effective uid":
				system.ids[3]++
			case "environment":
				system.environment = append(system.environment, "LD_PRELOAD=/host/unknown.so")
			case "cgroup":
				system.actualCgroup += "-foreign"
			case "config":
				system.payload.Config.WrapperEvidence = strings.Repeat("a", 64)
			}
			if err := runWorkloadBootstrap(digest, system); err == nil {
				t.Fatal("foreign bootstrap context was accepted")
			}
			for _, call := range system.calls {
				if call == "apply" || call == "exec" {
					t.Fatalf("foreign context reached %s", call)
				}
			}
		})
	}
}

// TestWorkloadBootstrapFailureIsBoundedAndCannotSignalSuccess validates the
// failure-only JSON size even for control characters, invalid UTF-8 and long text.
func TestWorkloadBootstrapFailureIsBoundedAndCannotSignalSuccess(t *testing.T) {
	for _, message := range []string{"failure", strings.Repeat("界", 1000), strings.Repeat("\x01", 2000), "\xff\x00bad", " "} {
		failure := workloadBootstrapFailure(strings.Repeat("a", 64), errors.New(message))
		if err := failure.Validate(); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(failure)
		if err != nil || len(encoded)+1 > maxWorkloadBootstrapFailureBytes {
			t.Fatalf("failure record is not bounded: %d bytes, %v", len(encoded), err)
		}
		if strings.Contains(string(encoded), `"success"`) {
			t.Fatal("failure-only record contains success evidence")
		}
	}
}
