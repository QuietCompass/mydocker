//go:build linux && amd64

package shim

import (
	"bytes"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
)

// anchorGateFixture injects a one-owner pipe-like object, including failures
// that accompany data and close, without touching the test process's stdin.
type anchorGateFixture struct {
	raw                 []byte
	readErr, errorClose error
	closes              int
}

// Read returns original bytes plus the requested terminal read result once.
func (gate *anchorGateFixture) Read(out []byte) (int, error) {
	if len(gate.raw) > 0 {
		n := copy(out, gate.raw)
		gate.raw = gate.raw[n:]
		if len(gate.raw) == 0 {
			return n, gate.readErr
		}
		return n, nil
	}
	if gate.readErr != nil {
		return 0, gate.readErr
	}
	return 0, io.EOF
}

// Close records consumption, preserving the injected error without any retry.
func (gate *anchorGateFixture) Close() error { gate.closes++; return gate.errorClose }

// TestAnchorStdinGateConsumesExactlyOnce covers the actual fd0 selector and
// exact-byte-plus-EOF protocol while preserving the public fd>=3 contract.
func TestAnchorStdinGateConsumesExactlyOnce(t *testing.T) {
	for _, scenario := range []string{"authorized", "parent EOF", "wrong byte", "extra byte", "read failure", "close failure"} {
		t.Run(scenario, func(t *testing.T) {
			gate := &anchorGateFixture{raw: []byte{LaunchReleaseByte}}
			switch scenario {
			case "parent EOF":
				gate.raw = nil
			case "wrong byte":
				gate.raw = []byte{0}
			case "extra byte":
				gate.raw = append(gate.raw, LaunchReleaseByte)
			case "read failure":
				gate.readErr = errors.New("read failed with prefix")
			case "close failure":
				gate.errorClose = errors.New("close failed")
			}
			calls := 0
			err := waitCommandAnchorRelease(func(fd int) io.ReadCloser {
				calls++
				if fd != 0 {
					t.Fatalf("private gate opened %d, want stdin", fd)
				}
				return gate
			})
			if (err == nil) != (scenario == "authorized") || calls != 1 || gate.closes != 1 {
				t.Fatalf("gate outcome %v, opens %d, closes %d", err, calls, gate.closes)
			}
		})
	}
	for _, fd := range []int{0, 1, 2} {
		if err := WaitLaunchRelease(fd); err == nil {
			t.Fatal("public inherited gate accepted stdio")
		}
	}
}

// anchorBootstrapFixture supplies independently explicit fixed E intent plus
// the unchanged resource config, without reading host namespaces or policies.
func anchorBootstrapFixture(t *testing.T) anchorBootstrapPayload {
	t.Helper()
	resource := workloadBootstrapFixture(t)
	filters, err := security.ResolveExecutorFilters(security.ExecutorECV2)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := security.ResolveExecutorAppArmor(resource.Config.WrapperEvidence, resource.Config.EffectiveSecurity.UID, resource.Config.EffectiveSecurity.GID)
	if err != nil {
		t.Fatal(err)
	}
	result := anchorBootstrapPayload{SchemaVersion: 1, ResourceBinding: resource, ExecutionProfile: AnchorExecutionProfile{Filters: filters, AppArmor: policy}}
	for index, kind := range []isolation.NamespaceType{isolation.NamespacePID, isolation.NamespaceMount, isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork} {
		result.Namespaces = append(result.Namespaces, anchorNamespace{Type: kind, Inode: uint64(index + 10)})
	}
	return result
}

// TestAnchorPayloadSeparatesResourceAndExecutionAuthority rejects mixed scopes,
// omitted canonical data and use of the old restricted config as E intent.
func TestAnchorPayloadSeparatesResourceAndExecutionAuthority(t *testing.T) {
	payload := anchorBootstrapFixture(t)
	raw, digest, err := encodeAnchorBootstrap(payload)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeAnchorBootstrap(raw, digest)
	if err != nil || !reflect.DeepEqual(decoded, payload) {
		t.Fatalf("roundtrip: %v", err)
	}
	for name, mutate := range map[string]func(*anchorBootstrapPayload){
		"missing E":         func(p *anchorBootstrapPayload) { p.ExecutionProfile = AnchorExecutionProfile{} },
		"wrong scope":       func(p *anchorBootstrapPayload) { p.ExecutionProfile.AppArmor.Scope = strings.Repeat("a", 64) },
		"wrong identity":    func(p *anchorBootstrapPayload) { p.ExecutionProfile.AppArmor.UID++ },
		"foreign cgroup":    func(p *anchorBootstrapPayload) { p.ResourceBinding.Cgroup += "-other" },
		"missing namespace": func(p *anchorBootstrapPayload) { p.Namespaces = p.Namespaces[:4] },
		"namespace zero":    func(p *anchorBootstrapPayload) { p.Namespaces[1].Inode = 0 },
		"new schema":        func(p *anchorBootstrapPayload) { p.SchemaVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed, err := decodeAnchorBootstrap(raw, digest)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&changed)
			if _, _, err := encodeAnchorBootstrap(changed); err == nil {
				t.Fatal("conflicting private input accepted")
			}
		})
	}
	for _, altered := range [][]byte{append(append([]byte(nil), raw...), ' '), bytes.Replace(raw, []byte(`,"ambient":0`), nil, 1), bytes.Replace(raw, []byte(`"schema_version":1`), []byte(`"Schema_Version":1`), 1), bytes.Replace(raw, []byte(`"schema_version":1`), []byte(`"schema_version":1,"schema_version":1`), 1)} {
		if bytes.Equal(altered, raw) {
			t.Fatal("negative payload mutation was a no-op")
		}
		if _, err := decodeAnchorBootstrap(altered, bytesDigest(altered)); err == nil {
			t.Fatal("noncanonical/omitted helper input accepted")
		}
	}
}

// TestAnchorSealedTransportPreservesSharedWorkloadContract uses only ordinary
// unprivileged memfd operations; no namespace, seccomp or child is created.
func TestAnchorSealedTransportPreservesSharedWorkloadContract(t *testing.T) {
	payload := anchorBootstrapFixture(t)
	raw, digest, err := encodeAnchorBootstrap(payload)
	if err != nil {
		t.Fatal(err)
	}
	file, err := createSealedBootstrapFile(raw)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("kernel lacks non-executable memfd seals: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	actual, err := readSealedBootstrapBytes(file, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAnchorBootstrap(actual, digest); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("x"), 0); !errors.Is(err, unix.EPERM) {
		t.Fatalf("sealed write: %v", err)
	}
	if _, err := readSealedBootstrapBytes(file, uint32(os.Geteuid()+1)); err == nil {
		t.Fatal("foreign owner accepted")
	}
	if _, err := readWorkloadBootstrapFile(file, digest, uint32(os.Geteuid())); err == nil {
		t.Fatal("private anchor payload accepted as public workload")
	}
}

// fakeAnchorBootstrap exposes only injected actions, preserving the existing fake
// transport while adding namespace and E-specific observations without syscalls.
type fakeAnchorBootstrap struct {
	*fakeWorkloadBootstrapSystem
	anchorPayload    anchorBootstrapPayload
	foreignNamespace bool
}

// ReadAnchorPayload records the explicit private schema read after gate release.
func (system *fakeAnchorBootstrap) ReadAnchorPayload(fd int, digest string) (anchorBootstrapPayload, error) {
	return system.anchorPayload, system.call("anchor_payload")
}

// Namespace supplies an independent mismatch path without opening host nsfs.
func (system *fakeAnchorBootstrap) Namespace(kind isolation.NamespaceType) (uint64, error) {
	err := system.call("namespace:" + string(kind))
	for _, item := range system.anchorPayload.Namespaces {
		if item.Type == kind {
			if system.foreignNamespace {
				return item.Inode + 1, err
			}
			return item.Inode, err
		}
	}
	return 0, errors.New("missing fake namespace")
}

// PrepareAnchorSession models SID/PGID/subreaper proof before E enforcement.
func (system *fakeAnchorBootstrap) PrepareAnchorSession() error { return system.call("session") }

// SetExecutorLabel records pending E selection without changing any host label.
func (system *fakeAnchorBootstrap) SetExecutorLabel(policy security.ExecutorAppArmorPolicy) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	return system.call("label")
}

// ApplyAnchor distinguishes explicit E from the old restricted Apply method.
func (system *fakeAnchorBootstrap) ApplyAnchor(credentials security.Policy, filters security.ExecutorFilterPolicy) error {
	if filters.Profile != security.ExecutorECV2 {
		return errors.New("wrong fake E family")
	}
	return system.call("apply_anchor")
}

// TestAnchorBootstrapNeverExecutesResourceArgv verifies the full ordering and
// each fail-closed boundary with deliberately different untrusted workload argv.
func TestAnchorBootstrapNeverExecutesResourceArgv(t *testing.T) {
	payload := anchorBootstrapFixture(t)
	_, digest, err := encodeAnchorBootstrap(payload)
	if err != nil {
		t.Fatal(err)
	}
	makeFake := func() *fakeAnchorBootstrap {
		return &fakeAnchorBootstrap{fakeWorkloadBootstrapSystem: newFakeWorkloadBootstrap(payload.ResourceBinding), anchorPayload: payload}
	}
	system := makeFake()
	if err := runCommandAnchorBootstrap(digest, system); err == nil || !strings.Contains(err.Error(), "unexpectedly returned") {
		t.Fatalf("returned exec: %v", err)
	}
	want := []string{"cloexec:3", "cloexec:4", "cloexec:5", "cloexec:6", "close:3", "release:6", "anchor_payload", "close:4", "cgroup", "namespace:pid", "namespace:mnt", "namespace:uts", "namespace:ipc", "namespace:net", "session", "chdir", "label", "apply_anchor", "exec"}
	if !reflect.DeepEqual(system.calls, want) {
		t.Fatalf("bootstrap order %v", system.calls)
	}
	if system.executable != commandAnchorExecutable || !reflect.DeepEqual(system.argv, []string{commandAnchorExecutable, "trusted-command-anchor", digest}) || !reflect.DeepEqual(system.environ, workloadBootstrapEnvironment()) {
		t.Fatal("resource user argv/environment reached anchor exec")
	}
	for _, phase := range want {
		t.Run(phase, func(t *testing.T) {
			system := makeFake()
			system.fail = phase
			if err := runCommandAnchorBootstrap(digest, system); !errors.Is(err, errFakeWorkloadBootstrap) {
				t.Fatalf("lost failure: %v", err)
			}
			last := system.calls[len(system.calls)-1]
			if last != phase && !(phase == "anchor_payload" && last == "close:4") {
				t.Fatalf("continued after %s: %v", phase, system.calls)
			}
		})
	}
	system = makeFake()
	system.foreignNamespace = true
	if err := runCommandAnchorBootstrap(digest, system); err == nil {
		t.Fatal("foreign namespace accepted")
	}
	for _, call := range system.calls {
		if call == "apply_anchor" || call == "exec" {
			t.Fatal("foreign namespace reached E")
		}
	}
}

// TestAnchorAdmissionTransfersWaitOnlyAfterDetach proves final-exec readback,
// detach and adopt order and retains adoption after ready failure without waits.
func TestAnchorAdmissionTransfersWaitOnlyAfterDetach(t *testing.T) {
	for _, failure := range []string{"", "verify_final", "detach", "adopt", "ready"} {
		t.Run(failure, func(t *testing.T) {
			steps := successfulWorkloadTraceScript()
			if failure == "verify_final" {
				steps = steps[:7]
				steps[6].err = errFakeWorkloadBootstrap
			}
			if failure == "detach" {
				steps[7].err = errFakeWorkloadBootstrap
			}
			tracer := &scriptedWorkloadTracer{t: t, steps: steps, deadline: time.Unix(1700000000, 0)}
			adopted, ready := false, false
			observation, err := admitCommandAnchor(tracer, tracer.release, func() error {
				tracer.assertDone()
				if failure == "adopt" {
					return errFakeWorkloadBootstrap
				}
				adopted = true
				return nil
			}, func() error {
				if !adopted {
					t.Fatal("ready before adoption")
				}
				ready = true
				if failure == "ready" {
					return errFakeWorkloadBootstrap
				}
				return nil
			}, tracer.deadline)
			tracer.assertDone()
			if !observation.executed || observation.reaped {
				t.Fatalf("lost real exec/wait facts: %+v", observation)
			}
			if (err != nil) != (failure != "") {
				t.Fatalf("admission error %v", err)
			}
			if adopted != (failure == "" || failure == "ready") || ready != adopted {
				t.Fatalf("wrong handoff adopted=%v ready=%v", adopted, ready)
			}
		})
	}
}

// TestAnchorKernelEvidenceRejectsOrdinaryFiles prevents file-shaped fakes from
// satisfying the native procfs/AAFS or namespace/cgroup original requirements.
func TestAnchorKernelEvidenceRejectsOrdinaryFiles(t *testing.T) {
	if _, err := anchorKernelFile(anchorAAPolicy+"/revision", anchorAAMagic, 64); err == nil {
		t.Fatal("notification revision reached the EOF reader")
	}
	file, err := os.CreateTemp(t.TempDir(), "ordinary")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("0\n"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := anchorKernelFile(file.Name(), anchorAAMagic, 64); err == nil {
		t.Fatal("ordinary file accepted as AAFS")
	}
	if original, _, err := openAnchorOriginal(file.Name(), int64(isolation.NamespaceFSMagic), false); err == nil {
		original.Close()
		t.Fatal("ordinary file accepted as namespace")
	}
	for _, raw := range []string{"0\n", "012\n", "0", "-1\n", "0\n0\n"} {
		_, err := parseAnchorRevision([]byte(raw))
		if (err == nil) != (raw == "0\n") {
			t.Fatalf("revision %q: %v", raw, err)
		}
	}
}
