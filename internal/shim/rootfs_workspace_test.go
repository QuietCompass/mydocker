package shim

import (
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/isolation"
)

// testWorkspaceRootfsRequest binds real configuration helpers to a synthetic
// namespace and source without invoking any privileged primitive.
func testWorkspaceRootfsRequest(t *testing.T, view bool) (RuntimeConfig, RootfsRequest) {
	t.Helper()
	config := workspaceRuntimeConfig(t, view)
	r := testRootfsRequest()
	r.SchemaVersion = WorkspaceRootfsRequestVersion
	r.Workspace = config.Workspace.Clone()
	r.WorkspaceBindingSHA256 = config.WorkspaceBindingSHA256
	r.RootfsView = config.EffectiveRootfsView
	r.RootfsViewSHA256 = config.RootfsViewSHA256
	r.BundleEvidenceSHA256 = strings.Repeat("b", 64)
	var err error
	r.ConfigurationSHA256, err = RootfsConfigurationDigestWithWorkspace(r.DNS, r.RootfsView, r.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	return config, r.Clone()
}

// testWorkspaceRootfsActual supplies independently shaped post-pivot evidence
// whose root MountID differs from legacy source handles.
func testWorkspaceRootfsActual(r RootfsRequest) isolation.WorkspaceRootfsEvidence {
	root := isolation.RootfsViewObjectIdentity{MountID: 30, DeviceMinor: 30, Inode: 1, Mode: 0040755, FilesystemMagic: 0x794c7630}
	target := root
	target.Inode = 42
	return isolation.WorkspaceRootfsEvidence{SchemaVersion: 1, BindingSHA256: r.WorkspaceBindingSHA256, BootID: "boot-test", MountNamespaceDevice: 2, MountNamespaceInode: r.MountNamespaceInode, Root: root, Target: target, RootMount: isolation.RootfsViewMountIdentity{MountID: 30, ParentMountID: 1, DeviceMinor: 30, Root: "/", Target: "/", Filesystem: "overlay", Source: "overlay", MountOptions: []string{"nodev", "nosuid", "relatime", "rw"}, SuperOptions: []string{"lowerdir=/lower", "rw", "upperdir=/upper", "workdir=/work"}}, MountInfoSHA256: strings.Repeat("c", 64), TargetPath: "/workspace", TargetUnmounted: true}
}

// workspaceRecordingPreparer models a single typed effect and optional failure
// without namespace, process or filesystem side effects.
type workspaceRecordingPreparer struct {
	*fakeRootfsPreparer
	mu     sync.Mutex
	calls  int
	actual isolation.WorkspaceRootfsEvidence
	view   *isolation.RootfsViewEvidence
	err    error
}

// PrepareWorkspaceRootfs records one typed request and returns controlled actual evidence.
func (p *workspaceRecordingPreparer) PrepareWorkspaceRootfs(RootfsRequest) (isolation.WorkspaceRootfsEvidence, *isolation.RootfsViewEvidence, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	return p.actual, p.view, p.err
}

// newWorkspaceWrapper creates a closed-gate wrapper matching the immutable v4 config.
func newWorkspaceWrapper(t *testing.T, c RuntimeConfig, p RootfsPreparer) *Wrapper {
	t.Helper()
	w, err := NewInit(c.InitSpec(), InitDependencies{Runner: &fakeRunner{child: newFakeChild()}, Stdout: io.Discard, Stderr: io.Discard, Terminal: &memoryTerminalStore{}, Clock: fixedClock{now: testTime()}, Rootfs: p})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// TestWorkspaceRootfsACKReplayAndClone proves one-shot typed effects, exact
// command replay and detached inventory through direct and Inspect return paths.
func TestWorkspaceRootfsACKReplayAndClone(t *testing.T) {
	for _, view := range []bool{false, true} {
		c, r := testWorkspaceRootfsRequest(t, view)
		p := &workspaceRecordingPreparer{fakeRootfsPreparer: &fakeRootfsPreparer{}, actual: testWorkspaceRootfsActual(r)}
		if view {
			v := testRootfsViewEvidence(r)
			p.view = &v
		}
		w := newWorkspaceWrapper(t, c, p)
		ack, err := w.PrepareRootfs(r)
		if err != nil {
			t.Fatal(err)
		}
		want := ack.Clone()
		ack.Workspace.RootMount.MountOptions[0] = "foreign"
		p.actual.RootMount.SuperOptions[0] = "foreign"
		replay, err := w.PrepareRootfs(r)
		if err != nil || !reflect.DeepEqual(replay, want) || p.calls != 1 || p.count() != 0 {
			t.Fatalf("typed replay %+v %v calls=%d", replay, err, p.calls)
		}
		observed, err := w.Inspect()
		if err != nil || !reflect.DeepEqual(observed.Rootfs, &want) {
			t.Fatalf("retained ACK %+v %v", observed, err)
		}
		observed.Rootfs.Workspace.Target.Inode++
		again, _ := w.Inspect()
		if !reflect.DeepEqual(again.Rootfs, &want) {
			t.Fatal("Inspect aliases actual inventory")
		}
		changed := r.Clone()
		changed.BundleEvidenceSHA256 = strings.Repeat("d", 64)
		if _, err := w.PrepareRootfs(changed); !IsCode(err, CodeDuplicateRequest) {
			t.Fatal("changed bundle replay accepted")
		}
		raw, _ := json.Marshal(want)
		var decoded RootfsPreparation
		if err := json.Unmarshal(raw, &decoded); err != nil || !reflect.DeepEqual(decoded, want) {
			t.Fatalf("ACK strict roundtrip %v", err)
		}
	}
}

// TestWorkspaceRootfsRequestAndACKStrictVersions keeps historical bytes while
// refusing new null vocabulary and incomplete or substituted actual facts.
func TestWorkspaceRootfsRequestAndACKStrictVersions(t *testing.T) {
	_, r := testWorkspaceRootfsRequest(t, true)
	actual := testWorkspaceRootfsActual(r)
	v := testRootfsViewEvidence(r)
	ack, err := newWorkspaceRootfsPreparation(r, actual, &v, testTime())
	if err != nil {
		t.Fatal(err)
	}
	for _, legacy := range []RootfsRequest{testRootfsRequest(), testRootfsViewRequest(t)} {
		old, _ := json.Marshal(legacy)
		nilDigest, _ := RootfsConfigurationDigestWithWorkspace(legacy.DNS, legacy.RootfsView, nil)
		oldDigest, _ := RootfsConfigurationDigest(legacy.DNS, legacy.RootfsView)
		if nilDigest != oldDigest {
			t.Fatal("nil digest changed")
		}
		for _, field := range []string{"workspace", "workspace_binding_sha256"} {
			var got RootfsRequest
			if err := json.Unmarshal(changeRootfsViewJSON(t, old, []string{field}, json.RawMessage("null")), &got); err == nil {
				t.Fatal("old request accepted workspace null")
			}
		}
	}
	payload, _ := json.Marshal(r)
	for _, path := range [][]string{{"workspace"}, {"workspace_binding_sha256"}, {"bundle_evidence_sha256"}, {"workspace", "source", "data", "generation"}} {
		for _, value := range []json.RawMessage{nil, json.RawMessage("null")} {
			var got RootfsRequest
			if err := json.Unmarshal(changeRootfsViewJSON(t, payload, path, value), &got); err == nil {
				t.Fatalf("incomplete Workspace request accepted: %v", path)
			}
		}
	}
	raw, _ := json.Marshal(ack)
	for _, path := range [][]string{{"workspace"}, {"workspace", "target_unmounted"}, {"workspace", "root", "uid"}, {"workspace", "target", "mount_id"}} {
		for _, value := range []json.RawMessage{nil, json.RawMessage("null")} {
			var got RootfsPreparation
			if err := json.Unmarshal(changeRootfsViewJSON(t, raw, path, value), &got); err == nil {
				t.Fatalf("incomplete ACK accepted: %v", path)
			}
		}
	}
	for _, change := range []func(*RootfsPreparation){func(a *RootfsPreparation) { a.Workspace.BindingSHA256 = strings.Repeat("d", 64) }, func(a *RootfsPreparation) { a.Workspace.MountNamespaceInode++ }, func(a *RootfsPreparation) { a.Workspace.Target.MountID++ }, func(a *RootfsPreparation) { a.RootfsView = nil }} {
		a := ack.Clone()
		change(&a)
		a.EvidenceSHA256, _ = a.effectDigest()
		if err := a.ValidateFor(r); err == nil {
			t.Fatal("resigned substituted ACK accepted")
		}
	}
	for _, bad := range []string{strings.Replace(string(raw), `"uid":0`, `"UID":0`, 1), strings.Replace(string(raw), `"uid":0`, `"uid":0,"uid":0`, 1), string(raw) + `{}`} {
		var got RootfsPreparation
		if err := json.Unmarshal([]byte(bad), &got); err == nil {
			t.Fatal("ambiguous ACK accepted")
		}
	}
}

// TestWorkspaceRootfsFailureAndIdentityCannotOpenGate prevents typed failure,
// unsupported fallback and wrong gated owner from yielding usable preparation.
func TestWorkspaceRootfsFailureAndIdentityCannotOpenGate(t *testing.T) {
	for _, scenario := range []string{"failed effect", "foreign root", "unsupported", "wrong owner"} {
		t.Run(scenario, func(t *testing.T) {
			c, r := testWorkspaceRootfsRequest(t, false)
			p := &workspaceRecordingPreparer{fakeRootfsPreparer: &fakeRootfsPreparer{}, actual: testWorkspaceRootfsActual(r)}
			var use RootfsPreparer = p
			switch scenario {
			case "failed effect":
				p.err = errors.New("injected readback failure")
			case "foreign root":
				p.actual.MountNamespaceInode++
			case "unsupported":
				use = p.fakeRootfsPreparer
			case "wrong owner":
				r.Workspace.SandboxID = "other"
				r.WorkspaceBindingSHA256, _ = r.Workspace.EvidenceDigest()
				r.ConfigurationSHA256, _ = RootfsConfigurationDigestWithWorkspace(r.DNS, nil, r.Workspace)
			}
			w := newWorkspaceWrapper(t, c, use)
			for i := 0; i < 2; i++ {
				ack, err := w.PrepareRootfs(r)
				if err == nil || !reflect.DeepEqual(ack, RootfsPreparation{}) {
					t.Fatalf("failed preparation ACK %+v %v", ack, err)
				}
			}
			if p.count() != 0 || p.calls > 1 {
				t.Fatal("legacy fallback or repeated effect")
			}
			if _, err := w.Release(); err == nil {
				t.Fatal("failed Workspace opened start gate")
			}
		})
	}
}
