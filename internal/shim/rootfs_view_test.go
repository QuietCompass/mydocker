package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
)

// testRootfsViewRequest constructs explicit fixed-view intent without creating
// namespaces or mounts; both effective plan and owning bundle are digest-bound.
func testRootfsViewRequest(t *testing.T) RootfsRequest {
	t.Helper()
	request := testRootfsRequest()
	plan, err := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	if err != nil {
		t.Fatal(err)
	}
	request.SchemaVersion = RootfsViewRequestVersion
	request.RootfsView = &plan
	request.RootfsViewSHA256, err = plan.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	request.BundleEvidenceSHA256 = strings.Repeat("b", 64)
	request.ConfigurationSHA256, err = RootfsConfigurationDigest(request.DNS, &plan)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// testRootfsViewEvidence supplies internally consistent descriptor and
// mountinfo observations from one synthetic private devpts instance.
func testRootfsViewEvidence(request RootfsRequest) isolation.RootfsViewEvidence {
	return isolation.RootfsViewEvidence{
		SchemaVersion: 1, PlanSHA256: request.RootfsViewSHA256, MountNamespaceInode: request.MountNamespaceInode,
		Dev:    isolation.RootfsViewObjectIdentity{MountID: 20, DeviceMinor: 20, Inode: 1, Mode: 0040755, FilesystemMagic: 0x01021994},
		Devpts: isolation.RootfsViewObjectIdentity{MountID: 21, DeviceMinor: 21, Inode: 1, Mode: 0040755, FilesystemMagic: 0x1cd1},
		PTMX:   isolation.RootfsViewObjectIdentity{MountID: 21, DeviceMinor: 21, Inode: 2, Mode: 0020666, RDeviceMajor: 5, RDeviceMinor: 2, FilesystemMagic: 0x1cd1},
		Mount: isolation.RootfsViewMountIdentity{MountID: 21, ParentMountID: 20, DeviceMinor: 21, Root: "/", Target: "/dev/pts", Filesystem: "devpts", Source: "devpts",
			MountOptions: []string{"noexec", "nosuid", "relatime", "rw"}, SuperOptions: []string{"max=32", "mode=600", "ptmxmode=666", "rw"}},
		PTMXLinkTarget: "pts/ptmx",
	}
}

// marshalRootfsViewFixture encodes deliberate protocol input while keeping
// fixture construction errors distinct from expected decoder rejection.
func marshalRootfsViewFixture(t *testing.T, value any) []byte {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// changeRootfsViewJSON changes one nested raw field; nil removes it, allowing
// tests to distinguish omitted or null zeros from complete typed observations.
func changeRootfsViewJSON(t *testing.T, payload []byte, path []string, replacement json.RawMessage) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	if len(path) > 1 {
		fields[path[0]] = changeRootfsViewJSON(t, fields[path[0]], path[1:], replacement)
	} else if replacement == nil {
		delete(fields, path[0])
	} else {
		fields[path[0]] = replacement
	}
	return marshalRootfsViewFixture(t, fields)
}

// TestRootfsViewDigestPreservesLegacyAndBindsPlan ensures historical DNS-only
// input retains its exact bytes while new view intent changes the fingerprint.
func TestRootfsViewDigestPreservesLegacyAndBindsPlan(t *testing.T) {
	request := testRootfsViewRequest(t)
	for _, dns := range [][]string{nil, {}, {"1.1.1.1", "2001:4860:4860::8888"}} {
		legacy, err := RootfsConfigurationDigest(dns, nil)
		if err != nil {
			t.Fatal(err)
		}
		want, err := ownership.EvidenceDigest(struct {
			DNS []string `json:"dns"`
		}{DNS: append([]string(nil), dns...)})
		if err != nil || legacy != want {
			t.Fatalf("legacy digest changed: %s != %s: %v", legacy, want, err)
		}
		withView, err := RootfsConfigurationDigest(dns, request.RootfsView)
		if err != nil || withView == legacy {
			t.Fatalf("view intent was not separately bound: %s: %v", withView, err)
		}
	}
	changed := request.RootfsView.Clone()
	changed.PTYLimit++
	if _, err := RootfsConfigurationDigest(request.DNS, &changed); err == nil {
		t.Fatal("mutable view policy received a configuration fingerprint")
	}
	clone := request.Clone()
	clone.DNS[0] = "9.9.9.9"
	clone.RootfsView.PTYLimit++
	if request.DNS[0] != "1.1.1.1" || request.RootfsView.PTYLimit != 32 {
		t.Fatal("request clone aliases retained DNS or view intent")
	}
}

// TestRootfsViewRequestRejectsRawVersionAndPresenceDrift verifies historical
// payloads cannot acquire new fields and v2 requires complete fixed intent.
func TestRootfsViewRequestRejectsRawVersionAndPresenceDrift(t *testing.T) {
	legacy := marshalRootfsViewFixture(t, testRootfsRequest())
	for _, field := range []string{"schema_version", "rootfs_view", "rootfs_view_sha256", "bundle_evidence_sha256"} {
		for _, raw := range []string{"null", "0", `{}`, `""`} {
			t.Run("legacy/"+field+"/"+raw, func(t *testing.T) {
				payload := changeRootfsViewJSON(t, legacy, []string{field}, json.RawMessage(raw))
				var decoded RootfsRequest
				if err := json.Unmarshal(payload, &decoded); err == nil {
					t.Fatal("legacy request accepted new protocol vocabulary")
				}
			})
		}
	}
	request := testRootfsViewRequest(t)
	payload := marshalRootfsViewFixture(t, request)
	var roundTrip RootfsRequest
	if err := json.Unmarshal(payload, &roundTrip); err != nil || !reflect.DeepEqual(roundTrip, request) {
		t.Fatalf("complete v2 request roundtrip failed: %+v, %v", roundTrip, err)
	}
	paths := [][]string{{"schema_version"}, {"rootfs_view"}, {"rootfs_view_sha256"}, {"bundle_evidence_sha256"},
		{"rootfs_view", "mount_nodev"}, {"rootfs_view", "mount_relatime"}, {"rootfs_view", "pty_limit"}}
	for _, path := range paths {
		for _, replacement := range []json.RawMessage{nil, json.RawMessage("null")} {
			t.Run(strings.Join(path, "/")+"/"+string(replacement), func(t *testing.T) {
				var decoded RootfsRequest
				if err := json.Unmarshal(changeRootfsViewJSON(t, payload, path, replacement), &decoded); err == nil {
					t.Fatal("incomplete v2 request decoded")
				}
			})
		}
	}
	for name, raw := range map[string][]byte{
		"unknown":   changeRootfsViewJSON(t, payload, []string{"foreign"}, json.RawMessage("true")),
		"duplicate": bytes.Replace(payload, []byte(`"schema_version":2`), []byte(`"schema_version":2,"schema_version":2`), 1),
		"case":      bytes.Replace(payload, []byte(`"rootfs_view"`), []byte(`"Rootfs_View"`), 1),
		"trailing":  append(append([]byte(nil), payload...), []byte("{}")...),
	} {
		t.Run(name, func(t *testing.T) {
			var decoded RootfsRequest
			if err := json.Unmarshal(raw, &decoded); err == nil {
				t.Fatal("ambiguous v2 request decoded")
			}
		})
	}
}

// TestRootfsViewACKBindsExactNamespaceAndBundle verifies that even a freshly
// recomputed effect digest cannot move valid view observations to another owner.
func TestRootfsViewACKBindsExactNamespaceAndBundle(t *testing.T) {
	request := testRootfsViewRequest(t)
	evidence := testRootfsViewEvidence(request)
	ack, err := newRootfsViewPreparation(request, evidence, testTime())
	if err != nil {
		t.Fatal(err)
	}
	if err := ack.ValidateFor(request); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*RootfsRequest){
		"mount namespace": func(r *RootfsRequest) { r.MountNamespaceInode++ },
		"pid namespace":   func(r *RootfsRequest) { r.PIDNamespaceInode++ },
		"bundle":          func(r *RootfsRequest) { r.BundleEvidenceSHA256 = strings.Repeat("c", 64) },
		"source":          func(r *RootfsRequest) { r.SourceID = "another-owned-source" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := request.Clone()
			change(&changed)
			if err := ack.ValidateFor(changed); err == nil {
				t.Fatal("ACK validated for different request identity")
			}
		})
	}
	otherNamespace := evidence.Clone()
	otherNamespace.MountNamespaceInode++
	if _, err := newRootfsViewPreparation(request, otherNamespace, testTime()); err == nil {
		t.Fatal("constructor stamped foreign namespace observations")
	}
	changed := ack.Clone()
	changed.RootfsView.Mount.SuperOptions[0] = "max=33"
	if err := changed.Validate(); err == nil {
		t.Fatal("mutated view effect retained a valid ACK")
	}
	if ack.RootfsView.Mount.SuperOptions[0] != "max=32" {
		t.Fatal("ACK clone aliases retained effects")
	}
}

// TestRootfsViewACKRequiresCompleteRawObservation preserves historical ACK
// vocabulary and rejects missing zero identity fields before typed decoding.
func TestRootfsViewACKRequiresCompleteRawObservation(t *testing.T) {
	legacy, err := newRootfsPreparation(testRootfsRequest(), testTime())
	if err != nil {
		t.Fatal(err)
	}
	legacyJSON := marshalRootfsViewFixture(t, legacy)
	for _, field := range []string{"schema_version", "rootfs_view"} {
		var decoded RootfsPreparation
		if err := json.Unmarshal(changeRootfsViewJSON(t, legacyJSON, []string{field}, json.RawMessage("null")), &decoded); err == nil {
			t.Fatalf("historical ACK accepted %s=null", field)
		}
	}
	request := testRootfsViewRequest(t)
	ack, err := newRootfsViewPreparation(request, testRootfsViewEvidence(request), testTime())
	if err != nil {
		t.Fatal(err)
	}
	payload := marshalRootfsViewFixture(t, ack)
	var decoded RootfsPreparation
	if err := json.Unmarshal(payload, &decoded); err != nil || !reflect.DeepEqual(decoded, ack) {
		t.Fatalf("complete ACK failed roundtrip: %+v, %v", decoded, err)
	}
	for _, path := range [][]string{{"schema_version"}, {"rootfs_view"}, {"rootfs_view", "dev", "uid"},
		{"rootfs_view", "dev", "gid"}, {"rootfs_view", "devpts", "device_major"}, {"rootfs_view", "ptmx", "rdevice_major"},
		{"rootfs_view", "mount", "parent_mount_id"}, {"rootfs_view", "mount", "mount_options"}} {
		for _, replacement := range []json.RawMessage{nil, json.RawMessage("null")} {
			var decoded RootfsPreparation
			if err := json.Unmarshal(changeRootfsViewJSON(t, payload, path, replacement), &decoded); err == nil {
				t.Fatalf("incomplete effect %v=%s was accepted", path, replacement)
			}
		}
	}
	for _, raw := range [][]byte{
		bytes.Replace(payload, []byte(`"uid":0`), []byte(`"uid":0,"uid":0`), 1),
		bytes.Replace(payload, []byte(`"rootfs_view"`), []byte(`"ROOTFS_VIEW"`), 1),
		changeRootfsViewJSON(t, payload, []string{"rootfs_view", "foreign"}, json.RawMessage("0")),
		append(append([]byte(nil), payload...), []byte(" null")...),
	} {
		var decoded RootfsPreparation
		if err := json.Unmarshal(raw, &decoded); err == nil {
			t.Fatal("ambiguous ACK document accepted")
		}
	}
}

// viewRecordingPreparer keeps separate counts for legacy and explicit-view
// calls and returns retained effects to expose wrapper aliasing mistakes.
type viewRecordingPreparer struct {
	*fakeRootfsPreparer
	muView   sync.Mutex
	requests []RootfsRequest
	evidence isolation.RootfsViewEvidence
	err      error
}

// PrepareRootfsView records pure explicit-view input and returns controlled
// effects; it never performs mount, pivot, namespace or descriptor operations.
func (preparer *viewRecordingPreparer) PrepareRootfsView(request RootfsRequest) (isolation.RootfsViewEvidence, error) {
	preparer.muView.Lock()
	defer preparer.muView.Unlock()
	preparer.requests = append(preparer.requests, request.Clone())
	return preparer.evidence, preparer.err
}

// viewCalls reads the synchronized count of explicit-view effect attempts.
func (preparer *viewRecordingPreparer) viewCalls() int {
	preparer.muView.Lock()
	defer preparer.muView.Unlock()
	return len(preparer.requests)
}

// newRootfsViewWrapper supplies an ordinary pure init wrapper whose release
// stays gated until the requested rootfs implementation returns a validated ACK.
func newRootfsViewWrapper(t *testing.T, preparer RootfsPreparer) *Wrapper {
	t.Helper()
	wrapper, err := NewInit(testInitSpec(t, "op-view", "container-view", "attempt-view"), InitDependencies{
		Runner: &fakeRunner{child: newFakeChild()}, Stdout: io.Discard, Stderr: io.Discard,
		Terminal: &memoryTerminalStore{}, Clock: fixedClock{now: testTime()}, Rootfs: preparer,
	})
	if err != nil {
		t.Fatal(err)
	}
	return wrapper
}

// TestRootfsViewWrapperReplaysOnceWithIndependentEvidence verifies the optional
// interface, retained request and all returned observation/ACK clone boundaries.
func TestRootfsViewWrapperReplaysOnceWithIndependentEvidence(t *testing.T) {
	request := testRootfsViewRequest(t)
	original := request.Clone()
	preparer := &viewRecordingPreparer{fakeRootfsPreparer: &fakeRootfsPreparer{}, evidence: testRootfsViewEvidence(request)}
	wrapper := newRootfsViewWrapper(t, preparer)
	first, err := wrapper.PrepareRootfs(request)
	if err != nil {
		t.Fatal(err)
	}
	want := first.Clone()
	first.RootfsView.Mount.MountOptions[0] = "nodev"
	preparer.evidence.Mount.SuperOptions[0] = "max=33"
	request.DNS[0] = "9.9.9.9"
	request.RootfsView.PTYLimit++
	replayed, err := wrapper.PrepareRootfs(original)
	if err != nil || !reflect.DeepEqual(replayed, want) || preparer.viewCalls() != 1 || preparer.count() != 0 {
		t.Fatalf("explicit-view replay changed effects or repeated mutation: %+v %v", replayed, err)
	}
	observed, err := wrapper.Inspect()
	if err != nil || observed.Rootfs == nil || !reflect.DeepEqual(*observed.Rootfs, want) {
		t.Fatalf("retained rootfs effect changed: %+v %v", observed.Rootfs, err)
	}
	clone := observed.Clone()
	clone.Rootfs.RootfsView.Mount.MountOptions[0] = "nodev"
	if observed.Rootfs.RootfsView.Mount.MountOptions[0] != "noexec" {
		t.Fatal("Observation.Clone aliases view evidence")
	}
	observed.Rootfs.RootfsView.Mount.MountOptions[0] = "nodev"
	again, err := wrapper.Inspect()
	if err != nil || again.Rootfs == nil || !reflect.DeepEqual(*again.Rootfs, want) {
		t.Fatal("Inspect returned wrapper-owned mutable evidence")
	}
	conflict := original.Clone()
	conflict.BundleEvidenceSHA256 = strings.Repeat("c", 64)
	if _, err := wrapper.PrepareRootfs(conflict); !IsCode(err, CodeDuplicateRequest) || preparer.viewCalls() != 1 {
		t.Fatalf("different bundle replay error %v, calls %d", err, preparer.viewCalls())
	}
}

// TestRootfsViewWrapperSealsFailureAndNeverFallsBack rejects absent optional
// support, failed preparation and foreign effects without issuing an ACK.
func TestRootfsViewWrapperSealsFailureAndNeverFallsBack(t *testing.T) {
	request := testRootfsViewRequest(t)
	for _, invalidEffect := range []bool{false, true} {
		preparer := &viewRecordingPreparer{fakeRootfsPreparer: &fakeRootfsPreparer{}, evidence: testRootfsViewEvidence(request)}
		if invalidEffect {
			preparer.evidence.MountNamespaceInode++
		} else {
			preparer.err = errors.New("injected devpts readback failure")
		}
		wrapper := newRootfsViewWrapper(t, preparer)
		for attempt := 0; attempt < 2; attempt++ {
			ack, err := wrapper.PrepareRootfs(request)
			if !IsCode(err, CodeRootfsFailed) || !reflect.DeepEqual(ack, RootfsPreparation{}) {
				t.Fatalf("failed explicit view issued ACK: %+v %v", ack, err)
			}
		}
		if preparer.viewCalls() != 1 || preparer.count() != 0 {
			t.Fatal("failed view was repeated or fell back to legacy preparation")
		}
		if _, err := wrapper.Release(); !IsCode(err, CodeRootfsFailed) {
			t.Fatal("failed view opened the workload release gate")
		}
	}
	legacyOnly := &fakeRootfsPreparer{}
	wrapper := newRootfsViewWrapper(t, legacyOnly)
	if ack, err := wrapper.PrepareRootfs(request); err == nil || !reflect.DeepEqual(ack, RootfsPreparation{}) || legacyOnly.count() != 0 {
		t.Fatalf("unsupported view fell back to legacy preparer: %+v %v", ack, err)
	}
}
