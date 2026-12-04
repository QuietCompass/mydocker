package shim

import (
	"encoding/json"
	"errors"
	"io"
	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	"strings"
	"sync"
	"testing"
)

// ioGatePreparer supplies controlled real ACK inputs through the production
// wrapper preparation path; it performs no native mount or cgroup operation.
type ioGatePreparer struct {
	*viewRecordingPreparer
	required bool
	origin   ownership.IODNSOrigin
}

// RequireIOEvidence records the one pre-effect request for original DNS facts.
func (preparer *ioGatePreparer) RequireIOEvidence() error { preparer.required = true; return nil }

// IOSourceEvidence refuses observation before the original capture request.
func (preparer *ioGatePreparer) IOSourceEvidence() (ownership.IODNSOrigin, error) {
	if !preparer.required {
		return ownership.IODNSOrigin{}, errors.New("capture not requested")
	}
	return preparer.origin, nil
}

// newIOGateFixture creates a closed policy-bound wrapper and its valid v4
// command, preserving the actual PrepareRootfs validation rather than forging ACKs.
func newIOGateFixture(t *testing.T) (*Wrapper, *fakeRunner, *fakeChild, RootfsRequest) {
	t.Helper()
	spec := testInitSpec(t, "op-io-gate", "container-io-gate", "attempt-io-gate")
	spec.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	policy := testIOPolicy()
	spec.IO = &policy
	var err error
	spec.IOPolicySHA256, err = policy.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	base := testRootfsViewRequest(t)
	origin := ownership.IODNSOrigin{
		RuntimeDirectory: ownership.IOObjectIdentity{Device: 9, Inode: 10, MountID: 11, UniqueMountID: 12, Mode: 0o40700},
		Source:           ownership.IOObjectIdentity{Device: 9, Inode: 20, MountID: 11, UniqueMountID: 12, Mode: 0o100600},
		Target:           ownership.IOObjectIdentity{Device: 9, Inode: 20, MountID: 21, UniqueMountID: 22, Mode: 0o100600},
	}
	if err := origin.Validate(); err != nil {
		t.Fatal(err)
	}
	preparer := &ioGatePreparer{viewRecordingPreparer: &viewRecordingPreparer{fakeRootfsPreparer: &fakeRootfsPreparer{}, evidence: testRootfsViewEvidence(base)}, origin: origin}
	child := newFakeChild()
	runner := &fakeRunner{child: child}
	wrapper, err := NewInit(spec, InitDependencies{Runner: runner, Stdout: io.Discard, Stderr: io.Discard, Terminal: &memoryTerminalStore{}, Clock: fixedClock{now: testTime()}, Rootfs: preparer})
	if err != nil {
		t.Fatal(err)
	}
	request, err := BindRootfsIO(base, spec.IOPolicySHA256)
	if err != nil {
		t.Fatal(err)
	}
	return wrapper, runner, child, request
}

// prepareIOGateFixture obtains the actual validated synthetic DNS/view ACK and
// builds only the separate provider-effect binding expected by the seal action.
func prepareIOGateFixture(t *testing.T, wrapper *Wrapper, request RootfsRequest) IOSeal {
	t.Helper()
	ack, err := wrapper.PrepareRootfs(request)
	if err != nil {
		t.Fatal(err)
	}
	return IOSeal{SchemaVersion: 1, PolicySHA256: request.IOPolicySHA256, RootfsEvidenceSHA256: ack.EvidenceSHA256, BindingSHA256: strings.Repeat("d", 64)}
}

// TestIOSealRequiresPreparedOriginalAndKeepsGateClosed verifies missing, wrong
// and conflicting admission never starts a child, while exact replay is inert.
func TestIOSealRequiresPreparedOriginalAndKeepsGateClosed(t *testing.T) {
	wrapper, runner, child, request := newIOGateFixture(t)
	observed, err := wrapper.Inspect()
	if err != nil || observed.SchemaVersion != IOObservationSchemaVersion || observed.IOSeal != nil || observed.IOPolicySHA256 != request.IOPolicySHA256 {
		t.Fatal(observed, err)
	}
	provisional := IOSeal{SchemaVersion: 1, PolicySHA256: request.IOPolicySHA256, RootfsEvidenceSHA256: strings.Repeat("c", 64), BindingSHA256: strings.Repeat("d", 64)}
	if _, err := wrapper.SealIO(provisional); err == nil {
		t.Fatal("sealed before rootfs")
	}
	seal := prepareIOGateFixture(t, wrapper, request)
	if _, err := wrapper.Release(); !IsCode(err, CodeUnavailable) {
		t.Fatal("released before I/O seal", err)
	}
	for _, bad := range []IOSeal{
		{SchemaVersion: 1, PolicySHA256: strings.Repeat("f", 64), RootfsEvidenceSHA256: seal.RootfsEvidenceSHA256, BindingSHA256: seal.BindingSHA256},
		{SchemaVersion: 1, PolicySHA256: seal.PolicySHA256, RootfsEvidenceSHA256: strings.Repeat("f", 64), BindingSHA256: seal.BindingSHA256},
		{SchemaVersion: 1, PolicySHA256: seal.PolicySHA256, RootfsEvidenceSHA256: seal.RootfsEvidenceSHA256},
	} {
		if _, err := wrapper.SealIO(bad); err == nil {
			t.Fatal("accepted wrong binding")
		}
	}
	if runner.starts.Load() != 0 {
		t.Fatal("failed seals started workload")
	}
	for i := 0; i < 2; i++ {
		got, err := wrapper.SealIO(seal)
		if err != nil || got != seal {
			t.Fatal(got, err)
		}
	}
	observed, err = wrapper.Inspect()
	if err != nil || observed.State != StatePrepared || observed.IOSeal == nil || *observed.IOSeal != seal {
		t.Fatal(observed, err)
	}
	observed.IOSeal.BindingSHA256 = strings.Repeat("f", 64)
	again, _ := wrapper.Inspect()
	if *again.IOSeal != seal {
		t.Fatal("observation aliases retained seal")
	}
	conflict := seal
	conflict.BindingSHA256 = strings.Repeat("e", 64)
	if _, err := wrapper.SealIO(conflict); !IsCode(err, CodeDuplicateRequest) {
		t.Fatal("replaced original effect", err)
	}
	running, err := wrapper.Release()
	if err != nil || running.IOSeal == nil || runner.starts.Load() != 1 {
		t.Fatal(running, err)
	}
	if _, err := wrapper.SealIO(seal); err != nil || runner.starts.Load() != 1 {
		t.Fatal("exact retry changed running child", err)
	}
	child.exit <- successfulExit(child.identity, 0, domain.EvidenceFalse)
	terminal := waitForState(t, wrapper, StateTerminal)
	if terminal.IOSeal == nil || *terminal.IOSeal != seal {
		t.Fatal("terminal dropped original seal")
	}
}

// TestIOSealAndReleaseSerialize verifies a concurrent release either observes
// the complete seal or fails without consuming the gate; at most one child starts.
func TestIOSealAndReleaseSerialize(t *testing.T) {
	wrapper, runner, child, request := newIOGateFixture(t)
	seal := prepareIOGateFixture(t, wrapper, request)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	var sealErr, releaseErr error
	go func() { defer wg.Done(); <-start; _, sealErr = wrapper.SealIO(seal) }()
	go func() { defer wg.Done(); <-start; _, releaseErr = wrapper.Release() }()
	close(start)
	wg.Wait()
	if sealErr != nil {
		t.Fatal(sealErr)
	}
	if releaseErr != nil {
		if !IsCode(releaseErr, CodeUnavailable) {
			t.Fatal(releaseErr)
		}
		if _, err := wrapper.Release(); err != nil {
			t.Fatal(err)
		}
	}
	if runner.starts.Load() != 1 {
		t.Fatal("release repeated or skipped", runner.starts.Load())
	}
	child.exit <- successfulExit(child.identity, 0, domain.EvidenceFalse)
	waitForState(t, wrapper, StateTerminal)
}

// TestIOSealControlVersionsAndOwner binds the real private control action to
// its new version, exact owner and cached first ACK, including raw null rejection.
func TestIOSealControlVersionsAndOwner(t *testing.T) {
	wrapper, runner, _, request := newIOGateFixture(t)
	seal := prepareIOGateFixture(t, wrapper, request)
	control := ControlRequest{SchemaVersion: IOControlSchemaVersion, RequestID: "seal-first", Owner: wrapper.Owner(), Action: ActionSealIO, IOSeal: &seal}
	raw, _ := json.Marshal(control)
	var decoded ControlRequest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	wrongOwner := decoded
	wrongOwner.Owner.Target.ID = "foreign-container"
	if response := wrapper.HandleControl(wrongOwner); response.Error == nil {
		t.Fatal("foreign owner sealed gate")
	}
	for i := 0; i < 2; i++ {
		response := wrapper.HandleControl(decoded)
		if err := response.Validate(); err != nil || response.SchemaVersion != IOControlSchemaVersion || response.IOSeal == nil || *response.IOSeal != seal {
			t.Fatal(response, err)
		}
		response.IOSeal.BindingSHA256 = strings.Repeat("f", 64)
	}
	if runner.starts.Load() != 0 {
		t.Fatal("seal action released workload")
	}
	conflict := seal
	conflict.BindingSHA256 = strings.Repeat("e", 64)
	decoded.IOSeal = &conflict
	if response := wrapper.HandleControl(decoded); response.Error == nil || response.Error.Code != CodeDuplicateRequest {
		t.Fatal("request ID changed effect", response)
	}
	for _, change := range []func(*ControlRequest){
		func(r *ControlRequest) { r.SchemaVersion = SchemaVersion },
		func(r *ControlRequest) { r.IOSeal = nil },
		func(r *ControlRequest) { r.Action = ActionRelease },
		func(r *ControlRequest) { r.Signal = SignalTERM },
		func(r *ControlRequest) { value := testRootfsRequest(); r.Rootfs = &value },
	} {
		bad := control
		change(&bad)
		if bad.Validate() == nil {
			t.Fatal("ambiguous action accepted")
		}
	}
	legacy := ControlRequest{SchemaVersion: SchemaVersion, RequestID: "inspect", Owner: wrapper.Owner(), Action: ActionInspect}
	data, _ := json.Marshal(legacy)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(data, &fields)
	fields["io_seal"] = json.RawMessage("null")
	data, _ = json.Marshal(fields)
	if json.Unmarshal(data, &decoded) == nil {
		t.Fatal("old request erased explicit null I/O")
	}
	var response ControlResponse
	if json.Unmarshal([]byte(`{"schema_version":1,"io_seal":null,"error":{"code":"unavailable","message":"failure"}}`), &response) == nil {
		t.Fatal("old response erased explicit null I/O")
	}
}

// TestIOObservationRejectsMissingSealAndVersionSmuggling checks external decode
// and typed validation so a seal cannot be hidden by a valid-looking digest.
func TestIOObservationRejectsMissingSealAndVersionSmuggling(t *testing.T) {
	wrapper, _, _, request := newIOGateFixture(t)
	seal := prepareIOGateFixture(t, wrapper, request)
	if _, err := wrapper.SealIO(seal); err != nil {
		t.Fatal(err)
	}
	good, err := wrapper.Inspect()
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint32{SchemaVersion, WallTimeObservationVersion} {
		bad := good
		bad.SchemaVersion = version
		bad.EvidenceSHA256, _ = observationDigest(bad)
		raw, _ := json.Marshal(bad)
		var parsed Observation
		if json.Unmarshal(raw, &parsed) == nil {
			t.Fatal("old observation accepted new policy")
		}
	}
	bad := good
	bad.State = StateStarting
	bad.IOSeal = nil
	bad.EvidenceSHA256, _ = observationDigest(bad)
	if bad.Validate() == nil {
		t.Fatal("active state omitted seal")
	}
	bad = good
	value := seal
	value.PolicySHA256 = strings.Repeat("f", 64)
	bad.IOSeal = &value
	bad.EvidenceSHA256, _ = observationDigest(bad)
	if bad.Validate() == nil {
		t.Fatal("wrong policy seal with valid observation digest")
	}
}
