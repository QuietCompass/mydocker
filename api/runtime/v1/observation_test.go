package v1

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/strictjson"
)

// TestCapabilitiesNegotiationKeepsAnOpenBoundedVocabulary permits unfamiliar positive revisions without treating them as recognized functionality.
func TestCapabilitiesNegotiationKeepsAnOpenBoundedVocabulary(t *testing.T) {
	valid := CapabilitiesResponse{SchemaVersion: 1, APIVersions: []string{"v1", "v2"}, Capabilities: []Capability{{Name: "future.feature", Revision: 99}}}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*CapabilitiesResponse){
		"schema":            func(r *CapabilitiesResponse) { r.SchemaVersion = 2 },
		"nil list":          func(r *CapabilitiesResponse) { r.Capabilities = nil },
		"missing v1":        func(r *CapabilitiesResponse) { r.APIVersions = []string{"v2"} },
		"duplicate version": func(r *CapabilitiesResponse) { r.APIVersions = []string{"v1", "v1"} },
		"aliased version":   func(r *CapabilitiesResponse) { r.APIVersions = []string{"v1", "v02"} },
		"duplicate name":    func(r *CapabilitiesResponse) { r.Capabilities = append(r.Capabilities, r.Capabilities[0]) },
		"zero revision":     func(r *CapabilitiesResponse) { r.Capabilities[0].Revision = 0 },
		"uppercase":         func(r *CapabilitiesResponse) { r.Capabilities[0].Name = "Attempt.Wait" },
		"empty part":        func(r *CapabilitiesResponse) { r.Capabilities[0].Name = "future..feature" },
		"unbounded":         func(r *CapabilitiesResponse) { r.Capabilities[0].Name = strings.Repeat("a", 65) },
	} {
		t.Run(name, func(t *testing.T) {
			copy := valid
			copy.APIVersions = append([]string(nil), valid.APIVersions...)
			copy.Capabilities = append([]Capability(nil), valid.Capabilities...)
			mutate(&copy)
			if err := copy.Validate(); err == nil {
				t.Fatal("accepted invalid capabilities")
			}
		})
	}
}

// TestWaitContractRequiresExactSelectorsAndExplicitTerminalSatisfaction rejects invalid budgets and never equates an unknown outcome with exit success.
func TestWaitContractRequiresExactSelectorsAndExplicitTerminalSatisfaction(t *testing.T) {
	for _, budget := range []int{0, 10000} {
		if err := (WaitContainerRequest{ContainerID: "container", AttemptID: "attempt", WaitMilliseconds: budget}).Validate(); err != nil {
			t.Fatal(err)
		}
	}
	for _, input := range []WaitContainerRequest{{ContainerID: "container"}, {ContainerID: "container/other", AttemptID: "attempt"}, {ContainerID: "container", AttemptID: "attempt", WaitMilliseconds: -1}, {ContainerID: "container", AttemptID: "attempt", WaitMilliseconds: 10001}} {
		if err := input.Validate(); err == nil {
			t.Fatalf("accepted %#v", input)
		}
	}
	response := WaitContainerResponse{Container: validContainerResponse("container", "sandbox", "attempt", "operation").Container}
	if err := response.Validate(); err != nil {
		t.Fatal(err)
	}
	response.Satisfied = true
	if err := response.Validate(); err == nil {
		t.Fatal("accepted satisfaction before stopped")
	}
	response.Container.Status.Phase = "stopped"
	response.Container.Status.Outcome = Outcome{Presence: "unknown", OOM: "unknown"}
	response.Container.Status.Conditions = []Condition{{Type: "OutcomeUnknown", Reason: "ObservationUnavailable"}}
	if err := response.Validate(); err != nil {
		t.Fatal(err)
	}
	response.Satisfied = false
	if err := response.Validate(); err == nil {
		t.Fatal("accepted unsatisfied stopped snapshot")
	}
}

// TestObservationAdditionPreservesLegacyInfoAndLogWire pins exact old response shapes while discovery stays on an independent endpoint.
func TestObservationAdditionPreservesLegacyInfoAndLogWire(t *testing.T) {
	for _, fixture := range []struct {
		value any
		wire  string
	}{
		{InfoResponse{DaemonBuild: DaemonBuildIdentity{Source: DaemonBuildIdentitySource, Unavailable: true, UnavailableReason: DaemonBuildUnavailableNotConfigured}}, `{"daemon_build":{"source":"daemon_binary_go_build_info","unavailable":true,"unavailable_reason":"not_configured"}}`},
		{LogListResponse{Frames: []LogFrame{}}, `{"frames":[],"has_more":false}`},
	} {
		encoded, err := json.Marshal(fixture.value)
		if err != nil || string(encoded) != fixture.wire {
			t.Fatalf("legacy wire = %s, err=%v", encoded, err)
		}
	}
	for _, wire := range []string{`{"schema_version":1,"api_versions":["v1"],"capabilities":[],"security_ready":true}`, `{"schema_version":1,"schema_version":1,"api_versions":["v1"],"capabilities":[]}`} {
		var response CapabilitiesResponse
		if err := strictjson.Decode([]byte(wire), &response); err == nil {
			t.Fatalf("accepted %s", wire)
		}
	}
	wire := `{"schema_version":1,"api_versions":["v1"],"capabilities":[]}`
	var response CapabilitiesResponse
	if err := strictjson.Decode([]byte(wire), &response); err != nil || response.Validate() != nil || !reflect.DeepEqual(response.Capabilities, []Capability{}) {
		t.Fatalf("empty supported set = %#v, %v", response, err)
	}
}
