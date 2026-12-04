package daemon

import (
	"reflect"
	"testing"

	v1 "mydocker/api/runtime/v1"
)

// TestProcessSecurityProjectionRoundTrip verifies both directions retain all
// identity fields and do not expose mutable pointers across API/store boundaries.
func TestProcessSecurityProjectionRoundTrip(t *testing.T) {
	for _, security := range []*v1.ExecutionSecuritySpec{nil, {Profile: "restricted-v1", UID: 65532, GID: 65531}} {
		request := v1.ProcessSpec{Argv: []string{"/bin/work"}, Security: security}
		stored := processSpecToDomain(request)
		response := projectProcessSpec(stored)
		if !reflect.DeepEqual(response.Security, request.Security) {
			t.Fatalf("security projection = %#v, want %#v", response.Security, request.Security)
		}
		if security == nil {
			if stored.Security != nil || response.Security != nil {
				t.Fatal("nil security acquired an implicit profile")
			}
			continue
		}
		request.Security.UID = 1
		response.Security.GID = 1
		response.Security.Profile = "mutated"
		if stored.Security.UID != 65532 || stored.Security.GID != 65531 || stored.Security.Profile != "restricted-v1" {
			t.Fatalf("projection aliases persisted security: %#v", stored.Security)
		}
	}
}
