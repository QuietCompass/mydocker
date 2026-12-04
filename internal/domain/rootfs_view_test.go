package domain

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// TestRootfsViewConstructorPreservesLegacyAndCopiesIntent proves explicit views remain immutable and the old constructor emits the exact legacy aggregate.
func TestRootfsViewConstructorPreservesLegacyAndCopiesIntent(t *testing.T) {
	sandbox, err := NewSandbox("sandbox", SandboxSpec{})
	if err != nil {
		t.Fatal(err)
	}
	sandbox.Status.Phase = SandboxReady
	sandbox.Status.ObservedGeneration = 1
	process := ProcessSpec{Argv: []string{"/bin/work"}}
	legacy, err := NewContainerAttempt(sandbox, "container", "attempt", process, "", "prepared")
	if err != nil {
		t.Fatal(err)
	}
	nilView, err := NewContainerAttemptWithRootfsView(sandbox, "container", "attempt", process, "", "prepared", nil)
	if err != nil || !reflect.DeepEqual(legacy, nilView) {
		t.Fatalf("nil constructor changed legacy=%v", err)
	}
	encoded, err := json.Marshal(nilView)
	if err != nil || strings.Contains(string(encoded), "rootfs_view") {
		t.Fatalf("legacy view wire=%s %v", encoded, err)
	}
	view := &AttemptRootfsViewSpec{Profile: "private-devpts-v1"}
	digest := "sha256:" + strings.Repeat("a", 64)
	if _, err := NewContainerAttemptWithRootfsView(sandbox, "container", "attempt", process, digest, "", view); err == nil {
		t.Fatal("view accepted legacy security")
	}
	process.Security = &ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1, GID: 2}
	if _, err := NewContainerAttemptWithRootfsView(sandbox, "container", "attempt", process, "", "prepared", view); err == nil {
		t.Fatal("view accepted prepared rootfs")
	}
	pair, err := NewContainerAttemptWithRootfsView(sandbox, "container", "attempt", process, digest, "", view)
	if err != nil {
		t.Fatal(err)
	}
	view.Profile = "mutated"
	clone := pair.Clone()
	clone.Container.Spec.RootfsView.Profile = "changed"
	if pair.Container.Spec.RootfsView.Profile != "private-devpts-v1" || pair.Validate() != nil {
		t.Fatal("view aliases mutable source")
	}
	if clone.Validate() == nil {
		t.Fatal("invalid cloned view accepted")
	}
	for _, security := range []*ExecutionSecuritySpec{nil, {Profile: "restricted-v2", UID: 1, GID: 2}, {Profile: "restricted-v1", UID: 0, GID: 2}} {
		changed := pair.Clone()
		changed.Container.Spec.Process.Security = security
		if changed.Validate() == nil {
			t.Fatal("view ignored security prerequisite")
		}
	}
}
