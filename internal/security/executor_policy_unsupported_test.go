//go:build !linux || !amd64

package security

import (
	"reflect"
	"testing"
)

// TestExecutorFilterRejectsUnsupportedABI ensures unsupported builds cannot emit launch or verifier input for a different syscall ABI.
func TestExecutorFilterRejectsUnsupportedABI(t *testing.T) {
	for _, selector := range []string{ExecutorECV1, ExecutorECV2} {
		policy, err := ResolveExecutorFilters(selector)
		if err == nil || !reflect.DeepEqual(policy, ExecutorFilterPolicy{}) {
			t.Fatalf("unsupported ABI produced policy: %#v, %v", policy, err)
		}
		if err := policy.Validate(); err == nil {
			t.Fatal("unsupported ABI validated zero policy")
		}
		if stack, err := policy.InstallationStack("executor", nil); err == nil || stack != nil {
			t.Fatalf("unsupported ABI produced stack: %#v, %v", stack, err)
		}
	}
}
