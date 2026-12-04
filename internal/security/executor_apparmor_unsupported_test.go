//go:build !linux || !amd64

package security

import (
	"reflect"
	"strings"
	"testing"
)

// TestExecutorAppArmorUnsupportedABI does not let a foreign build produce a policy tied to the unverified execution ABI.
func TestExecutorAppArmorUnsupportedABI(t *testing.T) {
	policy, err := ResolveExecutorAppArmor(strings.Repeat("1", 64), 1000, 1001)
	if err == nil || !reflect.DeepEqual(policy, ExecutorAppArmorPolicy{}) {
		t.Fatalf("unsupported platform produced policy: %#v, %v", policy, err)
	}
}
