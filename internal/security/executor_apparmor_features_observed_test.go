package security

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestExecutorAppArmorObservedKernelFeatures retains the complete independently
// observed Ubuntu tree, including an opaque unknown scalar and kernel table v3,
// while keeping the fixed source-policy ABI byte-for-byte unchanged.
func TestExecutorAppArmorObservedKernelFeatures(t *testing.T) {
	raw, err := os.ReadFile("testdata/apparmor-kernel-features-ubuntu-6.8.0-138")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != "21b452bc7b0c19173f5348fdebdbe8c0f4da67ac80d0ddfac86fd3474fe4f631" {
		t.Fatal("observed fixture changed", got)
	}
	actual, err := ReadExecutorAppArmorFeatures(bytes.NewReader(raw))
	if err != nil || !bytes.Equal(actual, raw) {
		t.Fatalf("actual tree rejected or normalized: %v", err)
	}
	if !bytes.Contains(actual, []byte("userns_create {pciu&\n}")) || !bytes.Contains(actual, []byte("permstable32_version {0x000003\n}")) {
		t.Fatal("actual unknown scalar or table version was lost")
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(ExecutorAppArmorFeatureABI())); got != "e510bb8f6788b45e48de2f859a6f94a7b8416cbac5a1051814cfce925fa911bd" {
		t.Fatal("fixed policy ABI must not follow the observed kernel", got)
	}
	for name, mutation := range map[string][2]string{
		"future table":            {"0x000003", "0x000004"},
		"old table":               {"0x000003", "0x000001"},
		"ambiguous table":         {"0x000003", "0x000002 0x000003"},
		"wrong table columns":     {"allow deny subtree", "deny allow subtree"},
		"lost stack":              {"stack {yes", "stack {no"},
		"changed required scalar": {"af_unix {yes", "af_unix {yes&"},
		"changed required mask":   {"read trace", "read& trace"},
		"duplicate leaf":          {"userns_create {pciu&\n}", "userns_create {pciu&\n} userns_create {no}"},
		"mixed scalar":            {"pciu&", "pciu& child {yes}"},
		"invalid feature name":    {"userns_create {", "userns&create {"},
		"control scalar":          {"pciu&", "pciu\x00&"},
		"escaped scalar":          {"pciu&", "pciu\\&"},
	} {
		t.Run(name, func(t *testing.T) {
			changed := bytes.Replace(raw, []byte(mutation[0]), []byte(mutation[1]), 1)
			if bytes.Equal(changed, raw) {
				t.Fatal("mutation did not change fixture")
			}
			if name == "invalid feature name" && (!bytes.Contains(changed, []byte("mask {userns_create\n}")) || bytes.Count(changed, []byte("userns&create {")) != 1 || bytes.Contains(changed, []byte("userns_create {"))) {
				t.Fatal("name mutation changed a scalar or missed the feature key")
			}
			if _, err := ReadExecutorAppArmorFeatures(bytes.NewReader(changed)); err == nil {
				t.Fatal("changed required ABI or malformed framing accepted")
			}
		})
	}
}

// TestExecutorAppArmorKernelPermissionTables accepts only the two reviewed
// complete table layouts; removing or extending a field never gains compatibility.
func TestExecutorAppArmorKernelPermissionTables(t *testing.T) {
	abi := string(ExecutorAppArmorFeatureABI())
	for _, version := range []string{"0x000002", "0x000003"} {
		raw := strings.Replace(abi, "0x000002", version, 1)
		if _, err := ReadExecutorAppArmorFeatures(strings.NewReader(raw)); err != nil {
			t.Fatalf("supported table %s: %v", version, err)
		}
		for _, replacement := range []string{"allow deny", "allow deny subtree cond kill complain prompt audit quiet hide xindex tag label extra"} {
			changed := strings.Replace(raw, "allow deny subtree cond kill complain prompt audit quiet hide xindex tag label", replacement, 1)
			if _, err := ReadExecutorAppArmorFeatures(strings.NewReader(changed)); err == nil {
				t.Fatal("unknown permission table layout accepted")
			}
		}
	}
}
