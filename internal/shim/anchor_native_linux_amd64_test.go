//go:build mydocker_rootful && linux && amd64

package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

// nativeAnchorInputFixture supplies ordinary immutable values only; it does
// not inspect the running machine or call any namespace/LSM/process primitive.
func nativeAnchorInputFixture(t *testing.T) NativeAnchorInput {
	t.Helper()
	payload := anchorBootstrapFixture(t)
	namespaces := map[string]uint64{}
	for index, kind := range []string{"pid", "mnt", "uts", "ipc", "net", "user", "cgroup", "time"} {
		namespaces[kind] = uint64(index + 10)
	}
	compiled := []byte("ordinary independent fake compiler output")
	return NativeAnchorInput{SchemaVersion: 1, VMUUID: "12345678-1234-1234-1234-123456789abc", Case: "release", Resource: payload.ResourceBinding, Profile: payload.ExecutionProfile, InitialNamespaces: namespaces,
		Original: AnchorAppArmorOriginal{SourceSHA256: payload.ExecutionProfile.AppArmor.SourceSHA256, PolicyFeatureSHA256: payload.ExecutionProfile.AppArmor.PolicyFeatureSHA256, CompiledSHA256: bytesDigest(compiled), Compiled: compiled, KernelFeatures: []byte("ordinary fake feature input")}}
}

// TestNativeAnchorInputOwnershipPure proves the existing gate consumes fd4
// once, including close failure, and only a successful gate reaches fd3's sole
// consuming reader. No descriptor is ever opened or closed by this pure test.
func TestNativeAnchorInputOwnershipPure(t *testing.T) {
	input := nativeAnchorInputFixture(t)
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"success", "gate close error", "input close error"} {
		t.Run(scenario, func(t *testing.T) {
			var consumed []int
			_, err := readNativeAnchorInput(bytesDigest(raw), func(fd int) error {
				consumed = append(consumed, fd)
				if scenario == "gate close error" {
					return errors.New("gate consumed but close failed")
				}
				return nil
			}, func(fd int) ([]byte, error) {
				consumed = append(consumed, fd)
				if scenario == "input close error" {
					return nil, errors.New("input consumed but close failed")
				}
				return raw, nil
			})
			want := []int{4, 3}
			if scenario == "gate close error" {
				want = []int{4}
			}
			if !reflect.DeepEqual(consumed, want) || (err == nil) != (scenario == "success") {
				t.Fatalf("ownership %v, result %v", consumed, err)
			}
		})
	}
}

// TestNativeAnchorInputPure rejects missing original resource/profile/namespace
// facts and ambiguous canonical JSON before any caller can reach native actions.
func TestNativeAnchorInputPure(t *testing.T) {
	input := nativeAnchorInputFixture(t)
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := decodeNativeAnchorInput(raw, bytesDigest(raw))
	if err != nil || !reflect.DeepEqual(actual, input) {
		t.Fatalf("roundtrip: %v", err)
	}
	for name, mutate := range map[string]func(*NativeAnchorInput){
		"missing root namespace":   func(p *NativeAnchorInput) { delete(p.InitialNamespaces, "user") },
		"extra namespace":          func(p *NativeAnchorInput) { p.InitialNamespaces["extra"] = 123 },
		"missing cgroup namespace": func(p *NativeAnchorInput) { p.InitialNamespaces["cgroup"] = 0 },
		"wrong scope":              func(p *NativeAnchorInput) { p.Resource.Config.WrapperEvidence = "" },
		"unknown case":             func(p *NativeAnchorInput) { p.Case = "run-command" },
		"zero UUID":                func(p *NativeAnchorInput) { p.VMUUID = "00000000-0000-0000-0000-000000000000" },
		"compiled substitution":    func(p *NativeAnchorInput) { p.Original.Compiled = []byte("different") },
		"missing source":           func(p *NativeAnchorInput) { p.Original.SourceSHA256 = "" },
		"missing E":                func(p *NativeAnchorInput) { p.Profile = AnchorExecutionProfile{} },
	} {
		t.Run(name, func(t *testing.T) {
			p := nativeAnchorInputFixture(t)
			mutate(&p)
			if p.Validate() == nil {
				t.Fatal("incomplete native intent accepted")
			}
		})
	}
	for _, bad := range [][]byte{append(append([]byte(nil), raw...), ' '), bytes.Replace(raw, []byte(`"schema_version":1`), []byte(`"schema_version":1,"schema_version":1`), 1), bytes.Replace(raw, []byte(`"case":"release",`), nil, 1)} {
		if bytes.Equal(raw, bad) {
			t.Fatal("negative mutation was a no-op")
		}
		if _, err := decodeNativeAnchorInput(bad, bytesDigest(bad)); err == nil {
			t.Fatal("noncanonical native input accepted")
		}
	}
}
