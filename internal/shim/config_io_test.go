package shim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mydocker/internal/domain"
	"mydocker/internal/walltime"
	"reflect"
	"strings"
	"testing"
)

// testIOPolicy provides complete finite and unlimited intent without touching
// devices, cgroups or the late admission seal.
func testIOPolicy() domain.IOPolicy {
	return domain.IOPolicy{Profile: domain.ProfileManagedOCIIOV1,
		ReadBytesPerSecond:  domain.IOScalar{Value: 524288},
		WriteBytesPerSecond: domain.IOScalar{Unlimited: true},
		ReadIOPS:            domain.IOScalar{Unlimited: true}, WriteIOPS: domain.IOScalar{Value: 8}}
}

// ioConfigBase constructs all six historical feature combinations using their
// production binders; IO tests never manufacture a previously versioned config.
func ioConfigBase(t *testing.T, version int) RuntimeConfig {
	t.Helper()
	if version <= 5 {
		return wallTimeConfigBase(t, version)
	}
	base := wallTimeConfigBase(t, 5)
	n := walltime.MinLimitMilliseconds
	result, err := BindRuntimeWallTime(base, &n)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// TestIOConfigVersionAndPolicyBinding preserves old nil bytes, rejects raw
// vocabulary smuggling, and binds every older feature under the new v7 digest.
func TestIOConfigVersionAndPolicyBinding(t *testing.T) {
	for version := 1; version <= 6; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			base := ioConfigBase(t, version)
			before, _ := json.Marshal(base)
			digest, _ := RuntimeConfigEvidence(base)
			same, err := BindRuntimeIO(base, nil)
			after, _ := json.Marshal(same)
			sameDigest, _ := RuntimeConfigEvidence(same)
			if err != nil || !bytes.Equal(before, after) || digest != sameDigest {
				t.Fatal("nil changed historical config", err)
			}
			for _, key := range []string{"io", "io_policy_sha256"} {
				var fields map[string]json.RawMessage
				_ = json.Unmarshal(before, &fields)
				fields[key] = json.RawMessage("null")
				bad, _ := json.Marshal(fields)
				if _, err := DecodeRuntimeConfig(bad); err == nil {
					t.Fatal("old config accepted new vocabulary", version, key)
				}
			}
			policy := testIOPolicy()
			got, err := BindRuntimeIO(base, &policy)
			if version < 3 {
				if err == nil {
					t.Fatal("IO admitted without private managed image view")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.SchemaVersion != IORuntimeConfigVersion || got.IO == nil || *got.IO != policy {
				t.Fatal("lost IO intent")
			}
			if !reflect.DeepEqual(got.ioBase(), base) {
				t.Fatal("IO removed older feature")
			}
			policy.ReadBytesPerSecond.Value++
			if got.IO.ReadBytesPerSecond.Value != 524288 {
				t.Fatal("bound IO aliases caller")
			}
			got.WrapperEvidence, err = RuntimeConfigEvidence(got)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(got)
			decoded, err := DecodeRuntimeConfig(raw)
			if err != nil || !reflect.DeepEqual(got, decoded) {
				t.Fatal("v7 roundtrip", err)
			}
			spec := got.InitSpec()
			spec.IO.ReadBytesPerSecond.Value++
			if got.IO.ReadBytesPerSecond.Value != 524288 {
				t.Fatal("InitSpec aliases config")
			}
			for _, next := range []*domain.IOPolicy{nil, &policy} {
				if _, err := BindRuntimeIO(got, next); err == nil {
					t.Fatal("rebound retained config")
				}
			}
			wrong := got
			wrong.IOPolicySHA256 = strings.Repeat("f", 64)
			if wrong.Validate() == nil {
				t.Fatal("wrong policy digest accepted")
			}
			for _, mutate := range []func(*RuntimeConfig){
				func(c *RuntimeConfig) { c.SchemaVersion = 6 },
				func(c *RuntimeConfig) { c.IO = nil },
				func(c *RuntimeConfig) { c.IOPolicySHA256 = "" },
				func(c *RuntimeConfig) { c.Mode = ModeKeeper },
				func(c *RuntimeConfig) { c.RootfsView = nil },
			} {
				wrong := got
				mutate(&wrong)
				if wrong.Validate() == nil {
					t.Fatal("invalid v7 accepted")
				}
			}
		})
	}
}
