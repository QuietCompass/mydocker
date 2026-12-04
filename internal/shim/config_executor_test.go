package shim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mydocker/internal/domain"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// executorHistoricalConfig constructs each previous version through production
// binders so the executor projection cannot silently drop any older feature.
func executorHistoricalConfig(t *testing.T, version int) RuntimeConfig {
	t.Helper()
	c := ioConfigBase(t, version)
	// Executor admission requires explicit cwd; old shim fixtures omit it.
	c.Process.WorkingDirectory = "/"
	if version == 7 {
		p := testIOPolicy()
		var err error
		c, err = BindRuntimeIO(c, &p)
		if err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// executorConfigBinding binds all fields of one explicit process without
// claiming that its executable or identity lease has been observed live.
func executorConfigBinding(t *testing.T, c RuntimeConfig) *domain.ExecutorBinding {
	t.Helper()
	digest, err := domain.ExecutorProcessDigest(c.Process)
	if err != nil {
		t.Fatal(err)
	}
	return &domain.ExecutorBinding{Version: domain.ExecutorBindingVersion, ArtifactID: c.Process.Executor.ArtifactID,
		ImageDigest: c.RootfsViewImageDigest, ExecutablePath: c.Process.Argv[0], ExecutableSHA256: strings.Repeat("a", 64), ProcessSHA256: digest,
		ABI: domain.ExecutorABI, FilterFamily: domain.ExecutorFilterFamily, UID: c.Process.Security.UID, GID: c.Process.Security.GID, IdentityLeaseID: "lease-executor"}
}

// TestExecutorConfigVersionsAndReopen verifies all old nil encodings, strict raw
// version boundaries, full v8 persistence, cloned projection and refused rebinds.
func TestExecutorConfigVersionsAndReopen(t *testing.T) {
	for version := 1; version <= 7; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			base := executorHistoricalConfig(t, version)
			before, _ := json.Marshal(base)
			beforeDigest, _ := RuntimeConfigEvidence(base)
			same, err := BindRuntimeExecutor(base, nil)
			after, _ := json.Marshal(same)
			afterDigest, _ := RuntimeConfigEvidence(same)
			if err != nil || !bytes.Equal(before, after) || beforeDigest != afterDigest || bytes.Contains(after, []byte("executor")) {
				t.Fatal("nil changed old authority", err)
			}
			for _, field := range []string{"executor", "executor_binding_sha256", "process.executor"} {
				var raw map[string]json.RawMessage
				_ = json.Unmarshal(before, &raw)
				if field == "process.executor" {
					var process map[string]json.RawMessage
					_ = json.Unmarshal(raw["process"], &process)
					process["executor"] = json.RawMessage("null")
					raw["process"], _ = json.Marshal(process)
				} else {
					raw[field] = json.RawMessage("null")
				}
				bad, _ := json.Marshal(raw)
				if _, err := DecodeRuntimeConfig(bad); err == nil {
					t.Fatal("old raw accepted", field)
				}
			}
			if version < 3 {
				return
			}
			selected := base
			selected.Process = base.Process.Clone()
			selected.Process.Executor = &domain.ExecutorSpec{ArtifactID: "approved-executor"}
			binding := executorConfigBinding(t, selected)
			c, err := BindRuntimeExecutor(selected, binding)
			if err != nil {
				t.Fatal(err)
			}
			if c.SchemaVersion != ExecutorRuntimeConfigVersion || c.Executor == binding || c.Process.Executor == selected.Process.Executor || !reflect.DeepEqual(c.executorBase(), base) {
				t.Fatal("projection lost or aliased authority")
			}
			c.WrapperEvidence, err = RuntimeConfigEvidence(c)
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(c)
			path := filepath.Join(filepath.Dir(c.ControlSocket), "executor-config.json")
			if err := os.WriteFile(path, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				loaded, err := LoadRuntimeConfig(path)
				if err != nil || !reflect.DeepEqual(loaded, c) {
					t.Fatal("reopen changed full config", err)
				}
			}
			spec := c.InitSpec()
			if err := spec.Validate(); err != nil {
				t.Fatal(err)
			}
			spec.Executor.IdentityLeaseID = "other-lease"
			spec.Process.Executor.ArtifactID = "other-artifact"
			if c.Executor.IdentityLeaseID != binding.IdentityLeaseID || c.Process.Executor.ArtifactID != binding.ArtifactID {
				t.Fatal("InitSpec aliased authority")
			}
			binding.IdentityLeaseID = "caller-mutated"
			if c.Executor.IdentityLeaseID == binding.IdentityLeaseID {
				t.Fatal("binder aliased authority")
			}
			for _, again := range []*domain.ExecutorBinding{nil, c.Executor} {
				if _, err := BindRuntimeExecutor(c, again); err == nil {
					t.Fatal("rebound retained config")
				}
			}
			for _, remove := range []string{"executor", "executor_binding_sha256"} {
				var fields map[string]json.RawMessage
				_ = json.Unmarshal(encoded, &fields)
				delete(fields, remove)
				bad, _ := json.Marshal(fields)
				if _, err := DecodeRuntimeConfig(bad); err == nil {
					t.Fatal("partial v8 accepted", remove)
				}
			}
		})
	}
}

// TestExecutorConfigRejectsAuthorityDrift recomputes the outer digest so failures
// must arise from semantic joins, not from a stale wrapper fingerprint.
func TestExecutorConfigRejectsAuthorityDrift(t *testing.T) {
	base := executorHistoricalConfig(t, 7)
	base.Process.Executor = &domain.ExecutorSpec{ArtifactID: "approved-executor"}
	c, err := BindRuntimeExecutor(base, executorConfigBinding(t, base))
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*RuntimeConfig){
		"selector": func(c *RuntimeConfig) { c.Process.Executor.ArtifactID = "other" },
		"argv":     func(c *RuntimeConfig) { c.Process.Argv = append(c.Process.Argv, "extra") },
		"environment": func(c *RuntimeConfig) {
			c.Process.Environment = append(c.Process.Environment, domain.EnvVar{Name: "LOADER", Value: "changed"})
		},
		"cwd": func(c *RuntimeConfig) { c.Process.WorkingDirectory = "/other" },
		"image": func(c *RuntimeConfig) {
			c.Executor.ImageDigest = "sha256:" + strings.Repeat("b", 64)
			c.ExecutorBindingSHA256, _ = c.Executor.EvidenceDigest()
		},
		"uid": func(c *RuntimeConfig) { c.Executor.UID++; c.ExecutorBindingSHA256, _ = c.Executor.EvidenceDigest() },
		"process-digest": func(c *RuntimeConfig) {
			c.Executor.ProcessSHA256 = strings.Repeat("c", 64)
			c.ExecutorBindingSHA256, _ = c.Executor.EvidenceDigest()
		},
		"digest":           func(c *RuntimeConfig) { c.ExecutorBindingSHA256 = strings.Repeat("f", 64) },
		"missing-binding":  func(c *RuntimeConfig) { c.Executor = nil },
		"missing-selector": func(c *RuntimeConfig) { c.Process.Executor = nil },
		"missing-view":     func(c *RuntimeConfig) { c.RootfsView = nil },
		"keeper":           func(c *RuntimeConfig) { c.Mode = ModeKeeper },
		"downgrade":        func(c *RuntimeConfig) { c.SchemaVersion = 7 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			bad := c
			bad.Process = c.Process.Clone()
			bad.Executor = c.Executor.Clone()
			mutate(&bad)
			bad.WrapperEvidence, _ = RuntimeConfigEvidence(bad)
			raw, _ := json.Marshal(bad)
			if bad.Validate() == nil {
				t.Fatal("typed drift accepted")
			}
			if _, err := DecodeRuntimeConfig(raw); err == nil {
				t.Fatal("wire drift accepted")
			}
		})
	}
	spec := c.InitSpec()
	for _, mutate := range []func(*InitSpec){func(s *InitSpec) { s.Executor = nil }, func(s *InitSpec) { s.ExecutorBindingSHA256 = "" }, func(s *InitSpec) { s.Process.Executor = nil }} {
		bad := spec
		bad.Process = spec.Process.Clone()
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatal("InitSpec lost joined binding")
		}
	}
	invalid := base
	invalid.SchemaVersion = 1
	if _, err := BindRuntimeExecutor(invalid, executorConfigBinding(t, base)); err == nil {
		t.Fatal("binder repaired malformed historical version")
	}
}

// TestExecutorConfigStrictWire verifies v8 still traverses raw historical
// validators and rejects duplicates, unknown fields, aliases and partial policy.
func TestExecutorConfigStrictWire(t *testing.T) {
	base := executorHistoricalConfig(t, 7)
	base.Process.Executor = &domain.ExecutorSpec{ArtifactID: "approved-executor"}
	c, err := BindRuntimeExecutor(base, executorConfigBinding(t, base))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(c)
	for name, bad := range map[string][]byte{
		"alias":        bytes.Replace(raw, []byte(`"executor":`), []byte(`"Executor":`), 1),
		"duplicate":    append([]byte(`{"executor":null,`), raw[1:]...),
		"unknown":      append([]byte(`{"unexpected":1,`), raw[1:]...),
		"nested-alias": bytes.Replace(raw, []byte(`"identity_lease_id":`), []byte(`"Identity_lease_id":`), 1),
		"nested-null":  bytes.Replace(raw, []byte(`"identity_lease_id":"lease-executor"`), []byte(`"identity_lease_id":null`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(raw, bad) {
				t.Fatal("mutation did not apply")
			}
			if _, err := DecodeRuntimeConfig(bad); err == nil {
				t.Fatal("malformed v8 accepted")
			}
		})
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	var policy map[string]json.RawMessage
	_ = json.Unmarshal(fields["effective_security"], &policy)
	delete(policy, "capabilities")
	fields["effective_security"], _ = json.Marshal(policy)
	bad, _ := json.Marshal(fields)
	if _, err := DecodeRuntimeConfig(bad); err == nil {
		t.Fatal("v8 bypassed complete old policy vocabulary")
	}
}

// TestExecutorConfigBindingBeforeFinalEvidence follows the actual launcher order:
// feature binding precedes the one final config hash, and never fills it early.
func TestExecutorConfigBindingBeforeFinalEvidence(t *testing.T) {
	base := executorHistoricalConfig(t, 7)
	base.WrapperEvidence = ""
	before, _ := json.Marshal(base)
	nilBound, err := BindRuntimeExecutor(base, nil)
	after, _ := json.Marshal(nilBound)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("nil changed unfinished legacy intent", err)
	}
	base.Process.Executor = &domain.ExecutorSpec{ArtifactID: "approved-executor"}
	got, err := BindRuntimeExecutor(base, executorConfigBinding(t, base))
	if err != nil || got.WrapperEvidence != "" {
		t.Fatal("binder invented final evidence", err)
	}
	if got.Validate() == nil {
		t.Fatal("unfinished config became publishable")
	}
	got.WrapperEvidence, err = RuntimeConfigEvidence(got)
	if err != nil || got.Validate() != nil {
		t.Fatal("final evidence did not complete real construction", err)
	}
	raw, _ := json.Marshal(got)
	loaded, err := DecodeRuntimeConfig(raw)
	if err != nil || !reflect.DeepEqual(loaded, got) {
		t.Fatal("final encoded authority changed", err)
	}
	if loaded.InitSpec().ExecutorBindingSHA256 != got.ExecutorBindingSHA256 {
		t.Fatal("InitSpec dropped resolved authority")
	}
}
