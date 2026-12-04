//go:build linux && amd64

package slim

import (
	"context"
	"crypto/sha256"
	"fmt"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/shim"
	"path/filepath"
	"testing"
)

// fixedQuotaRuntimeResource binds the fixture to a real validated shim bootstrap
// payload, rather than inventing a cgroup naming contract just for quota tests.
func fixedQuotaRuntimeResource(t *testing.T, f *quotaPinFixture) shim.WorkloadBootstrapPayload {
	t.Helper()
	config := shim.RuntimeConfig{SchemaVersion: shim.SchemaVersion, Mode: shim.ModeInit, Owner: f.intent.Owner, SandboxID: f.intent.SandboxID, ContainerID: domain.ContainerID(f.intent.Owner.Target.ID), AttemptID: f.intent.AttemptID, ControlSocket: "/trusted/unused-control.sock", TerminalPath: "/trusted/unused-terminal.json", LogPath: "/trusted/unused.log", Process: domain.ProcessSpec{Argv: []string{"/fixed-never-run-by-this-test"}, Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}}
	var err error
	config, err = shim.BindRuntimeSecurity(config)
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = shim.RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	group := fmt.Sprintf("/test/sandbox-%x/attempt-%x", sha256.Sum256([]byte(config.SandboxID)), sha256.Sum256([]byte(config.AttemptID)))
	resource := shim.WorkloadBootstrapPayload{SchemaVersion: 1, Config: config, Cgroup: group}
	if err := resource.Validate(); err != nil {
		t.Fatal("real shim resource invalid", err)
	}
	f.intent.Version = quotaRuntimePinIntentVersion
	f.intent.Init.CgroupPath = resource.Cgroup
	return resource
}

// TestQuotaFixedIntentJoinsRealRuntimeCgroup keeps old and actual runtime path
// contracts disjoint, including the same IDs encoded under the wrong version.
func TestQuotaFixedIntentJoinsRealRuntimeCgroup(t *testing.T) {
	for _, fault := range []string{"success", "v1-hash", "v2-raw", "unknown-version", "foreign-attempt", "foreign-sandbox"} {
		t.Run(fault, func(t *testing.T) {
			f := newQuotaPinFixture(t)
			legacy := f.intent
			if err := legacy.validate(); err != nil {
				t.Fatal("historical v1 changed", err)
			}
			resource := fixedQuotaRuntimeResource(t, f)
			if resource.Config.Owner != f.intent.Owner || resource.Config.SandboxID != f.intent.SandboxID || resource.Config.AttemptID != f.intent.AttemptID {
				t.Fatal("original owner join differs")
			}
			switch fault {
			case "v1-hash":
				f.intent.Version = 1
			case "v2-raw":
				f.intent.Init.CgroupPath = legacy.Init.CgroupPath
			case "unknown-version":
				f.intent.Version = 3
			case "foreign-attempt":
				f.intent.Init.CgroupPath = filepath.Join(filepath.Dir(resource.Cgroup), "attempt-foreign")
			case "foreign-sandbox":
				f.intent.Init.CgroupPath = filepath.Join("/test/sandbox-foreign", filepath.Base(resource.Cgroup))
			}
			err := f.intent.validate()
			if fault == "success" {
				if err != nil {
					t.Fatal("actual runtime cgroup rejected", err)
				}
			} else if err == nil {
				t.Fatal("foreign version/path accepted")
			}
		})
	}
}

// TestQuotaFixedIntentVersionNeverMigratesPin proves fresh v2 birth is durable,
// reopened authority stays read-only, and a valid v1 naming request cannot rebind
// or rewrite those originals even when every process identity is otherwise equal.
func TestQuotaFixedIntentVersionNeverMigratesPin(t *testing.T) {
	f := newQuotaPinFixture(t)
	legacy := f.intent
	_ = fixedQuotaRuntimeResource(t, f)
	original := f.create()
	if original.records[0].Intent.Version != quotaRuntimePinIntentVersion {
		t.Fatal("runtime birth version missing")
	}
	if err := original.close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, false, f.ops)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.borrow(context.Background(), func(context.Context, *isolation.BorrowedMountSession) error { return nil }); err == nil {
		t.Fatal("reopen acquired runtime lifetime")
	}
	if err := reopened.close(); err != nil {
		t.Fatal(err)
	}
	before := len(f.effects)
	if value, err := openQuotaNamespacePin(context.Background(), f.root, legacy, true, f.ops); err == nil {
		_ = value.close()
		t.Fatal("old version migrated runtime pin")
	}
	if len(f.effects) != before {
		t.Fatal("version mismatch had mount effects")
	}
}
