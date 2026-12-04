package shim

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/rootfsview"
)

// viewRuntimeConfigFixture constructs a fully bound v3 launch document using
// the same security policy as v2 and a separately immutable fixed mount view.
func viewRuntimeConfigFixture(t *testing.T) RuntimeConfig {
	t.Helper()
	config := securityConfigFixture(t)
	config.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	config, err := BindRuntimeSecurity(config)
	if err != nil {
		t.Fatal(err)
	}
	config, err = BindRuntimeRootfsView(config, &domain.AttemptRootfsViewSpec{Profile: rootfsview.ProfilePrivateDevptsV1}, "sha256:"+strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// TestRuntimeViewBindingPreservesLegacyAndSecurity proves nil never upgrades
// existing config versions, a new view cannot alter security, and rebinding fails.
func TestRuntimeViewBindingPreservesLegacyAndSecurity(t *testing.T) {
	legacy := securityConfigFixture(t)
	for _, restricted := range []bool{false, true} {
		config := legacy
		if restricted {
			config.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
		}
		config, err := BindRuntimeSecurity(config)
		if err != nil {
			t.Fatal(err)
		}
		before, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		unchanged, err := BindRuntimeRootfsView(config, nil, "")
		if err != nil || !reflect.DeepEqual(unchanged, config) {
			t.Fatalf("nil view changed v%d: %v", config.SchemaVersion, err)
		}
		after, err := json.Marshal(unchanged)
		if err != nil || string(after) != string(before) {
			t.Fatalf("nil view bytes changed: %v", err)
		}
		intent := &domain.AttemptRootfsViewSpec{Profile: rootfsview.ProfilePrivateDevptsV1}
		bound, err := BindRuntimeRootfsView(config, intent, "sha256:"+strings.Repeat("a", 64))
		if !restricted {
			if err == nil {
				t.Fatal("legacy execution accepted private view")
			}
			continue
		}
		if err != nil || bound.SchemaVersion != RootfsViewRuntimeConfigVersion {
			t.Fatalf("bind private view: %+v, %v", bound, err)
		}
		if bound.SecurityPolicySHA256 != config.SecurityPolicySHA256 || !reflect.DeepEqual(bound.EffectiveSecurity, config.EffectiveSecurity) {
			t.Fatal("view changed restricted-v1 security")
		}
		intent.Profile = "changed"
		if bound.RootfsView.Profile != rootfsview.ProfilePrivateDevptsV1 {
			t.Fatal("bound view aliases caller")
		}
		if _, err := BindRuntimeRootfsView(bound, nil, ""); err == nil {
			t.Fatal("bound view could be erased")
		}
		if err := bound.Validate(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRuntimeViewWireRejectsDowngradeAndIncompletePlan keeps historical bytes
// readable while rejecting null, omitted false fields and plan drift.
func TestRuntimeViewWireRejectsDowngradeAndIncompletePlan(t *testing.T) {
	for _, version := range []uint32{SchemaVersion, RestrictedRuntimeConfigVersion} {
		config := securityConfigFixture(t)
		if version == RestrictedRuntimeConfigVersion {
			config.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
			var err error
			config, err = BindRuntimeSecurity(config)
			if err != nil {
				t.Fatal(err)
			}
		}
		payload, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"rootfs_view", "effective_rootfs_view", "rootfs_view_sha256", "rootfs_view_image_digest"} {
			changed := editRuntimePolicyField(t, payload, []string{field}, json.RawMessage("null"))
			if err := validateRuntimeConfigVocabulary(changed); err == nil {
				t.Fatalf("v%d accepted %s=null", version, field)
			}
		}
	}
	config := viewRuntimeConfigFixture(t)
	payload, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(config.ControlSocket), "shim.json")
	if err := os.WriteFile(path, payload, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRuntimeConfig(path)
	if err != nil || !reflect.DeepEqual(loaded, config) {
		t.Fatalf("reload v3: %+v, %v", loaded, err)
	}
	for _, test := range []struct {
		name  string
		path  []string
		value json.RawMessage
	}{
		{"missing false flag", []string{"effective_rootfs_view", "mount_nodev"}, nil},
		{"null false flag", []string{"effective_rootfs_view", "mount_nodev"}, json.RawMessage("null")},
		{"wrong limit", []string{"effective_rootfs_view", "pty_limit"}, json.RawMessage("33")},
		{"missing view", []string{"rootfs_view"}, json.RawMessage("null")},
		{"downgrade", []string{"schema_version"}, json.RawMessage("2")},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := editRuntimePolicyField(t, payload, test.path, test.value)
			if err := os.WriteFile(path, changed, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadRuntimeConfig(path); err == nil {
				t.Fatal("invalid view config admitted")
			}
		})
	}
}
