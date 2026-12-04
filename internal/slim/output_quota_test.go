package slim

import (
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/outputquota"
	"mydocker/internal/shim"
)

// TestOutputQuotaLaunchBindingUsesOriginalIntent verifies the production config
// constructor binds immutable quota in both bootstrap and wrapper hashes while
// the independent cgroup receipt retains its original controller-only bytes.
func TestOutputQuotaLaunchBindingUsesOriginalIntent(t *testing.T) {
	owner := testOwner(t, "quota-create", operation.TargetContainer, "quota-container")
	paths, err := deriveArtifactPaths(t.TempDir(), owner)
	if err != nil {
		t.Fatal(err)
	}
	request := InitLaunch{Owner: owner, SandboxID: "quota-sandbox", AttemptID: "quota-attempt", Paths: paths, Process: domain.ProcessSpec{Argv: []string{"/bin/true"}}}
	request.Cgroup = fakeCgroupReceipt(t, owner, "attempt_cgroup", request.SandboxID, request.AttemptID)
	cgroupBefore, _ := json.Marshal(request.Cgroup)
	legacyBootstrap, err := initBootstrapEvidence(request)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := prepareInitRuntimeConfig(request, legacyBootstrap)
	if err != nil {
		t.Fatal(err)
	}
	legacyBytes, _ := json.Marshal(legacy)
	if strings.Contains(string(legacyBytes), "output_quota") || strings.Contains(string(legacyBytes), "output_spool") {
		t.Fatal("nil vocabulary leaked")
	}
	n := outputquota.MinSpoolBytes
	request.OutputSpoolLimitBytes = &n
	bootstrap, err := initBootstrapEvidence(request)
	if err != nil || bootstrap == legacyBootstrap {
		t.Fatal("bootstrap failed to bind quota")
	}
	config, err := prepareInitRuntimeConfig(request, bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if config.SchemaVersion != shim.OutputQuotaRuntimeConfigVersion || config.EffectiveOutputQuota == nil || config.EffectiveOutputQuota.MaxSpoolBytes != n {
		t.Fatal("production config lost quota")
	}
	config.WrapperEvidence, err = shim.RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	old := config.WrapperEvidence
	n++
	if *config.OutputSpoolLimitBytes != outputquota.MinSpoolBytes {
		t.Fatal("launch config aliases request")
	}
	changedBootstrap, _ := initBootstrapEvidence(request)
	changed, err := prepareInitRuntimeConfig(request, changedBootstrap)
	if err != nil {
		t.Fatal(err)
	}
	newDigest, _ := shim.RuntimeConfigEvidence(changed)
	if newDigest == old {
		t.Fatal("changed limit preserved wrapper hash")
	}
	cgroupAfter, _ := json.Marshal(request.Cgroup)
	if string(cgroupBefore) != string(cgroupAfter) {
		t.Fatal("output was represented as cgroup enforcement")
	}
}
