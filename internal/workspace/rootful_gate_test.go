//go:build linux && amd64

package workspace

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"mydocker/internal/isolation"
)

const (
	workspaceRootfulAttestation = "I_UNDERSTAND_MYDOCKER_MUTATES_THIS_DISPOSABLE_VM"
	workspaceRootfulMarkerName  = ".mydocker-rootful-test-root"
	workspaceRootfulMarkerText  = "mydocker disposable rootful test root\n"
)

// workspaceRootfulEnvironment carries declared provenance and exact fresh paths;
// parsing it never looks up a path or authorizes mutation by itself.
type workspaceRootfulEnvironment struct {
	WorkRoot      string `json:"work_root"`
	RunRoot       string `json:"run_root"`
	CgroupRoot    string `json:"cgroup_root"`
	VMUUID        string `json:"vm_uuid"`
	Candidate     string `json:"declared_candidate_commit"`
	RunID         string `json:"run_id"`
	EnvironmentID string `json:"environment_id"`
}

// loadWorkspaceRootfulEnvironment requires the existing three opt-ins plus a
// canonical fresh direct child and exact VM identity before any filesystem probe.
func loadWorkspaceRootfulEnvironment(lookup func(string) (string, bool)) (workspaceRootfulEnvironment, bool, error) {
	var environment workspaceRootfulEnvironment
	if lookup == nil {
		return environment, false, errors.New("nil rootful environment lookup")
	}
	enabled, _ := lookup("MYDOCKER_ROOTFUL_TEST")
	if enabled == "" {
		return environment, false, nil
	}
	if enabled != "1" {
		return environment, false, errors.New("MYDOCKER_ROOTFUL_TEST must equal 1")
	}
	allow, _ := lookup("MYDOCKER_ALLOW_PRIVILEGED_TEST")
	disposable, _ := lookup("MYDOCKER_DISPOSABLE_ENVIRONMENT")
	if err := isolation.ValidatePrivilegedTest(isolation.PreflightConfig{ForPrivilegedTest: true, AllowPrivilegedTest: allow == "1", DisposableEnvironment: disposable == workspaceRootfulAttestation}); err != nil {
		return environment, false, err
	}
	fields := map[string]*string{
		"MYDOCKER_ROOTFUL_WORK_ROOT":          &environment.WorkRoot,
		"MYDOCKER_WORKSPACE_ROOTFUL_RUN_ROOT": &environment.RunRoot,
		"MYDOCKER_ROOTFUL_CGROUP_ROOT":        &environment.CgroupRoot,
		"MYDOCKER_WORKSPACE_VM_UUID":          &environment.VMUUID,
		"MYDOCKER_WORKSPACE_CANDIDATE_COMMIT": &environment.Candidate,
		"MYDOCKER_WORKSPACE_RUN_ID":           &environment.RunID,
		"MYDOCKER_WORKSPACE_ENVIRONMENT_ID":   &environment.EnvironmentID,
	}
	for name, destination := range fields {
		value, ok := lookup(name)
		if !ok || value == "" {
			return environment, false, fmt.Errorf("%s is required", name)
		}
		*destination = value
	}
	for _, path := range []string{environment.WorkRoot, environment.RunRoot, environment.CgroupRoot} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, '\x00') {
			return environment, false, errors.New("rootful paths must be canonical absolute non-root paths")
		}
	}
	if filepath.Dir(environment.RunRoot) != environment.WorkRoot || !strings.HasPrefix(filepath.Base(environment.RunRoot), "m5w-run-") {
		return environment, false, errors.New("workspace run must be a fresh m5w-run- direct child of work root")
	}
	if !strings.HasPrefix(environment.CgroupRoot, "/sys/fs/cgroup/") || !strings.HasPrefix(filepath.Base(environment.CgroupRoot), "mydocker-rootful-test-") {
		return environment, false, errors.New("cgroup root must use the dedicated disposable-test boundary")
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(environment.VMUUID) || environment.VMUUID == "00000000-0000-0000-0000-000000000000" {
		return environment, false, errors.New("VM UUID must be an explicit nonzero lowercase DMI UUID")
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(environment.Candidate) {
		return environment, false, errors.New("candidate commit must be 40 lowercase hex digits")
	}
	for _, id := range []string{environment.RunID, environment.EnvironmentID} {
		if !regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,127}$`).MatchString(id) {
			return environment, false, errors.New("run and environment IDs must be bounded lowercase run identifiers")
		}
	}
	return environment, true, nil
}

// TestWorkspaceRootfulGateFailsClosed tests only supplied strings; no branch
// consults host credentials, performs ext4 ioctl, creates a file or starts a process.
func TestWorkspaceRootfulGateFailsClosed(t *testing.T) {
	valid := map[string]string{
		"MYDOCKER_ROOTFUL_TEST": "1", "MYDOCKER_ALLOW_PRIVILEGED_TEST": "1", "MYDOCKER_DISPOSABLE_ENVIRONMENT": workspaceRootfulAttestation,
		"MYDOCKER_ROOTFUL_WORK_ROOT": "/mrt", "MYDOCKER_WORKSPACE_ROOTFUL_RUN_ROOT": "/mrt/m5w-run-one", "MYDOCKER_ROOTFUL_CGROUP_ROOT": "/sys/fs/cgroup/mydocker-rootful-test-workspace",
		"MYDOCKER_WORKSPACE_VM_UUID": "12345678-1234-1234-1234-123456789abc", "MYDOCKER_WORKSPACE_CANDIDATE_COMMIT": strings.Repeat("a", 40),
		"MYDOCKER_WORKSPACE_RUN_ID": "workspace-one", "MYDOCKER_WORKSPACE_ENVIRONMENT_ID": "ubuntu-24.04-kvm-one",
	}
	tests := []struct {
		name, key, value   string
		enabled, wantError bool
	}{
		{"valid", "", "", true, false}, {"disabled", "MYDOCKER_ROOTFUL_TEST", "", false, false},
		{"bad-enable", "MYDOCKER_ROOTFUL_TEST", "yes", false, true}, {"missing-allow", "MYDOCKER_ALLOW_PRIVILEGED_TEST", "", false, true},
		{"missing-attestation", "MYDOCKER_DISPOSABLE_ENVIRONMENT", "", false, true}, {"missing-root", "MYDOCKER_ROOTFUL_WORK_ROOT", "", false, true},
		{"root-path", "MYDOCKER_ROOTFUL_WORK_ROOT", "/", false, true}, {"noncanonical", "MYDOCKER_ROOTFUL_WORK_ROOT", "/mrt/.", false, true},
		{"relative", "MYDOCKER_WORKSPACE_ROOTFUL_RUN_ROOT", "m5w-run-one", false, true}, {"parent-traversal", "MYDOCKER_WORKSPACE_ROOTFUL_RUN_ROOT", "/mrt/../m5w-run-one", false, true},
		{"outside-root", "MYDOCKER_WORKSPACE_ROOTFUL_RUN_ROOT", "/tmp/m5w-run-one", false, true}, {"wrong-prefix", "MYDOCKER_WORKSPACE_ROOTFUL_RUN_ROOT", "/mrt/ordinary", false, true},
		{"nested-run", "MYDOCKER_WORKSPACE_ROOTFUL_RUN_ROOT", "/mrt/nested/m5w-run-one", false, true}, {"nul", "MYDOCKER_ROOTFUL_WORK_ROOT", "/mrt\x00", false, true},
		{"cgroup-host-root", "MYDOCKER_ROOTFUL_CGROUP_ROOT", "/sys/fs/cgroup", false, true}, {"wrong-cgroup", "MYDOCKER_ROOTFUL_CGROUP_ROOT", "/sys/fs/cgroup/ordinary", false, true},
		{"missing-vm", "MYDOCKER_WORKSPACE_VM_UUID", "", false, true}, {"zero-vm", "MYDOCKER_WORKSPACE_VM_UUID", "00000000-0000-0000-0000-000000000000", false, true},
		{"bad-commit", "MYDOCKER_WORKSPACE_CANDIDATE_COMMIT", "working-tree", false, true}, {"bad-run-id", "MYDOCKER_WORKSPACE_RUN_ID", "../run", false, true},
		{"bad-environment-id", "MYDOCKER_WORKSPACE_ENVIRONMENT_ID", "one\ntwo", false, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			lookup := func(name string) (string, bool) {
				if name == test.key {
					return test.value, true
				}
				value, ok := valid[name]
				return value, ok
			}
			_, enabled, err := loadWorkspaceRootfulEnvironment(lookup)
			if enabled != test.enabled || (err != nil) != test.wantError {
				t.Fatalf("enabled=%v error=%v", enabled, err)
			}
		})
	}
	if _, _, err := loadWorkspaceRootfulEnvironment(nil); err == nil {
		t.Fatal("nil lookup accepted")
	}
}
