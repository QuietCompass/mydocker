//go:build linux

package shim

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestPID1WorkspaceMismatchPrecedesDNS proves the immutable constructor fence
// runs before filesystem effects and never closes the borrowed owner descriptor.
func TestPID1WorkspaceMismatchPrecedesDNS(t *testing.T) {
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	sentinel := filepath.Join(dir, dnsMountSourceName)
	if err := os.WriteFile(sentinel, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	_, request := testWorkspaceRootfsRequest(t, true)
	p, err := NewPID1RootfsPreparerWithWorkspace(fd, *request.Workspace, request.RootfsView)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"legacy entry", "devpts entry", "workspace downgrade", "changed binding", "changed plan"} {
		t.Run(scenario, func(t *testing.T) {
			r := request.Clone()
			var got error
			switch scenario {
			case "legacy entry":
				got = p.PrepareRootfs(r)
			case "devpts entry":
				_, got = p.PrepareRootfsView(r)
			case "workspace downgrade":
				_, _, got = p.PrepareWorkspaceRootfs(testRootfsRequest())
			case "changed binding":
				r.Workspace.Source.Data.Generation++
				r.WorkspaceBindingSHA256, _ = r.Workspace.EvidenceDigest()
				r.ConfigurationSHA256, _ = RootfsConfigurationDigestWithWorkspace(r.DNS, r.RootfsView, r.Workspace)
				_, _, got = p.PrepareWorkspaceRootfs(r)
			case "changed plan":
				r.RootfsView = nil
				r.RootfsViewSHA256 = ""
				r.ConfigurationSHA256, _ = RootfsConfigurationDigestWithWorkspace(r.DNS, nil, r.Workspace)
				_, _, got = p.PrepareWorkspaceRootfs(r)
			}
			if got == nil || strings.Contains(got.Error(), "resolv.conf") {
				t.Fatalf("mismatch reached DNS: %v", got)
			}
			data, err := os.ReadFile(sentinel)
			if err != nil || string(data) != "foreign" {
				t.Fatal("foreign DNS source changed")
			}
			var stat unix.Stat_t
			if err := unix.Fstat(fd, &stat); err != nil {
				t.Fatal("borrowed owner descriptor closed")
			}
		})
	}
}
