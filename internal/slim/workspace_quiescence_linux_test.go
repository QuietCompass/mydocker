//go:build linux

package slim

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/provider"
)

// quiescenceTestProcesses adds explicit instance-exit evidence to the legacy
// fake, making it impossible for the verifier to silently fall back to Present.
type quiescenceTestProcesses struct {
	*fakeKeeperProcessRuntime
	exitErr error
}

// workspaceProcessExited supplies exact fake exit and rejects altered expected identity.
func (runtime *quiescenceTestProcesses) workspaceProcessExited(ctx context.Context, expected isolation.ProcessEvidence) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if expected != runtime.evidence {
		return false, errors.New("wrong fake process instance")
	}
	return !runtime.present, runtime.exitErr
}

// quiescenceTestReader replaces only read-only kernel facts; inherited namespace
// methods are inert and the test never opens procfs or a real cgroup.
type quiescenceTestReader struct {
	*workspaceTestNamespaces
	identity                      provider.WorkspaceCgroupIdentity
	boot                          string
	reads, identityReads          int
	driftAt                       int
	readErr, bootErr, identityErr error
	onRead                        func()
}

// workspaceCgroupIdentity can inject a late same-path replacement after earlier
// observations succeeded, proving the caller compares independently held identity.
func (reader *quiescenceTestReader) workspaceCgroupIdentity(int) (provider.WorkspaceCgroupIdentity, error) {
	reader.identityReads++
	value := reader.identity
	if reader.driftAt > 0 && reader.identityReads >= reader.driftAt {
		value.Inode++
	}
	return value, reader.identityErr
}

// workspaceQuiescenceBootID returns an explicit same-boot fact or injected read failure.
func (reader *quiescenceTestReader) workspaceQuiescenceBootID() (string, error) {
	return reader.boot, reader.bootErr
}

// workspaceCgroupEmpty records complete-read attempts and exposes late mutation or cancellation.
func (reader *quiescenceTestReader) workspaceCgroupEmpty(int) error {
	reader.reads++
	if reader.onRead != nil {
		reader.onRead()
	}
	return reader.readErr
}

// quiescenceTestCgroups creates inert independently closed handles to test every
// path reopen and descriptor close boundary without changing the host hierarchy.
type quiescenceTestCgroups struct {
	workspaceTestCgroup
	opens, closes     int
	openErr, closeErr error
}

// OpenAttempt records each named-path reopen and returns only an inert descriptor token.
func (groups *quiescenceTestCgroups) OpenAttempt(ctx context.Context, _ domain.SandboxID, _ domain.AttemptID) (cgroupv2.DirectoryHandle, error) {
	groups.opens++
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if groups.openErr != nil {
		return nil, groups.openErr
	}
	return &quiescenceTestHandle{groups: groups, fd: uintptr(100 + groups.opens)}, nil
}

// quiescenceTestHandle tracks balanced lifetime without owning a kernel descriptor.
type quiescenceTestHandle struct {
	groups *quiescenceTestCgroups
	fd     uintptr
}

// Fd supplies a synthetic number consumed exclusively by the injected reader.
func (handle *quiescenceTestHandle) Fd() uintptr { return handle.fd }

// Close counts each cleanup and propagates an injected close failure to the verifier.
func (handle *quiescenceTestHandle) Close() error {
	handle.groups.closes++
	return handle.groups.closeErr
}

// TestWorkspaceQuiescenceNeedsExactExitAndCgroupIdentity rejects false emptiness,
// foreign cgroup identity, another boot, cancellation and every cleanup read failure.
func TestWorkspaceQuiescenceNeedsExactExitAndCgroupIdentity(t *testing.T) {
	for _, scenario := range []string{"success", "live init", "foreign cgroup", "late replacement", "late final replacement", "other boot", "boot read failure", "cgroup read failure", "identity read failure", "open failure", "close failure", "revived init", "cancelled", "wrong receipt", "substituted process reference", "live identity drift", "legacy Present only"} {
		t.Run(scenario, func(t *testing.T) {
			launcher, request, _, plan := workspaceSlimFixture(t)
			processes := launcher.processes.(*fakeKeeperProcessRuntime)
			processes.present = false
			exitReader := &quiescenceTestProcesses{fakeKeeperProcessRuntime: processes}
			launcher.processes = exitReader
			expected := provider.WorkspaceCgroupIdentity{Device: 2, Inode: 301, MountID: 10}
			reader := &quiescenceTestReader{workspaceTestNamespaces: launcher.namespaces.(*workspaceTestNamespaces), identity: expected, boot: request.Process.ProcessEvidence.BootID}
			groups := &quiescenceTestCgroups{}
			launcher.namespaces = reader
			launcher.cgroups = groups
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch scenario {
			case "live init":
				processes.present = true
			case "foreign cgroup":
				expected.Inode++
			case "late replacement":
				reader.driftAt = 2
			case "late final replacement":
				reader.driftAt = 5
			case "other boot":
				reader.boot = "another-boot"
			case "boot read failure":
				reader.bootErr = errors.New("boot read failed")
			case "cgroup read failure":
				reader.readErr = errors.New("cgroup populated")
			case "identity read failure":
				reader.identityErr = errors.New("statx failed")
			case "open failure":
				groups.openErr = errors.New("open failed")
			case "close failure":
				groups.closeErr = errors.New("close failed")
			case "revived init":
				reader.onRead = func() { processes.present = true }
			case "cancelled":
				reader.onRead = cancel
			case "wrong receipt":
				plan.Cgroup.EvidenceSHA256 = strings.Repeat("0", 64)
			case "substituted process reference":
				request.Process.ProcessEvidence.StartTime++
			case "live identity drift":
				exitReader.exitErr = errors.New("same instance changed cgroup")
			case "legacy Present only":
				launcher.processes = processes
			}
			err := launcher.VerifyWorkspaceAttemptQuiescent(ctx, plan, request.Process, expected)
			if scenario == "success" {
				if err != nil || groups.opens != 2 || groups.closes != 2 || reader.reads != 3 {
					t.Fatalf("complete quiescence reads=%d open/close=%d/%d: %v", reader.reads, groups.opens, groups.closes, err)
				}
			} else if err == nil {
				t.Fatal("unsafe quiescence accepted")
			}
			if groups.openErr == nil && groups.closes > groups.opens {
				t.Fatal("closed unowned handles")
			}
			if processes.signalCalls != 0 || processes.restoreCalls != 0 {
				t.Fatal("read-only quiescence signalled or adopted a process")
			}
		})
	}
}

// TestWorkspaceQuiescenceRejectsIncompleteKernelValues verifies that an empty
// member list cannot override nonzero hierarchical facts or malformed counters.
func TestWorkspaceQuiescenceRejectsIncompleteKernelValues(t *testing.T) {
	for _, sample := range []struct {
		name, value string
		valid       bool
	}{
		{"cgroup.procs", "", true}, {"cgroup.procs", "12\n", false},
		{"pids.current", "0\n", true}, {"pids.current", "1\n", false}, {"pids.current", "", false},
		{"cgroup.events", "populated 0\nfrozen 0\n", true}, {"cgroup.events", "populated 0\nfrozen 1\n", true},
		{"cgroup.events", "populated 1\nfrozen 0\n", false}, {"cgroup.events", "populated 0\n", false},
		{"cgroup.events", "populated 0\nfrozen 0\npopulated 0\n", false},
		{"cgroup.events", "populated 0\nfrozen x\n", false}, {"cgroup.events", "unknown 0\nfrozen 0\n", false},
	} {
		if err := validateWorkspaceQuiescenceValue(sample.name, []byte(sample.value)); (err == nil) != sample.valid {
			t.Fatalf("%s %q valid=%v: %v", sample.name, sample.value, sample.valid, err)
		}
	}
}

// TestWorkspaceQuiescenceFDReadsAreBoundedAndNoFollow exercises production
// descriptor-relative readers on ordinary temporary files, without any cgroup syscall.
func TestWorkspaceQuiescenceFDReadsAreBoundedAndNoFollow(t *testing.T) {
	for _, scenario := range []string{"empty", "child", "symlink", "oversized", "missing", "populated"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			for name, value := range map[string]string{"cgroup.procs": "", "pids.current": "0\n", "cgroup.events": "populated 0\nfrozen 0\n"} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "child":
				if err := os.Mkdir(filepath.Join(root, "child"), 0700); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Remove(filepath.Join(root, "cgroup.procs")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("pids.current", filepath.Join(root, "cgroup.procs")); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				if err := os.WriteFile(filepath.Join(root, "cgroup.procs"), []byte(strings.Repeat(" ", 65537)), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing":
				if err := os.Remove(filepath.Join(root, "cgroup.events")); err != nil {
					t.Fatal(err)
				}
			case "populated":
				if err := os.WriteFile(filepath.Join(root, "pids.current"), []byte("1\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			directory, err := os.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			err = (systemNamespaceRuntime{}).workspaceCgroupEmpty(int(directory.Fd()))
			closeErr := directory.Close()
			if closeErr != nil {
				t.Fatal(closeErr)
			}
			if (err == nil) != (scenario == "empty") {
				t.Fatalf("scenario %s: %v", scenario, err)
			}
		})
	}
}
