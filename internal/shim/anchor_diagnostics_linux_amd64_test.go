//go:build linux && amd64

package shim

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestAnchorResourceSnapshotRetainsIndependentFacts checks all five child
// namespace paths and actual cgroup text, including partial observer failures;
// it never reads a running process or opens a host namespace.
func TestAnchorResourceSnapshotRetainsIndependentFacts(t *testing.T) {
	for _, scenario := range []string{"all facts", "missing mount", "close error with inode", "zero inode", "cgroup read failure", "invalid PID"} {
		t.Run(scenario, func(t *testing.T) {
			var calls []string
			pid := 77
			if scenario == "invalid PID" {
				pid = 1
			}
			namespaces, cgroup, err := readCommandAnchorResourceSnapshot(pid, func(path string) (uint64, error) {
				calls = append(calls, path)
				if strings.HasSuffix(path, "/mnt") {
					switch scenario {
					case "missing mount":
						return 0, errors.New("open failed")
					case "close error with inode":
						return 102, errors.New("close failed")
					case "zero inode":
						return 0, nil
					}
				}
				return uint64(100 + len(calls)), nil
			}, func(path string) ([]byte, error) {
				calls = append(calls, path)
				if scenario == "cgroup read failure" {
					return []byte("0::/partial"), errors.New("read failed")
				}
				return []byte("0::/original-attempt\n"), nil
			})
			if scenario == "invalid PID" {
				if err == nil || len(calls) != 0 {
					t.Fatal("invalid PID reached observer")
				}
				return
			}
			want := []string{"/proc/77/ns/pid", "/proc/77/ns/mnt", "/proc/77/ns/uts", "/proc/77/ns/ipc", "/proc/77/ns/net", "/proc/77/cgroup"}
			if !reflect.DeepEqual(calls, want) || (err == nil) != (scenario == "all facts") {
				t.Fatalf("calls %v, error %v", calls, err)
			}
			if namespaces["pid"] != 101 || namespaces["net"] != 105 {
				t.Fatal("independent facts lost after partial failure")
			}
			if scenario == "missing mount" || scenario == "zero inode" {
				if _, present := namespaces["mnt"]; present {
					t.Fatal("invented missing namespace")
				}
			}
			if scenario == "close error with inode" && namespaces["mnt"] != 102 {
				t.Fatal("observed inode discarded on close error")
			}
			if scenario == "cgroup read failure" {
				if cgroup != "0::/partial" {
					t.Fatal("raw partial error bytes lost")
				}
			} else if cgroup != "0::/original-attempt\n" {
				t.Fatal("cgroup replaced by planned value")
			}
		})
	}
}

// TestAnchorDiagnosticNamespaceRejectsOrdinaryStandin exercises only an ordinary
// temporary file and verifies a plausible filename cannot impersonate nsfs.
func TestAnchorDiagnosticNamespaceRejectsOrdinaryStandin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pid")
	if err := os.WriteFile(path, []byte("pid:[123]"), 0600); err != nil {
		t.Fatal(err)
	}
	if inode, err := anchorDiagnosticNamespace(path); err == nil || inode != 0 {
		t.Fatal("ordinary namespace stand-in accepted")
	}
}

// TestAnchorDiagnosticEvidenceCopiesNamespaceMap prevents a caller's diagnostic
// edits from changing retained birth evidence or granting mutable authority.
func TestAnchorDiagnosticEvidenceCopiesNamespaceMap(t *testing.T) {
	session := &CommandAnchorBirth{evidence: CommandAnchorBirthEvidence{FinalSnapshot: &CommandAnchorExecSnapshot{Namespaces: map[string]uint64{"pid": 123}, Descriptors: []CommandAnchorDescriptor{{Number: 0, Inode: 10}}}}}
	copy := session.Evidence()
	copy.FinalSnapshot.Namespaces["pid"] = 456
	copy.FinalSnapshot.Descriptors[0].Inode = 11
	if session.Evidence().FinalSnapshot.Namespaces["pid"] != 123 || session.Evidence().FinalSnapshot.Descriptors[0].Inode != 10 {
		t.Fatal("diagnostic copy mutated original evidence")
	}
}
