//go:build linux

package shim

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/isolation"
	"mydocker/internal/rootfsview"
)

// TestPID1RootfsViewPreparerRejectsMismatchBeforeDNS proves mode and launch
// plan validation precede even an exclusive DNS-file creation attempt. A foreign
// sentinel would produce EEXIST if validation accidentally moved after I/O.
func TestPID1RootfsViewPreparerRejectsMismatchBeforeDNS(t *testing.T) {
	root := t.TempDir()
	directoryFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(directoryFD)
	sentinel := filepath.Join(root, dnsMountSourceName)
	if err := os.WriteFile(sentinel, []byte("unrelated DNS source"), 0600); err != nil {
		t.Fatal(err)
	}
	request := testRootfsViewRequest(t)
	for _, scenario := range []string{"legacy ignores view", "legacy cannot return view", "view cannot downgrade", "view requires v2 request", "changed expected plan"} {
		t.Run(scenario, func(t *testing.T) {
			preparer := NewPID1RootfsPreparer(directoryFD)
			if strings.HasPrefix(scenario, "view ") || scenario == "changed expected plan" {
				preparer, err = NewPID1RootfsPreparerWithView(directoryFD, *request.RootfsView)
				if err != nil {
					t.Fatal(err)
				}
			}
			var prepareErr error
			var evidence isolation.RootfsViewEvidence
			switch scenario {
			case "legacy ignores view":
				prepareErr = preparer.PrepareRootfs(request.Clone())
			case "legacy cannot return view":
				evidence, prepareErr = preparer.PrepareRootfsView(request.Clone())
			case "view cannot downgrade":
				prepareErr = preparer.PrepareRootfs(testRootfsRequest())
			case "view requires v2 request":
				evidence, prepareErr = preparer.PrepareRootfsView(testRootfsRequest())
			case "changed expected plan":
				preparer.expectedView.PTYLimit++
				evidence, prepareErr = preparer.PrepareRootfsView(request.Clone())
			}
			if prepareErr == nil || !strings.Contains(prepareErr.Error(), "view") || strings.Contains(prepareErr.Error(), "resolv.conf") ||
				!reflect.DeepEqual(evidence, isolation.RootfsViewEvidence{}) {
				t.Fatalf("mismatch reached DNS or returned proof: %+v, %v", evidence, prepareErr)
			}
			if contents, err := os.ReadFile(sentinel); err != nil || string(contents) != "unrelated DNS source" {
				t.Fatalf("mismatch changed unrelated DNS source: %q, %v", contents, err)
			}
			var stat unix.Stat_t
			if err := unix.Fstat(directoryFD, &stat); err != nil {
				t.Fatalf("preparer closed borrowed directory: %v", err)
			}
		})
	}
}

// TestNewPID1RootfsPreparerWithViewBindsIndependentValidatedIntent checks only
// constructor validation and cloning; it never invokes a rootfs preparation.
func TestNewPID1RootfsPreparerWithViewBindsIndependentValidatedIntent(t *testing.T) {
	plan, err := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	if err != nil {
		t.Fatal(err)
	}
	if preparer, err := NewPID1RootfsPreparerWithView(2, plan); err == nil || preparer != nil {
		t.Fatalf("stdio used as directory authority: %v, %v", preparer, err)
	}
	changed := plan.Clone()
	changed.PTYLimit++
	if preparer, err := NewPID1RootfsPreparerWithView(900, changed); err == nil || preparer != nil {
		t.Fatalf("invalid fixed plan accepted: %v, %v", preparer, err)
	}
	preparer, err := NewPID1RootfsPreparerWithView(900, plan)
	if err != nil {
		t.Fatal(err)
	}
	plan.PTYLimit++
	if preparer.expectedView == nil || preparer.expectedView.PTYLimit != 32 {
		t.Fatal("constructor retained mutable caller plan")
	}
}
