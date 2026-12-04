//go:build mydocker_rootful && linux && amd64

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestQuotaExecutorOptInRejectsBeforeEffects exercises only argument admission;
// no branch can reach AppArmor, mounts, cgroups, child creation or quota effects.
func TestQuotaExecutorOptInRejectsBeforeEffects(t *testing.T) {
	for _, kind := range []string{"missing", "role", "relative-output", "uuid", "prepare-enable", "prepare-plan", "native-disabled", "native-environment", "native-parser", "native-shim"} {
		t.Run(kind, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "never-created")
			args := []string{"quota-executor-native", "--out", out, "--vm-uuid", "cc63345a-a763-42a4-bcb4-c615fe898c41", "--plan", "/never-opened-plan", "--enable-native"}
			t.Setenv("MYDOCKER_QUOTA_EXECUTOR_NATIVE", "disposable-kvm-fixed-executor-quota-v1")
			switch kind {
			case "missing":
				args = nil
			case "role":
				args = []string{"arbitrary"}
			case "relative-output":
				args[2] = "relative"
			case "uuid":
				args[4] = "invalid"
			case "prepare-enable":
				args[0] = "quota-executor-prepare"
			case "prepare-plan":
				args[0] = "quota-executor-prepare"
				args = args[:len(args)-1]
			case "native-disabled":
				args = args[:len(args)-1]
			case "native-environment":
				t.Setenv("MYDOCKER_QUOTA_EXECUTOR_NATIVE", "")
			case "native-parser":
				args = append(args, "--parser", "/never-opened-parser")
			case "native-shim":
				args = append(args, "--shim", "/never-opened-shim")
			}
			if err := quotaExecutorEntry(args); err == nil {
				t.Fatal("unadmitted native entry accepted")
			}
			if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("argument rejection created evidence or resources", err)
			}
		})
	}
}
