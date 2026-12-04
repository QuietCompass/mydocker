package security

import (
	"strings"
	"testing"
)

// TestExecutorExternalAppArmorControlDenial keeps the old source unchanged and
// refuses any mutation of the actual E/A/C oldroot exclusion, even with a new
// self-consistent source hash. It does not install or execute an LSM policy.
func TestExecutorExternalAppArmorControlDenial(t *testing.T) {
	scope := strings.Repeat("a", 64)
	legacy, err := ResolveExecutorAppArmor(scope, 65532, 65532)
	if err != nil {
		t.Fatal(err)
	}
	external, err := ResolveExecutorAppArmorExternal(scope, 65532, 65532)
	if err != nil || external.Validate() != nil {
		t.Fatal(err)
	}
	if legacy.Profile != ExecutorAppArmorV1 || legacy.SchemaVersion != 1 || strings.Contains(legacy.Source, "control{,/**}") || strings.Contains(legacy.Source, "application.json") {
		t.Fatal("old fixed source changed")
	}
	if external.SchemaVersion != 2 || external.ExecutorProfile == legacy.ExecutorProfile || strings.Count(external.Source, "deny /run/mydocker-executor/control{,/**} rwklmx,") != 2 || !strings.Contains(external.Source, "/run/mydocker-executor/application.json r,") || !strings.Contains(external.Source, "deny /run/mydocker-executor{,/**} rwklmx,") {
		t.Fatal("external boundary absent")
	}
	for _, changed := range []string{
		strings.Replace(external.Source, "  deny /run/mydocker-executor/control{,/**} rwklmx,\n", "", 1),
		strings.Replace(external.Source, "application.json r,", "application.json rw,", 1),
		strings.Replace(external.Source, "control{,/**}", "control/**", 1),
	} {
		bad := external
		bad.Source = changed
		bad.SourceSHA256 = executorAppArmorHash([]byte(changed))
		if bad.Validate() == nil {
			t.Fatal("changed policy authorized itself")
		}
	}
}
