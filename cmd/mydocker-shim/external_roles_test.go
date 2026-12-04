package main

import (
	"reflect"
	"testing"

	"mydocker/internal/shim"
)

// TestExternalExecutorRoleDispatch checks the role strings emitted by the
// actual parent against their handlers without entering privileged bootstrap.
func TestExternalExecutorRoleDispatch(t *testing.T) {
	for role, want := range map[string]func(string) error{
		"bootstrap-external-executor":         shim.RunExternalExecutorBootstrap,
		"bootstrap-external-executor-guard":   shim.RunExternalExecutorGuardBootstrap,
		"trusted-external-executor-guard":     shim.RunTrustedExternalExecutorGuard,
		"bootstrap-external-executor-command": shim.RunExternalExecutorCommandBootstrap,
	} {
		got, ok := executorSessionRoles[role]
		if !ok || !got.lockThread || got.run == nil || reflect.ValueOf(got.run).Pointer() != reflect.ValueOf(want).Pointer() {
			t.Errorf("missing locked bootstrap handler for %q", role)
		}
	}
	if _, ok := executorSessionRoles["trusted-external-executor-command"]; ok {
		t.Error("a fixed command role would replace the approved application executable")
	}
}
