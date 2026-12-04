//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/isolation"
	clientapi "mydocker/pkg/client"
)

// validateRootfulM5StressSocketPaths checks exact API and longest owner socket
// paths before any test mutation, in addition to the shared eight-byte root rule.
func validateRootfulM5StressSocketPaths(runRoot, runtimeRoot string) error {
	for _, path := range []string{filepath.Join(runRoot, "socket", "api.sock"), filepath.Join(runtimeRoot, "owners", strings.Repeat("a", 64), "control.sock")} {
		if len(path) >= 108 {
			return fmt.Errorf("stress socket exceeds Linux pathname capacity: %s", path)
		}
	}
	return nil
}

// rootfulM5StressFinalHistory retains all immutable history and strong process
// identities, but only the continuously held keeper's namespace IDs remain live
// cleanup evidence. Callers must prove every Attempt namespace absent immediately
// after Delete and before the next Create; released nsfs inode numbers can be reused.
func rootfulM5StressFinalHistory(history []rootfulM5OwnerHistory) []rootfulM5OwnerHistory {
	result := append([]rootfulM5OwnerHistory(nil), history...)
	for index := 1; index < len(result); index++ {
		result[index].namespaces = nil
	}
	return result
}

// cleanupRootfulM5Stress records every failure while using only public cleanup.
// Daemon start/stop each get a fresh deadline, including failed startup cleanup;
// a canceled scenario context can never skip the final daemon Wait.
func cleanupRootfulM5Stress(t *testing.T, scenario *rootfulM5Scenario, root string, cleaned bool) {
	t.Helper()
	if cleaned {
		return
	}
	harness := scenario.harness
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := harness.Stop(ctx); err != nil {
			t.Errorf("stress failure daemon Stop: %v", err)
		}
		if payload, err := os.ReadFile(harness.config.statePath); err == nil {
			if err := os.WriteFile(filepath.Join(root, "failure-cleanup-state.raw.json"), payload, 0600); err != nil {
				t.Errorf("retain stress cleanup state: %v", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("read stress cleanup state: %v", err)
		}
	}()
	if harness.Client() == nil && harness.done != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := harness.Stop(ctx)
		cancel()
		if err != nil {
			t.Errorf("finish failed stress startup: %v", err)
		}
		if harness.done != nil {
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if harness.Client() == nil {
		if err := harness.Start(ctx); err != nil {
			t.Errorf("restart stress daemon for cleanup: %v", err)
			return
		}
	}
	client := harness.Client()
	if scenario.container != "" {
		if container, err := client.GetContainer(ctx, scenario.container); err == nil {
			if container.Container.Status.Phase == "running" {
				if _, err := killM5Container(ctx, client.KillContainer, client.WaitContainer, scenario.ops.killContainer, scenario.container, scenario.attempt, v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}, t.Logf); err != nil {
					t.Errorf("stress cleanup KillContainer: %v", err)
				}
			}
			if _, err := client.DeleteContainer(ctx, scenario.ops.deleteContainer, scenario.container); err != nil {
				t.Errorf("stress cleanup DeleteContainer: %v", err)
			}
		} else if clientapi.CodeOf(err) != v1.CodeNotFound {
			t.Errorf("stress cleanup GetContainer: %v", err)
		}
	}
	if _, err := client.GetSandbox(ctx, scenario.sandbox); err == nil {
		if _, err := client.StopSandbox(ctx, scenario.ops.stopSandbox, scenario.sandbox); err != nil {
			t.Errorf("stress cleanup StopSandbox: %v", err)
		}
		if _, err := client.DeleteSandbox(ctx, scenario.ops.deleteSandbox, scenario.sandbox); err != nil {
			t.Errorf("stress cleanup DeleteSandbox: %v", err)
		}
	} else if clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Errorf("stress cleanup GetSandbox: %v", err)
	}
}

// TestM5StressReleasedNamespaceReuse uses a fake proc tree to show that an old
// Attempt namespace inode reused by an unrelated process is not a current leak;
// a still-referenced keeper namespace remains a hard failure. No kernel mutations run.
func TestM5StressReleasedNamespaceReuse(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "123", "task", "123", "ns")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(filepath.Dir(directory), "fd"), 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "mnt")
	if err := os.Symlink("mnt:[222]", link); err != nil {
		t.Fatal(err)
	}
	history := []rootfulM5OwnerHistory{
		{namespaces: []isolation.NamespaceEvidence{{Type: isolation.NamespaceMount, Inode: 111}}},
		{namespaces: []isolation.NamespaceEvidence{{Type: isolation.NamespaceMount, Inode: 222}}},
	}
	final := rootfulM5StressFinalHistory(history)
	if len(history[1].namespaces) != 1 || len(final[1].namespaces) != 0 || !reflect.DeepEqual(history[0], final[0]) {
		t.Fatal("final proof mutated source history or keeper authority")
	}
	if err := requireRootfulM5NamespacesUnreferenced(context.Background(), root, history[1].namespaces); err == nil {
		t.Fatal("fixture did not reproduce old-inode false positive")
	}
	if err := requireRootfulM5NamespacesUnreferenced(context.Background(), root, final[0].namespaces); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("mnt:[111]", link); err != nil {
		t.Fatal(err)
	}
	if err := requireRootfulM5NamespacesUnreferenced(context.Background(), root, final[0].namespaces); err == nil {
		t.Fatal("live keeper namespace leak accepted")
	}
}

// TestM5StressSocketBounds checks the exact longest control pathname with only
// string fixtures; no socket or privileged environment is created.
func TestM5StressSocketBounds(t *testing.T) {
	if err := validateRootfulM5StressSocketPaths("/mrt/m5stress", "/mrt/r5z"); err != nil {
		t.Fatal(err)
	}
	if err := validateRootfulM5StressSocketPaths("/"+strings.Repeat("x", 108), "/mrt/r5z"); err == nil {
		t.Fatal("long API socket accepted")
	}
	if err := validateRootfulM5StressSocketPaths("/mrt/m5stress", "/"+strings.Repeat("x", 24)); err == nil {
		t.Fatal("long control socket accepted")
	}
}

// TestM5StressCheckpointCadence keeps the 32-Attempt contract intact and checks the final 100th reopen.
func TestM5StressCheckpointCadence(t *testing.T) {
	for attempts, want := range map[int][]int{
		32:  {4, 8, 16, 24, 32},
		100: {4, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 100},
	} {
		profile := rootfulM5StressProfile{attempts: attempts}
		var got []int
		for completed := 1; completed <= attempts; completed++ {
			if profile.checkpoint(completed) {
				got = append(got, completed)
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("checkpoint cadence for %d Attempts = %v, want %v", attempts, got, want)
		}
	}
}
