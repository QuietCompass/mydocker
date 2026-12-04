package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
)

// m5OutputCleanupFake records public calls, allowing cleanup order and error
// retention to be checked without processes, namespaces or a privileged daemon.
type m5OutputCleanupFake struct {
	t          *testing.T
	phase      string
	next       string
	startErr   error
	deleteErr  error
	calls      []string
	driftAt    int
	driftField string
	reads      int
}

// GetContainer exposes only the controlled phase and exact Attempt identity.
func (fake *m5OutputCleanupFake) GetContainer(_ context.Context, cid string) (v1.ContainerResponse, error) {
	if cid != "container-cleanup" {
		fake.t.Fatal("changed Container")
	}
	fake.calls = append(fake.calls, "get")
	fake.reads++
	attempt := "attempt-cleanup"
	if fake.reads == fake.driftAt {
		if fake.driftField == "container" {
			cid = "replacement-container"
		} else {
			attempt = "replacement-attempt"
		}
	}
	return v1.ContainerResponse{Container: v1.Container{ID: cid, AttemptID: attempt, Status: v1.ContainerStatus{Phase: fake.phase}}}, nil
}

// StartContainer checks original operation replay before advancing the fake.
func (fake *m5OutputCleanupFake) StartContainer(_ context.Context, op, cid string) (v1.ContainerResponse, error) {
	if op != "operation-start" || cid != "container-cleanup" {
		fake.t.Fatal("cleanup replaced Start intent")
	}
	fake.calls = append(fake.calls, "start")
	fake.phase = fake.next
	return v1.ContainerResponse{}, fake.startErr
}

// KillContainer verifies cleanup uses the fixed original graceful policy.
func (fake *m5OutputCleanupFake) KillContainer(_ context.Context, op, cid string, policy v1.TerminationPolicy) (v1.ContainerResponse, error) {
	if op != "operation-kill" || cid != "container-cleanup" || policy.Signal != "SIGTERM" || policy.GracePeriodNanoseconds != int64(time.Second) || policy.EscalationSignal != "SIGKILL" {
		fake.t.Fatal("cleanup changed Kill intent")
	}
	fake.calls = append(fake.calls, "kill")
	fake.phase = "stopped"
	return v1.ContainerResponse{}, nil
}

// WaitContainer fails if a successful fake Kill unexpectedly requires a read.
func (fake *m5OutputCleanupFake) WaitContainer(context.Context, string, string, int) (v1.WaitContainerResponse, error) {
	fake.t.Fatal("unexpected Wait")
	return v1.WaitContainerResponse{}, nil
}

// DeleteContainer refuses unresolved state and preserves injected delete errors.
func (fake *m5OutputCleanupFake) DeleteContainer(_ context.Context, op, cid string) (v1.OperationResponse, error) {
	if op != "operation-delete" || cid != "container-cleanup" || (fake.phase != "created" && fake.phase != "stopped") {
		fake.t.Fatal("unsafe cleanup delete")
	}
	fake.calls = append(fake.calls, "delete")
	return v1.OperationResponse{}, fake.deleteErr
}

// TestM5OutputCleanupResumesOriginalStart checks both fast natural exit and a
// still-running child; neither path can delete until the active Start is settled.
func TestM5OutputCleanupResumesOriginalStart(t *testing.T) {
	for _, next := range []string{"stopped", "running"} {
		t.Run(next, func(t *testing.T) {
			fake := &m5OutputCleanupFake{t: t, phase: "starting", next: next}
			err := cleanupM5OutputContainer(context.Background(), fake, "container-cleanup", "attempt-cleanup", "operation-start", "operation-kill", "operation-delete", t.Logf, func(context.Context, time.Duration) error { t.Fatal("unexpected pause"); return nil })
			want := []string{"get", "start", "get", "delete"}
			if next == "running" {
				want = []string{"get", "start", "get", "kill", "get", "delete"}
			}
			if err != nil || !reflect.DeepEqual(fake.calls, want) {
				t.Fatalf("cleanup order: %v %v", fake.calls, err)
			}
		})
	}
}

// TestM5OutputCleanupRetainsFailureAndRefusesUnresolved verifies an original
// Start error remains reported even when its side effect permits safe deletion.
func TestM5OutputCleanupRetainsFailureAndRefusesUnresolved(t *testing.T) {
	for _, next := range []string{"starting", "stopped"} {
		t.Run(next, func(t *testing.T) {
			failure := errors.New("original Start failure")
			deletion := errors.New("original deletion failure")
			fake := &m5OutputCleanupFake{t: t, phase: "starting", next: next, startErr: failure, deleteErr: deletion}
			err := cleanupM5OutputContainer(context.Background(), fake, "container-cleanup", "attempt-cleanup", "operation-start", "operation-kill", "operation-delete", t.Logf, func(context.Context, time.Duration) error { t.Fatal("unexpected pause"); return nil })
			if !errors.Is(err, failure) {
				t.Fatalf("Start failure swallowed: %v", err)
			}
			if next == "stopped" && !errors.Is(err, deletion) {
				t.Fatalf("delete failure swallowed: %v", err)
			}
			want := []string{"get", "start", "get"}
			if next == "stopped" {
				want = append(want, "delete")
			}
			if !reflect.DeepEqual(fake.calls, want) {
				t.Fatalf("unsafe cleanup: %v", fake.calls)
			}
		})
	}
}

// TestM5OutputCleanupRejectsIdentityDrift proves every read remains bound to
// the original Attempt, including after Start or Kill has already taken effect.
func TestM5OutputCleanupRejectsIdentityDrift(t *testing.T) {
	for _, field := range []string{"container", "attempt"} {
		for read := 1; read <= 3; read++ {
			t.Run(fmt.Sprintf("%s-read-%d", field, read), func(t *testing.T) {
				fake := &m5OutputCleanupFake{t: t, phase: "starting", next: "running", driftAt: read, driftField: field}
				err := cleanupM5OutputContainer(context.Background(), fake, "container-cleanup", "attempt-cleanup", "operation-start", "operation-kill", "operation-delete", t.Logf, func(context.Context, time.Duration) error { t.Fatal("unexpected pause"); return nil })
				want := []string{"get", "start", "get", "kill", "get"}[:2*read-1]
				if err == nil || !strings.Contains(err.Error(), "identity mismatch") || !reflect.DeepEqual(fake.calls, want) {
					t.Fatalf("identity drift allowed mutation: %v %v", fake.calls, err)
				}
			})
		}
	}
}
