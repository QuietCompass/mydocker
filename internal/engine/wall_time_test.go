package engine

import (
	"context"
	"errors"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/walltime"
)

// TestWallTimeEngineCopiesBothInitPaths drives the real coordinator and
// acquisition sequence with injected host providers. It proves wall-time reaches
// prepared-rootfs and image-backed init without another launch on replay; it
// makes no claim that the fake host enforces an execution deadline.
func TestWallTimeEngineCopiesBothInitPaths(t *testing.T) {
	for _, image := range []bool{false, true} {
		name := "prepared"
		if image {
			name = "image"
		}
		t.Run(name, func(t *testing.T) {
			host := newFakeHost()
			engine, _ := testEngine(t, host)
			ctx := context.Background()
			n := walltime.MinLimitMilliseconds
			sandbox := lifecycle.SandboxCreateRequest{OperationID: "wall-time-sandbox-op", SandboxID: "sandbox-wall-time", Spec: domain.SandboxSpec{Hostname: "wall-time", Network: domain.NetworkIntent{Mode: "none"}, Resources: domain.Resources{Limits: domain.ResourceLimits{WallTimeLimitMilliseconds: &n}}}}
			if _, err := engine.CreateSandbox(ctx, sandbox); err != nil {
				t.Fatal(err)
			}
			changed := sandbox
			changed.Spec = sandbox.Spec.Clone()
			*changed.Spec.Resources.Limits.WallTimeLimitMilliseconds++
			if _, err := engine.CreateSandbox(ctx, changed); !errors.Is(err, operation.ErrBindingMismatch) {
				t.Fatalf("changed original Sandbox operation: %v", err)
			}
			request := m4bContainerRequest("wall-time", domain.ProcessSpec{Argv: []string{"/bin/workload"}, Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}})
			if !image {
				request.ImageDigest = ""
				request.RootFS = "prepared-wall-time"
			}
			result, err := engine.CreateContainer(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			if result.ContainerAttempt == nil || result.ContainerAttempt.Container.Spec.Limits.WallTimeLimitMilliseconds == nil || *result.ContainerAttempt.Container.Spec.Limits.WallTimeLimitMilliseconds != n {
				t.Fatal("immutable resolved wall-time lost")
			}
			host.mu.Lock()
			requests := append([]int64(nil), n)
			count := len(host.initRequests)
			if count == 1 && host.initRequests[0].WallTimeLimitMilliseconds != nil {
				requests[0] = *host.initRequests[0].WallTimeLimitMilliseconds
			} else {
				requests = nil
			}
			bundleCount := len(host.bundleRequests)
			var bundleLimit *int64
			if bundleCount == 1 {
				bundleLimit = host.bundleRequests[0].Limits.Clone().WallTimeLimitMilliseconds
			}
			host.mu.Unlock()
			if count != 1 || len(requests) != 1 || requests[0] != n {
				t.Fatal("actual init request dropped wall-time")
			}
			if image && (bundleLimit == nil || *bundleLimit != n) {
				t.Fatal("bundle does not use same wall-time")
			}
			if _, err := engine.CreateContainer(ctx, request); err != nil {
				t.Fatal(err)
			}
			host.mu.Lock()
			after := len(host.initRequests)
			host.mu.Unlock()
			if after != count {
				t.Fatal("replay relaunched init")
			}
		})
	}
}
