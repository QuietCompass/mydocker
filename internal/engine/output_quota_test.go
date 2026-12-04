package engine

import (
	"context"
	"errors"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/outputquota"
)

// TestOutputQuotaEngineCopiesBothInitPaths drives the real coordinator and
// acquisition sequence with injected host providers. It proves quota reaches
// prepared-rootfs and image-backed init without another launch on replay; it
// makes no claim that the fake host enforces a spool budget.
func TestOutputQuotaEngineCopiesBothInitPaths(t *testing.T) {
	for _, image := range []bool{false, true} {
		name := "prepared"
		if image {
			name = "image"
		}
		t.Run(name, func(t *testing.T) {
			host := newFakeHost()
			engine, _ := testEngine(t, host)
			ctx := context.Background()
			n := outputquota.MinSpoolBytes
			sandbox := lifecycle.SandboxCreateRequest{OperationID: "quota-sandbox-op", SandboxID: "sandbox-quota", Spec: domain.SandboxSpec{Hostname: "quota", Network: domain.NetworkIntent{Mode: "none"}, Resources: domain.Resources{Limits: domain.ResourceLimits{OutputSpoolLimitBytes: &n}}}}
			if _, err := engine.CreateSandbox(ctx, sandbox); err != nil {
				t.Fatal(err)
			}
			changed := sandbox
			changed.Spec = sandbox.Spec.Clone()
			*changed.Spec.Resources.Limits.OutputSpoolLimitBytes++
			if _, err := engine.CreateSandbox(ctx, changed); !errors.Is(err, operation.ErrBindingMismatch) {
				t.Fatalf("changed original Sandbox operation: %v", err)
			}
			request := m4bContainerRequest("quota", domain.ProcessSpec{Argv: []string{"/bin/workload"}})
			if !image {
				request.ImageDigest = ""
				request.RootFS = "prepared-quota"
			}
			result, err := engine.CreateContainer(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			if result.ContainerAttempt == nil || result.ContainerAttempt.Container.Spec.Limits.OutputSpoolLimitBytes == nil || *result.ContainerAttempt.Container.Spec.Limits.OutputSpoolLimitBytes != n {
				t.Fatal("immutable resolved quota lost")
			}
			host.mu.Lock()
			requests := append([]int64(nil), n)
			count := len(host.initRequests)
			if count == 1 && host.initRequests[0].OutputSpoolLimitBytes != nil {
				requests[0] = *host.initRequests[0].OutputSpoolLimitBytes
			} else {
				requests = nil
			}
			bundleCount := len(host.bundleRequests)
			var bundleLimit *int64
			if bundleCount == 1 {
				bundleLimit = host.bundleRequests[0].Limits.Clone().OutputSpoolLimitBytes
			}
			host.mu.Unlock()
			if count != 1 || len(requests) != 1 || requests[0] != n {
				t.Fatal("actual init request dropped quota")
			}
			if image && (bundleLimit == nil || *bundleLimit != n) {
				t.Fatal("bundle does not use same quota")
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
