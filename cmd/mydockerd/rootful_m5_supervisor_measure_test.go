//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"mydocker/internal/isolation"
)

// supervisorLossSample records the kernel status and descriptor numbers between two
// successful checks of the held original pidfd. Each role has its own RSS sample.
type supervisorLossSample struct {
	Phase   string                    `json:"phase"`
	Role    string                    `json:"role"`
	Process isolation.ProcessEvidence `json:"process"`
	Status  string                    `json:"proc_status"`
	FDs     []int                     `json:"fd_numbers"`
}

// supervisorLossPoint is an observation offset from the same Go process's fault request.
type supervisorLossPoint struct {
	Boundary    string `json:"boundary"`
	Nanoseconds int64  `json:"offset_ns"`
}

// supervisorLossMetrics binds a single correctness run's in-guest observations to its public owners.
type supervisorLossMetrics struct {
	ObserverPID int                    `json:"observer_pid"`
	Clock       string                 `json:"clock"`
	Identity    map[string]string      `json:"identity"`
	Sandbox     string                 `json:"sandbox_id"`
	Attempt     string                 `json:"attempt_id"`
	Verified    bool                   `json:"retention_verified"`
	Resources   []supervisorLossSample `json:"resources"`
	Points      []supervisorLossPoint  `json:"points"`
	origin      time.Time
}

// sample reads one bounded status record and enumerates the original process's FD numbers.
// The second pidfd verification fences process exit or PID reuse during the observation.
func (m *supervisorLossMetrics) sample(t *testing.T, ctx context.Context, phase, role string, h *isolation.ProcessHandle) {
	t.Helper()
	if err := h.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	p, err := h.Evidence()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join("/proc", strconv.Itoa(p.PID))
	raw, err := readRootfulM5ReconnectBounded(filepath.Join(dir, "status"), 64<<10)
	if err != nil {
		t.Fatal("original proc status", err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "fd"))
	if err != nil || len(entries) == 0 {
		t.Fatal("original descriptors", err)
	}
	var fds []int
	for _, e := range entries {
		n, err := strconv.Atoi(e.Name())
		if err != nil || n < 0 {
			t.Fatal("invalid descriptor number", e.Name())
		}
		fds = append(fds, n)
	}
	if !strings.Contains(string(raw), "\nVmRSS:") || !strings.Contains(string(raw), "\nThreads:") {
		t.Fatal("missing resident-memory or thread counters")
	}
	if err := h.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	m.Resources = append(m.Resources, supervisorLossSample{phase, role, p, string(raw), fds})
}

// mark records the actual completed observer boundary using Go's monotonic clock.
// Markers are offsets in one goroutine; intervening evidence and poll work stays included.
func (m *supervisorLossMetrics) mark(boundary string) {
	if m.origin.IsZero() {
		m.origin = time.Now()
		m.Points = append(m.Points, supervisorLossPoint{boundary, 0})
		return
	}
	m.Points = append(m.Points, supervisorLossPoint{boundary, time.Since(m.origin).Nanoseconds()})
}
