//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/slim"
	"mydocker/pkg/client"
)

// TestNativePublicExecutorOOM runs the bounded test image only in the dedicated
// disposable VM. The actor must confirm all resources after the public OOM outcome.
func TestNativePublicExecutorOOM(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "oom" {
		t.Skip("dedicated Executor memory guest disabled")
	}
	runNativePublicExecutor(t, nil, "oom")
}

// openPublicOOMGroup retains the original cgroup before Start and verifies the
// guest has no active swap. The caller closes the directory before normal Delete.
func openPublicOOMGroup(t *testing.T, m *cgroupv2.Manager) *os.File {
	t.Helper()
	swaps, err := publicIORead("/proc/swaps", 4096)
	if err != nil || strings.Join(strings.Fields(string(swaps)), " ") != "Filename Type Size Used Priority" {
		t.Fatalf("expected swap-free isolated guest: %q, %v", swaps, err)
	}
	writeRootfulM5WorkspaceBytes(t, executorEvidence+"/oom-swaps.txt", swaps)
	path, err := m.AttemptPath("smoke-sandbox", "smoke-attempt")
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), path)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		file.Close()
		t.Fatalf("original cgroup2 unavailable: %v", err)
	}
	return file
}

// capturePublicOOM preserves raw kernel counters and configured limits through
// the held FD; the manager's parsed snapshot is bracketed by original name checks.
func capturePublicOOM(t *testing.T, m *cgroupv2.Manager, original *os.File, stage string) cgroupv2.OOMSnapshot {
	t.Helper()
	identity, err := original.Stat()
	if err != nil {
		t.Fatal(err)
	}
	verify := func() {
		named, err := os.Stat(original.Name())
		if err != nil || !os.SameFile(identity, named) {
			t.Fatalf("original Attempt cgroup changed: %v", err)
		}
	}
	verify()
	raw := map[string]string{}
	for _, name := range []string{"memory.events.local", "memory.max", "memory.current", "memory.swap.max", "memory.swap.current", "pids.max"} {
		value, err := publicIORead(filepath.Join(fmt.Sprintf("/proc/self/fd/%d", original.Fd()), name), 4096)
		if err != nil {
			t.Fatal(err)
		}
		raw[name] = string(value)
	}
	value := readRootfulOOMSnapshot(t, m, "smoke-sandbox", "smoke-attempt")
	verify()
	stat := identity.Sys().(*syscall.Stat_t)
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/oom-"+stage+".json", map[string]any{"stage": stage, "device": uint64(stat.Dev), "inode": stat.Ino, "raw": raw, "counters": value})
	if strings.TrimSpace(raw["memory.max"]) != "134217728" || strings.TrimSpace(raw["pids.max"]) != "64" || strings.TrimSpace(raw["memory.swap.current"]) != "0" {
		t.Fatal("unexpected original Attempt limits or swap use", raw)
	}
	return value
}

// capturePublicOOMTerminal reads the live original owner and reopens its checksummed
// terminal before Delete. It also saves the independent public output seal status.
func capturePublicOOMTerminal(t *testing.T, ctx context.Context, api *client.Client, actor *slim.StorageActorClient, receipts []ownership.Receipt, boot string, group *os.File) *shim.ExternalOOMEvidence {
	t.Helper()
	for _, receipt := range receipts {
		if receipt.Kind != ownership.KindInitProcess {
			continue
		}
		if err := receipt.Validate(); err != nil || !receipt.Adopted {
			t.Fatal("invalid original init", err)
		}
		observation, err := actor.ObserveAttempt(ctx, provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt})
		if err != nil {
			t.Fatal("observe original init after OOM wait", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/oom-at-wait.json", observation)
		if observation.Validate() != nil || observation.Owner != receipt.Owner || observation.State != shim.StateTerminal || observation.Terminal == nil {
			t.Fatal("original init terminal unavailable")
		}
		path := filepath.Join("/m5e/run/owners", receipt.Owner.Token, "terminal.json")
		store, err := shim.NewFileTerminalStore(path)
		if err != nil {
			t.Fatal(err)
		}
		persisted, found, err := store.Load()
		if err != nil || !found || !reflect.DeepEqual(persisted, *observation.Terminal) {
			t.Fatal("durable original OOM terminal differs from readback", err)
		}
		raw, err := publicIORead(path, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		var original shim.TerminalRecord
		if err := json.Unmarshal(raw, &original); err != nil || original.Validate() != nil || !reflect.DeepEqual(original, persisted) {
			t.Fatal("original terminal changed on readback", err)
		}
		writeRootfulM5WorkspaceBytes(t, executorEvidence+"/oom-original-terminal.json", raw)
		page, err := api.QuotaLogs(ctx, "smoke-container", "smoke-attempt", "", 32)
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/oom-output.json", page.Status)
		ready, err := publicIORead(executorEvidence+"/application-ready.json", 16<<10)
		if err != nil || verifyPublicExecutorReady(ready) != nil || page.HasMore || page.ContainerID != "smoke-container" || page.AttemptID != "smoke-attempt" {
			t.Fatal("read original OOM readiness", err)
		}
		var stdout []byte
		for _, frame := range page.Frames {
			if frame.Stream == "stdout" {
				if len(frame.Payload) > len(ready)-len(stdout) {
					t.Fatal("unexpected output after original OOM ready record")
				}
				stdout = append(stdout, frame.Payload...)
			}
		}
		if !bytes.Equal(stdout, ready) {
			t.Fatal("terminal QuotaLogs lacks the original complete OOM readiness bytes")
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/oom-ready-page.json", page)
		if persisted.SchemaVersion != shim.ExternalOOMTerminalVersion || persisted.ChildExit == nil || persisted.ChildExit.ExternalOOM == nil || page.Status.State != v1.QuotaLogUnsealed {
			t.Fatal("external OOM original wait or unsealed output unavailable", persisted.Reason, page.Status.State)
		}
		proof := persisted.ChildExit.ExternalOOM
		stat, err := group.Stat()
		if err != nil {
			t.Fatal(err)
		}
		id := stat.Sys().(*syscall.Stat_t)
		if proof.Before.Group.BootID != boot || proof.Before.Group.Inode != id.Ino || proof.Before.Group.Device != uint64(id.Dev) || proof.Before.MemoryMax != "134217728\n" {
			t.Fatal("OOM terminal scope differs from independently retained Attempt group")
		}
		return proof
	}
	t.Fatal("original adopted init receipt missing")
	return nil
}

// publicOOMStartFingerprint derives the v1 Start request digest solely from the
// fixed original Container ID, independently of both public operation projections.
func publicOOMStartFingerprint() (v1.RequestFingerprint, error) {
	f, err := operation.CanonicalRequestFingerprint(map[string]string{"container_id": "smoke-container"})
	return v1.RequestFingerprint{Version: f.Version, SHA256: f.SHA256}, err
}

// retainPublicOOMStart records the call's actual success or error before testing its
// phase, then queries the bound operation without releasing the gate a second time.
func retainPublicOOMStart(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, api *client.Client, created v1.Container, started v1.ContainerResponse, startErr error) error {
	t.Helper()
	if startErr == nil {
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/started.json", started)
	} else {
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/oom-start-error.json", map[string]string{"operation_id": "op-smoke-start", "error": startErr.Error()})
	}
	fp, err := publicOOMStartFingerprint()
	if err != nil {
		return err
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/oom-start-request.json", map[string]any{"operation_id": "op-smoke-start", "type": "start", "target": v1.ResourceRef{Kind: "container", ID: "smoke-container"}, "fingerprint": fp})
	original, readErr := api.GetOperation(ctx, "op-smoke-start")
	if readErr == nil {
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/oom-start-operation.json", original)
	} else {
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/oom-start-read-error.json", map[string]string{"error": readErr.Error()})
	}
	captureRootfulM5WorkspaceState(t, h, executorEvidence, "oom-start")
	if err := errors.Join(startErr, readErr); err != nil {
		return err
	}
	return verifyPublicOOMStart(created, started, original.Operation)
}

// verifyPublicOOMStart binds the original Start reply to the fixed Create and its
// durable public operation. A fast kernel exit may reach terminal before the
// daemon's first post-gate observation, while all other phases remain errors.
func verifyPublicOOMStart(created v1.Container, started v1.ContainerResponse, stored v1.Operation) error {
	const container = "smoke-container"
	want, err := publicOOMStartFingerprint()
	if err != nil {
		return err
	}
	if started.Operation == nil || !reflect.DeepEqual(*started.Operation, stored) ||
		stored.ID != "op-smoke-start" || stored.Type != "start" || stored.Target != (v1.ResourceRef{Kind: "container", ID: container}) ||
		stored.Fingerprint != want || stored.State != "succeeded" || stored.Stage != "complete" || stored.Result != "succeeded" || stored.Reason != "none" {
		return errors.New("Start operation differs from original Container request")
	}
	c := started.Container
	if created.ID != container || created.SandboxID != "smoke-sandbox" || created.AttemptID != "smoke-attempt" || created.Status.Phase != "created" || created.Status.ProcessIdentity == nil || !created.Status.ProcessIdentity.Verified ||
		c.ID != created.ID || c.SandboxID != created.SandboxID || c.AttemptID != created.AttemptID || !reflect.DeepEqual(c.Spec, created.Spec) || !reflect.DeepEqual(c.Status.ProcessIdentity, created.Status.ProcessIdentity) ||
		c.Status.LastObservation.OperationID != stored.ID || c.Status.LastObservation.EventSequence <= created.Status.LastObservation.EventSequence {
		return errors.New("Start projection differs from original Create or its completion event")
	}
	switch c.Status.Phase {
	case "running":
		if reflect.DeepEqual(c.Status.Outcome, v1.Outcome{Presence: "pending", OOM: "unknown"}) {
			return nil
		}
	case "stopped":
		if capturedPublicOOM(c.Status.Outcome) {
			return nil
		}
	}
	return fmt.Errorf("unexpected OOM Start phase %q or outcome %+v", c.Status.Phase, c.Status.Outcome)
}

// capturedPublicOOM checks the positive kernel attribution in a public response;
// the native test separately checks the underlying actor, consuming wait and cgroup.
func capturedPublicOOM(out v1.Outcome) bool {
	return out.Presence == "captured" && out.OOM == "true" && out.Signal == "SIGKILL" && out.ExitCode == nil && out.WallTime == nil &&
		out.StartedAt != nil && out.FinishedAt != nil && out.RunningDurationNanoseconds != nil
}

// verifyPublicOOMWait ties a distinct satisfied public read to the same process
// and once-only Start outcome, including its original timings when already stopped.
func verifyPublicOOMWait(started v1.Container, wait v1.WaitContainerResponse) error {
	c := wait.Container
	if !wait.Satisfied || c.Status.Phase != "stopped" || c.ID != started.ID || c.SandboxID != started.SandboxID || c.AttemptID != started.AttemptID ||
		!reflect.DeepEqual(c.Status.ProcessIdentity, started.Status.ProcessIdentity) || !capturedPublicOOM(c.Status.Outcome) {
		return errors.New("public Wait lacks the original Attempt's captured OOM kill")
	}
	if started.Status.Phase == "stopped" && !reflect.DeepEqual(started.Status.Outcome, c.Status.Outcome) {
		return errors.New("original terminal Start outcome changed at public Wait")
	}
	return nil
}

// TestPublicOOMStartOrder covers both kernel/daemon orderings and verifies
// that a successful operation cannot make an incomplete or unrelated exit positive.
func TestPublicOOMStartOrder(t *testing.T) {
	identity := v1.ProcessIdentity{Verified: true, Handle: "original-handle", Evidence: "original-receipt"}
	created := v1.Container{ID: "smoke-container", SandboxID: "smoke-sandbox", AttemptID: "smoke-attempt", Status: v1.ContainerStatus{Phase: "created", ProcessIdentity: &identity, LastObservation: v1.LifecycleObservation{OperationID: "op-smoke-create", EventSequence: 30}}}
	op := v1.Operation{ID: "op-smoke-start", Type: "start", Target: v1.ResourceRef{Kind: "container", ID: created.ID}, Fingerprint: v1.RequestFingerprint{Version: 1, SHA256: "604b71ba63220afe614961151d97f3682b2e5b7eb9abc8bf256696dd0b6b260d"}, State: "succeeded", Stage: "complete", Result: "succeeded", Reason: "none"}
	now := time.Unix(100, 0).UTC()
	later := now.Add(time.Second)
	duration := int64(later.Sub(now))
	outcome := v1.Outcome{Presence: "captured", OOM: "true", Signal: "SIGKILL", StartedAt: &now, FinishedAt: &later, RunningDurationNanoseconds: &duration}
	completed := created
	completed.Status.Phase = "stopped"
	completed.Status.Outcome = outcome
	completed.Status.LastObservation = v1.LifecycleObservation{OperationID: op.ID, EventSequence: 36}
	running := completed
	running.Status.Phase = "running"
	running.Status.Outcome = v1.Outcome{Presence: "pending", OOM: "unknown"}
	wait := v1.WaitContainerResponse{Satisfied: true, Container: completed}
	for _, c := range []v1.Container{completed, running} {
		if err := verifyPublicOOMStart(created, v1.ContainerResponse{Operation: &op, Container: c}, op); err != nil {
			t.Fatal(c.Status.Phase, err)
		}
		if err := verifyPublicOOMWait(c, wait); err != nil {
			t.Fatal(c.Status.Phase, err)
		}
	}

	for _, tc := range []struct {
		name   string
		change func(*v1.ContainerResponse, *v1.Operation)
	}{
		{"missing-operation", func(r *v1.ContainerResponse, _ *v1.Operation) { r.Operation = nil }},
		{"another-stored-operation", func(_ *v1.ContainerResponse, o *v1.Operation) { o.ID = "new-start" }},
		{"another-fingerprint", func(r *v1.ContainerResponse, o *v1.Operation) {
			o.Fingerprint.SHA256 = strings.Repeat("c", 64)
			r.Operation = o
		}},
		{"another-target", func(r *v1.ContainerResponse, o *v1.Operation) { o.Target.ID = "other"; r.Operation = o }},
		{"another-attempt", func(r *v1.ContainerResponse, _ *v1.Operation) { r.Container.AttemptID = "replacement" }},
		{"different-process", func(r *v1.ContainerResponse, _ *v1.Operation) { r.Container.Status.ProcessIdentity = nil }},
		{"old-event", func(r *v1.ContainerResponse, _ *v1.Operation) { r.Container.Status.LastObservation.EventSequence = 29 }},
		{"wrong-stage", func(r *v1.ContainerResponse, _ *v1.Operation) { r.Container.Status.Phase = "created" }},
		{"original-R1-unknown", func(r *v1.ContainerResponse, _ *v1.Operation) {
			r.Container.Status.Outcome = v1.Outcome{Presence: "unknown", OOM: "unknown"}
		}},
		{"no-signal", func(r *v1.ContainerResponse, _ *v1.Operation) { r.Container.Status.Outcome.Signal = "" }},
		{"unattributed", func(r *v1.ContainerResponse, _ *v1.Operation) { r.Container.Status.Outcome.OOM = "unknown" }},
		{"deadline", func(r *v1.ContainerResponse, _ *v1.Operation) {
			r.Container.Status.Outcome.WallTime = &v1.WallTimeResult{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := v1.ContainerResponse{Operation: &op, Container: completed}
			original := op
			tc.change(&reply, &original)
			if verifyPublicOOMStart(created, reply, original) == nil {
				t.Fatal("incomplete Start accepted")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*v1.WaitContainerResponse)
	}{
		{"unfinished-wait", func(w *v1.WaitContainerResponse) { w.Satisfied = false }},
		{"replacement", func(w *v1.WaitContainerResponse) { w.Container.AttemptID = "another" }},
		{"timing-changed", func(w *v1.WaitContainerResponse) { w.Container.Status.Outcome.FinishedAt = &now }},
		{"ambiguous", func(w *v1.WaitContainerResponse) { w.Container.Status.Outcome.Presence = "unknown" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := wait
			tc.change(&changed)
			if verifyPublicOOMWait(completed, changed) == nil {
				t.Fatal("changed Wait accepted")
			}
		})
	}
}
