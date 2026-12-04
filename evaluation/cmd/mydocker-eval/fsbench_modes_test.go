package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/evaluation/fsbench"
	"mydocker/pkg/client"
)

// TestFilesystemModeDispatchLeavesLegacyArgumentsUntouched proves existing
// scenario/raw-v2/v5/v6 parsing remains the fallback for all original flags.
func TestFilesystemModeDispatchLeavesLegacyArgumentsUntouched(t *testing.T) {
	args := []string{"--scenario", "scenario.json", "--output", "-", "--socket", "/run/mydocker/mydockerd.sock"}
	if evaluationOwnedModeRequested(args) {
		t.Fatalf("legacy arguments were claimed by filesystem mode: %v", args)
	}
	var stdout, stderr bytes.Buffer
	handled, status := runEvaluationOwnedMode(context.Background(), args, &stdout, &stderr)
	if handled || status != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("legacy dispatch = handled=%t status=%d stdout=%q stderr=%q", handled, status, stdout.String(), stderr.String())
	}
}

// TestFilesystemModesAreStrictlyMutuallyExclusive verifies invalid private
// combinations fail before constructing a daemon client or normal raw output.
func TestFilesystemModesAreStrictlyMutuallyExclusive(t *testing.T) {
	spec := fsbench.WorkloadSpec{SchemaVersion: 1, Kind: fsbench.WorkloadNoop, SyncPolicy: fsbench.SyncNone}
	payload, err := spec.CanonicalJSON()
	if err != nil {
		t.Fatalf("canonical spec: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(payload)
	target := filepath.Join(t.TempDir(), "fixture")
	tests := [][]string{
		{"--prepare-filesystem-fixture", target, "--fs-workload", "--spec-base64", encoded},
		{"--fs-workload", "--lifecycle-probe", "--spec-base64", encoded},
		{"--lifecycle-probe", "--work-root", t.TempDir()},
		{"--spec-base64", encoded},
		{"--fs-workload"},
		{"--prepare-filesystem-fixture", target, "--scenario", "scenario.json"},
	}
	for _, args := range tests {
		called := false
		factory := func(client.Config) (evaluationClient, error) {
			called = true
			return nil, nil
		}
		var stdout, stderr bytes.Buffer
		status := run(context.Background(), args, strings.NewReader(""), &stdout, &stderr, factory, nil, nil, nil)
		if status == 0 || called || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("args %v: status=%d called=%t stdout=%q stderr=%q", args, status, called, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), target) {
			t.Fatalf("args %v leaked target path in stderr: %s", args, stderr.String())
		}
	}
}

// TestFilesystemWorkloadModeEmitsExactlyOnePathFreeJSONLine exercises the same
// binary's native-only work-root override without touching mydockerd.
func TestFilesystemWorkloadModeEmitsExactlyOnePathFreeJSONLine(t *testing.T) {
	workRoot := filepath.Join(t.TempDir(), "private-work")
	if err := os.Mkdir(workRoot, 0o700); err != nil {
		t.Fatalf("create work root: %v", err)
	}
	spec := fsbench.WorkloadSpec{
		SchemaVersion: 1,
		Kind:          fsbench.WorkloadSequentialWrite,
		TotalBytes:    1025,
		BlockBytes:    256,
		SyncPolicy:    fsbench.SyncData,
	}
	payload, err := spec.CanonicalJSON()
	if err != nil {
		t.Fatalf("canonical spec: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(payload)
	called := false
	factory := func(client.Config) (evaluationClient, error) {
		called = true
		return nil, nil
	}
	var stdout, stderr bytes.Buffer
	status := run(context.Background(), []string{
		"--fs-workload", "--spec-base64", encoded, "--work-root", workRoot,
	}, strings.NewReader(""), &stdout, &stderr, factory, nil, nil, nil)
	if status != 0 || called || stderr.Len() != 0 {
		t.Fatalf("workload mode: status=%d called=%t stderr=%q", status, called, stderr.String())
	}
	if bytes.Count(stdout.Bytes(), []byte{'\n'}) != 1 || bytes.Contains(stdout.Bytes(), []byte(workRoot)) {
		t.Fatalf("workload stdout is not one path-free line: %q", stdout.String())
	}
	decoder := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	decoder.DisallowUnknownFields()
	var result fsbench.WorkloadResult
	if err := decoder.Decode(&result); err != nil {
		t.Fatalf("decode workload output: %v", err)
	}
	if err := result.Validate(); err != nil || result.Kind != fsbench.WorkloadSequentialWrite || result.CompletedBytes != spec.TotalBytes {
		t.Fatalf("workload result = %#v, validation=%v", result, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		t.Fatalf("workload output trailing decode = %v", err)
	}
}

// TestLifecycleProbeModeEmitsReadyAndAcceptsNoOtherFlags verifies the OCI
// default command's exact stdout and strict private CLI surface.
func TestLifecycleProbeModeEmitsReadyAndAcceptsNoOtherFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	handled, status := runEvaluationOwnedModeWithProbeDuration(context.Background(), []string{"--lifecycle-probe"}, &stdout, &stderr, time.Nanosecond)
	if !handled || status != 0 || stdout.String() != "READY\n" || stderr.Len() != 0 {
		t.Fatalf("probe dispatch = handled=%t status=%d stdout=%q stderr=%q", handled, status, stdout.String(), stderr.String())
	}
	for _, args := range [][]string{{"-lifecycle-probe"}, {"--lifecycle-probe=true"}, {"--lifecycle-probe", "extra"}, {"--lifecycle-probe", "--spec-base64", "e30="}} {
		stdout.Reset()
		stderr.Reset()
		handled, status = runEvaluationOwnedModeWithProbeDuration(context.Background(), args, &stdout, &stderr, time.Nanosecond)
		if !handled || status == 0 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("probe args %v: handled=%t status=%d stdout=%q stderr=%q", args, handled, status, stdout.String(), stderr.String())
		}
	}
}

// TestLifecycleProbeDefaultSIGTERMDisposition proves the bounded probe installs
// no signal handler that would prevent the runtime wrapper's normal termination.
func TestLifecycleProbeDefaultSIGTERMDisposition(t *testing.T) {
	command := exec.Command(os.Args[0], "-test.run=^TestLifecycleProbeSubprocessHelper$")
	command.Env = append(os.Environ(), "MYDOCKER_FSBENCH_PROBE_HELPER=1")
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatalf("create probe stdout pipe: %v", err)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatalf("start probe helper: %v", err)
	}
	ready := make(chan string, 1)
	readErr := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err != nil {
			readErr <- err
			return
		}
		ready <- line
	}()
	select {
	case line := <-ready:
		if line != "READY\n" {
			_ = command.Process.Kill()
			_ = command.Wait()
			t.Fatalf("probe helper readiness = %q", line)
		}
	case err := <-readErr:
		_ = command.Process.Kill()
		_ = command.Wait()
		t.Fatalf("read probe helper readiness: %v, stderr=%q", err, stderr.String())
	case <-time.After(5 * time.Second):
		_ = command.Process.Kill()
		_ = command.Wait()
		t.Fatal("probe helper did not become ready")
	}
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		_ = command.Process.Kill()
		_ = command.Wait()
		t.Fatalf("signal probe helper: %v", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- command.Wait() }()
	select {
	case err := <-waited:
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) {
			t.Fatalf("probe helper wait error = %v", err)
		}
		status, ok := exitError.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
			t.Fatalf("probe helper status = %#v", exitError.Sys())
		}
	case <-time.After(5 * time.Second):
		_ = command.Process.Kill()
		t.Fatal("probe helper ignored SIGTERM")
	}
	if stderr.Len() != 0 {
		t.Fatalf("probe helper stderr = %q", stderr.String())
	}
}

// TestLifecycleProbeSubprocessHelper runs only in the dedicated child used to
// observe the operating system's default SIGTERM disposition.
func TestLifecycleProbeSubprocessHelper(t *testing.T) {
	if os.Getenv("MYDOCKER_FSBENCH_PROBE_HELPER") != "1" {
		return
	}
	handled, status := runEvaluationOwnedMode(context.Background(), []string{"--lifecycle-probe"}, os.Stdout, os.Stderr)
	if !handled {
		os.Exit(97)
	}
	os.Exit(status)
}

// TestFilesystemModeErrorsUseBoundedV1Envelope ensures private CLI failures do
// not emit Go path errors even when the native work root is invalid.
func TestFilesystemModeErrorsUseBoundedV1Envelope(t *testing.T) {
	spec := fsbench.WorkloadSpec{SchemaVersion: 1, Kind: fsbench.WorkloadNoop, SyncPolicy: fsbench.SyncNone}
	payload, err := spec.CanonicalJSON()
	if err != nil {
		t.Fatalf("canonical spec: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "sensitive-missing-root")
	var stdout, stderr bytes.Buffer
	handled, status := runEvaluationOwnedMode(context.Background(), []string{
		"--fs-workload", "--spec-base64", base64.StdEncoding.EncodeToString(payload), "--work-root", missing,
	}, &stdout, &stderr)
	if !handled || status != v1.ExitStatus(v1.CodeInternal) || stdout.Len() != 0 {
		t.Fatalf("invalid root dispatch = handled=%t status=%d stdout=%q", handled, status, stdout.String())
	}
	if strings.Contains(stderr.String(), missing) || strings.Contains(stderr.String(), "sensitive-missing-root") {
		t.Fatalf("error leaked native root: %s", stderr.String())
	}
	var envelope struct {
		Error v1.ErrorDetail `json:"error"`
	}
	if err := json.Unmarshal(stderr.Bytes(), &envelope); err != nil || envelope.Error.Code != v1.CodeInternal {
		t.Fatalf("error envelope = %#v, decode=%v", envelope, err)
	}
}
