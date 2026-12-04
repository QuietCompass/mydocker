package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/logstore"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
)

// commandOutputChild returns deterministic wait facts without creating or
// signaling a host process; its runner supplies the two output byte streams.
type commandOutputChild struct {
	identity shim.ChildIdentity
}

// Identity supplies the exact fake child identity shared by Start and Wait.
func (child commandOutputChild) Identity() shim.ChildIdentity { return child.identity }

// Wait supplies a successful completed fake child, exercising wrapper finalization.
func (child commandOutputChild) Wait() (shim.ChildExitEvidence, error) {
	code := int32(23)
	started := time.Now().UTC()
	return shim.ChildExitEvidence{Identity: child.identity, ExitCode: &code, OOM: domain.EvidenceUnknown,
		StartedAt: started, FinishedAt: started, RunningDuration: 0}, nil
}

// SignalVerified never performs a real signal in the command wiring test.
func (child commandOutputChild) SignalVerified(shim.Signal) (shim.SignalDelivery, error) {
	return shim.SignalDelivery{}, errors.New("fake child is already exited")
}

// commandOutputRunner writes both raw streams through the production adapters
// and returns a fake child; it performs no exec or namespace operation.
type commandOutputRunner struct{}

// Start emits binary-safe chunks before its deterministic child wait completes.
func (commandOutputRunner) Start(_ domain.ProcessSpec, stdout, stderr io.Writer) (shim.Child, error) {
	if _, err := stdout.Write([]byte{'o', 0, 'u', 't'}); err != nil {
		return nil, shim.NewPreExecChildStartError(err)
	}
	if _, err := stderr.Write([]byte("stderr\n")); err != nil {
		return nil, shim.NewPreExecChildStartError(err)
	}
	return commandOutputChild{identity: shim.ChildIdentity{Handle: "command-fake-child", EvidenceSHA256: strings.Repeat("b", 64)}}, nil
}

// commandOutputRootfs accepts a synthetic request without any mount effects.
type commandOutputRootfs struct{}

// PrepareRootfs leaves the filesystem untouched while exercising the ACK gate.
func (commandOutputRootfs) PrepareRootfs(shim.RootfsRequest) error { return nil }

// TestLoggedInitWrapperUsesOneStoreForBothStreamsAndCompletion validates the
// actual production construction helper using only temporary artifacts.
func TestLoggedInitWrapperUsesOneStoreForBothStreamsAndCompletion(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	owner, err := ownership.NewOwnerKey("op-command-output", operation.Target{Kind: operation.TargetContainer, ID: "container-command-output"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	spec := shim.InitSpec{Owner: owner, SandboxID: "sandbox-command-output", ContainerID: "container-command-output",
		AttemptID: "attempt-command-output", WrapperEvidence: strings.Repeat("a", 64), Process: domain.ProcessSpec{Argv: []string{"/fake/workload"}}}
	identity := logstore.Identity{ContainerID: spec.ContainerID, AttemptID: spec.AttemptID}
	path := filepath.Join(directory, "workload.log")
	logs, err := logstore.Open(path, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	terminal, err := shim.NewFileTerminalStore(filepath.Join(directory, "terminal.json"))
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := newLoggedInitWrapper(spec, commandOutputRunner{}, terminal, commandOutputRootfs{}, logs)
	if err != nil {
		t.Fatal(err)
	}
	request := shim.RootfsRequest{SourceID: "fixture-rootfs", Source: isolation.RootfsConfig{AllowedRoot: "/fixture", Rootfs: "/fixture/rootfs"},
		PIDNamespaceInode: 11, MountNamespaceInode: 12, ConfigurationSHA256: strings.Repeat("c", 64)}
	if _, err := wrapper.PrepareRootfs(request); err != nil {
		t.Fatal(err)
	}
	if _, err := wrapper.Release(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		observed, err := wrapper.Inspect()
		if err == nil && observed.State == shim.StateTerminal {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("fake command finalization did not finish: %+v %v", observed, err)
		}
		time.Sleep(time.Millisecond)
	}
	record, found, err := terminal.Load()
	if err != nil || !found || wrapper.OutputSealError() != nil {
		t.Fatalf("terminal/output: found=%v err=%v seal=%v", found, err, wrapper.OutputSealError())
	}
	reader, err := logstore.OpenReader(path, identity)
	if err != nil {
		t.Fatal(err)
	}
	frames, err := reader.Read(0, 10)
	if err != nil || len(frames) != 2 || frames[0].Stream != logstore.StreamStdout || frames[1].Stream != logstore.StreamStderr ||
		!bytes.Equal(frames[0].Payload, []byte{'o', 0, 'u', 't'}) || !bytes.Equal(frames[1].Payload, []byte("stderr\n")) {
		t.Fatalf("raw output changed: %+v %v", frames, err)
	}
	complete, err := reader.Completion(context.Background(), logstore.SealRequest{Owner: owner, Identity: identity,
		WrapperEvidenceSHA256: spec.WrapperEvidence, TerminalSHA256: record.ChecksumSHA256})
	if err != nil || complete == nil || complete.FinalCursor != 2 || complete.StdoutSequence != 1 || complete.StderrSequence != 1 || complete.StdoutBytes != 4 || complete.StderrBytes != 7 {
		t.Fatalf("wrong store completion: %+v %v", complete, err)
	}
	wrong := spec
	wrong.AttemptID = "attempt-other"
	if _, err := newLoggedInitWrapper(wrong, commandOutputRunner{}, terminal, commandOutputRootfs{}, logs); err == nil {
		t.Fatal("command helper accepted another Attempt's output store")
	}
	if _, err := newLoggedInitWrapper(spec, commandOutputRunner{}, terminal, commandOutputRootfs{}, nil); err == nil {
		t.Fatal("command helper accepted a missing output store")
	}
}
