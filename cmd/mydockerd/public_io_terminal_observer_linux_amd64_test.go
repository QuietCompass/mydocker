//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
)

// publicIOTerminalCase requires the exact separate-case opt-in before a test can
// read native paths. The ordinary tagged matrix never supplies either opt-in.
func publicIOTerminalCase(actual, wanted string) error {
	if wanted != "daemon-off" && wanted != "stopped-reopen" || actual != wanted {
		return errors.New("public I/O terminal case requires exact explicit opt-in")
	}
	return nil
}

// publicIOTerminalOriginal retains diagnostic copies of one receipt-bound init;
// only the accompanying live ProcessHandle may authorize an inspect request.
type publicIOTerminalOriginal struct {
	Receipt      ownership.Receipt         `json:"init_receipt"`
	Process      isolation.ProcessEvidence `json:"process"`
	Runtime      shim.RuntimeConfig        `json:"runtime"`
	PolicySHA256 string                    `json:"policy_sha256"`
	RootfsSHA256 string                    `json:"rootfs_sha256"`
	IntentSHA256 string                    `json:"intent_sha256"`
}

// publicIOTerminalObservation records an authenticated read between two strong
// identity checks. Numeric PID and a terminal-looking response alone never pass.
type publicIOTerminalObservation struct {
	Request        shim.ControlRequest  `json:"request"`
	Response       shim.ControlResponse `json:"response"`
	PeerPID        int                  `json:"peer_pid"`
	VerifiedBefore bool                 `json:"verified_before"`
	VerifiedAfter  bool                 `json:"verified_after"`
}

// publicIOTerminalObserver owns the original pidfd until the public reopen has
// preserved its terminal. Any read/identity/Close error is sticky; Close consumes
// its one reference even on error and is never retried by a deferred cleanup.
type publicIOTerminalObserver struct {
	original   publicIOTerminalOriginal
	verify     func(context.Context) error
	inspect    func(context.Context, shim.ControlRequest) (shim.ControlResponse, int, error)
	close      func() error
	count      int
	closed     bool
	closeCalls int
	failure    error
	child      *shim.ChildIdentity
}

// openPublicIOTerminalObserver restores only the original init's pidfd, validates
// its immutable config and I/O policy, and consumes the FD on any partial error.
func openPublicIOTerminalObserver(ctx context.Context, h *rootfulDaemonHarness, config publicIONativeConfig, intent ownership.IOIntent, record state.ContainerAttemptRecord) (_ *publicIOTerminalObserver, resultErr error) {
	var receipt ownership.Receipt
	for _, candidate := range record.HostResources {
		if candidate.Kind == ownership.KindInitProcess {
			if receipt.Kind != "" {
				return nil, errors.New("duplicate original init")
			}
			receipt = candidate.Clone()
		}
	}
	digest, err := ownership.OriginalReceiptDigest(receipt)
	if err != nil || digest != intent.InitReceiptSHA256 || receipt.Owner != intent.Owner {
		return nil, errors.Join(err, errors.New("original init receipt differs"))
	}
	var evidence isolation.ProcessEvidence
	if err := strictjson.Decode([]byte(receipt.Attributes["process_evidence"]), &evidence); err != nil {
		return nil, err
	}
	if err := evidence.Validate(); err != nil {
		return nil, err
	}
	if evidence.BootID != config.BootID || evidence.Executable != "/mio/bin/mydocker-shim" {
		return nil, errors.New("original init boot or executable differs")
	}
	process, err := isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), evidence)
	if err != nil {
		return nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			resultErr = errors.Join(resultErr, process.Close())
		}
	}()
	ownerPath := filepath.Join(h.config.runtimeRoot, "owners", receipt.Owner.Token)
	runtime, err := shim.LoadRuntimeConfig(filepath.Join(ownerPath, "shim.json"))
	if err != nil {
		return nil, err
	}
	if runtime.ControlSocket != filepath.Join(ownerPath, "control.sock") {
		return nil, errors.New("original init control path differs")
	}
	if err := validatePublicIOTerminalRuntime(runtime, receipt, intent, record); err != nil {
		return nil, err
	}
	if err := process.Verify(ctx); err != nil {
		return nil, err
	}
	intentSHA, err := intent.EvidenceDigest()
	if err != nil {
		return nil, err
	}
	observer := &publicIOTerminalObserver{original: publicIOTerminalOriginal{Receipt: receipt, Process: evidence, Runtime: runtime, PolicySHA256: intent.PolicySHA256, RootfsSHA256: intent.RootfsPreparationSHA256, IntentSHA256: intentSHA}, verify: process.Verify, close: process.Close}
	observer.inspect = func(ctx context.Context, request shim.ControlRequest) (shim.ControlResponse, int, error) {
		return shim.DoControlWithExpectedPeer(ctx, runtime.ControlSocket, evidence.PID, request)
	}
	transferred = true
	return observer, nil
}

// validatePublicIOTerminalRuntime supplements LoadRuntimeConfig's full validation
// with the exact immutable original digest and public Attempt process/image join.
// This pure comparison grants no file/process authority by itself.
func validatePublicIOTerminalRuntime(runtime shim.RuntimeConfig, receipt ownership.Receipt, intent ownership.IOIntent, record state.ContainerAttemptRecord) error {
	digest, err := shim.RuntimeConfigEvidence(runtime)
	spec := record.ContainerAttempt.Container.Spec
	if err != nil || digest != runtime.WrapperEvidence || digest != receipt.Attributes["wrapper_evidence_sha256"] {
		return errors.Join(err, errors.New("original runtime document digest differs"))
	}
	if runtime.Owner != receipt.Owner || runtime.Mode != shim.ModeInit || runtime.SandboxID != intent.SandboxID || runtime.ContainerID != "io-container" || runtime.AttemptID != intent.AttemptID || runtime.IO == nil || *runtime.IO != intent.Policy || runtime.IOPolicySHA256 != intent.PolicySHA256 {
		return errors.New("original init config or policy differs")
	}
	if !reflect.DeepEqual(runtime.Process, spec.Process) || runtime.RootfsViewImageDigest != string(spec.ImageDigest) || runtime.WorkspaceImageDigest != string(spec.ImageDigest) {
		return errors.New("original runtime process or image differs from public Attempt")
	}
	return nil
}

// validatePublicIOTerminalObservation applies the full existing response/terminal
// validation before joining exact original scope, policy and peer identity.
func validatePublicIOTerminalObservation(original publicIOTerminalOriginal, observation publicIOTerminalObservation) error {
	if !observation.VerifiedBefore || !observation.VerifiedAfter || observation.PeerPID != original.Process.PID || observation.Request.Owner != original.Receipt.Owner || observation.Request.Action != shim.ActionInspect {
		return errors.New("terminal observation lacks original identity boundary")
	}
	if err := observation.Request.Validate(); err != nil {
		return err
	}
	if err := observation.Response.Validate(); err != nil {
		return err
	}
	response := observation.Response
	if response.RequestID != observation.Request.RequestID || response.Error != nil || response.Observation == nil {
		return errors.New("terminal inspect did not return exact successful response")
	}
	value := response.Observation
	if value.Mode != shim.ModeInit || value.Owner != original.Receipt.Owner || value.SandboxID != original.Runtime.SandboxID || value.ContainerID != original.Runtime.ContainerID || value.AttemptID != original.Runtime.AttemptID || value.WrapperEvidence != original.Runtime.WrapperEvidence || value.IOPolicySHA256 != original.PolicySHA256 {
		return errors.New("terminal inspect scope or I/O policy differs")
	}
	if value.State != shim.StateRunning && value.State != shim.StateTerminal {
		return errors.New("terminal scenario lost the admitted running lifecycle")
	}
	if value.Rootfs == nil || value.Rootfs.EvidenceSHA256 != original.RootfsSHA256 {
		return errors.New("terminal observation lost or changed original rootfs")
	}
	if value.IOSeal == nil || value.IOSeal.PolicySHA256 != original.PolicySHA256 || value.IOSeal.RootfsEvidenceSHA256 != original.RootfsSHA256 || value.IOSeal.BindingSHA256 != original.IntentSHA256 {
		return errors.New("terminal observation lost or changed original admission")
	}
	if value.State == shim.StateTerminal {
		terminal := value.Terminal
		if terminal == nil || terminal.Reason != shim.TerminalChildExit || terminal.Outcome.ExitCode == nil || *terminal.Outcome.ExitCode != 0 || terminal.ChildExit == nil || terminal.ChildExit.WaitError != "" {
			return errors.New("original workload did not report a successful natural exit")
		}
	}
	return nil
}

// Observe performs one read-only exact-peer request between pidfd/proc checks.
// Request IDs are unique so a cached earlier Running response cannot masquerade
// as a new observation. Failures taint this observer before any later call.
func (observer *publicIOTerminalObserver) Observe(ctx context.Context) (result publicIOTerminalObservation, resultErr error) {
	if observer == nil {
		return result, errors.New("nil terminal observer")
	}
	if observer.failure != nil || observer.closed {
		return result, errors.Join(observer.failure, errors.New("terminal observer closed or tainted"))
	}
	defer func() {
		if resultErr != nil {
			observer.failure = errors.Join(observer.failure, resultErr)
		}
	}()
	if observer.verify == nil || observer.inspect == nil || observer.close == nil || observer.count >= 512 {
		return result, errors.New("incomplete or exhausted terminal observer")
	}
	observer.count++
	result.Request = shim.ControlRequest{SchemaVersion: shim.SchemaVersion, RequestID: fmt.Sprintf("io-terminal-inspect-%03d", observer.count), Owner: observer.original.Receipt.Owner, Action: shim.ActionInspect}
	if err := observer.verify(ctx); err != nil {
		return result, err
	}
	result.VerifiedBefore = true
	response, peer, err := observer.inspect(ctx, result.Request)
	result.Response, result.PeerPID = response, peer
	if err != nil {
		return result, err
	}
	if err := observer.verify(ctx); err != nil {
		return result, err
	}
	result.VerifiedAfter = true
	if err := validatePublicIOTerminalObservation(observer.original, result); err != nil {
		return result, err
	}
	value := result.Response.Observation
	if value.State == shim.StateRunning {
		if observer.child != nil && *observer.child != *value.Child {
			return result, errors.New("original workload child changed")
		}
		child := *value.Child
		observer.child = &child
	} else if observer.child == nil || *observer.child != value.Terminal.ChildExit.Identity {
		return result, errors.New("terminal was not produced by originally observed child")
	}
	return result, nil
}

// Close consumes the one original descriptor exactly once and keeps a failed
// Close or earlier observation error visible to every later caller.
func (observer *publicIOTerminalObserver) Close() error {
	if observer == nil {
		return nil
	}
	if !observer.closed {
		observer.closed = true
		if observer.close == nil {
			observer.failure = errors.Join(observer.failure, errors.New("missing terminal observer closer"))
		} else {
			observer.closeCalls++
			observer.failure = errors.Join(observer.failure, observer.close())
		}
	}
	return observer.failure
}

// waitPublicIOTerminal uses authenticated observations, never elapsed wall time,
// as the terminal proof. The retry interval is only a bounded query cadence.
func waitPublicIOTerminal(ctx context.Context, observe func(context.Context) (publicIOTerminalObservation, error), pause func(context.Context) error) (publicIOTerminalObservation, error) {
	for count := 0; count < 256; count++ {
		if err := ctx.Err(); err != nil {
			return publicIOTerminalObservation{}, err
		}
		observation, err := observe(ctx)
		if err != nil {
			return observation, err
		}
		if observation.Response.Observation == nil {
			return observation, errors.New("missing terminal observation")
		}
		if observation.Response.Observation.State == shim.StateTerminal {
			return observation, nil
		}
		if observation.Response.Observation.State != shim.StateRunning {
			return observation, errors.New("unexpected wait state")
		}
		if err := pause(ctx); err != nil {
			return observation, err
		}
	}
	return publicIOTerminalObservation{}, errors.New("terminal observation bound exhausted")
}

// publicIOTerminalPause bounds cancellation latency without treating a timer as
// evidence of workload exit or weakening a failed original identity read.
func publicIOTerminalPause(ctx context.Context) error {
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// publicIOTerminalSnapshot validates one atomic FileStore snapshot and preserves
// the exact I/O intent and all eleven original receipts across terminal recovery.
func publicIOTerminalSnapshot(t *testing.T, h *rootfulDaemonHarness, label string, intent ownership.IOIntent, receipts []ownership.Receipt, phase string) state.ContainerAttemptRecord {
	t.Helper()
	snapshot := captureRootfulM5WorkspaceState(t, h, publicIOEvidenceRoot, label)
	if len(snapshot.Pairs) != 1 {
		t.Fatal("terminal scenario lacks sole original Attempt")
	}
	record := snapshot.Pairs[0]
	if err := record.ContainerAttempt.Validate(); err != nil {
		t.Fatal(err)
	}
	if record.IOIntent == nil || !reflect.DeepEqual(*record.IOIntent, intent) || string(record.ContainerAttempt.Attempt.Phase) != phase || len(record.HostResources) != 11 {
		t.Fatal("terminal snapshot changed original enforcement lifetime")
	}
	if receipts != nil && !reflect.DeepEqual(record.HostResources, receipts) {
		t.Fatal("terminal snapshot replaced original receipts")
	}
	for _, receipt := range record.HostResources {
		if err := receipt.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	return record
}

// publicIOTerminalWaitAPI uses the public long-poll decoder until the exact
// Attempt's captured natural exit is visible; it never seeds terminal metadata.
func publicIOTerminalWaitAPI(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, label string) {
	t.Helper()
	for {
		terminal, err := h.Client().WaitContainer(ctx, "io-container", "io-attempt", 10000)
		if err != nil {
			t.Fatal(err)
		}
		if terminal.Container.Status.Phase == "stopped" {
			if terminal.Container.Status.Outcome.ExitCode == nil || *terminal.Container.Status.Outcome.ExitCode != 0 {
				t.Fatal("public original terminal outcome differs")
			}
			writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/"+label+".json", terminal)
			return
		}
		if err := ctx.Err(); err != nil {
			t.Fatal(err)
		}
	}
}
