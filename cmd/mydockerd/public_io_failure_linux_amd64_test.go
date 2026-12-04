//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"mydocker/internal/iobinding"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
	"mydocker/internal/state"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

// publicIOFailureOriginals preserves the failed run's current raw state before
// daemon shutdown. It only inspects a receipt-bound strong original init; lost
// identity is recorded as unknown and never authorizes retry, signal or cleanup.
func publicIOFailureOriginals(t *testing.T, h *rootfulDaemonHarness, config publicIONativeConfig) {
	t.Helper()
	facts := map[string]any{"schema": 1, "scope": "failure diagnostics only; no admission or cleanup authority", "boot_id": config.BootID, "vm_uuid": config.VMUUID, "candidate_commit": config.Candidate}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := publicIOReadFailureOriginals(ctx, t, h, config, facts)
	if err != nil {
		facts["error"] = err.Error()
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/failure-originals.json", facts)
}

// publicIOReadFailureOriginals copies bytes before validation so a damaged or
// partial record remains diagnosable, then captures actual ACK/host-alias facts
// only while the saved executable/boot/cgroup/start and peer identity agree.
func publicIOReadFailureOriginals(ctx context.Context, t *testing.T, h *rootfulDaemonHarness, config publicIONativeConfig, facts map[string]any) (resultErr error) {
	hostMounts, hostErr := publicIORead("/proc/thread-self/mountinfo", 1<<20)
	if hostErr != nil {
		facts["host_mountinfo_error"] = hostErr.Error()
	} else {
		writeRootfulM5WorkspaceBytes(t, publicIOEvidenceRoot+"/failure-host-mountinfo.raw", hostMounts)
		facts["host_mountinfo_sha256"] = publicIOHash(hostMounts)
	}
	raw, err := publicIORead(h.config.statePath, 8<<20)
	if err != nil {
		return err
	}
	writeRootfulM5WorkspaceBytes(t, publicIOEvidenceRoot+"/failure-state.json", raw)
	fields, err := decodeRootfulCurrentState(raw)
	if err != nil {
		return err
	}
	var operations []state.OperationRecord
	if err := strictjson.Decode(fields["operations"], &operations); err != nil {
		return err
	}
	receipt, err := publicIOFailureInit(operations)
	if err != nil {
		return err
	}
	facts["init_receipt"] = receipt
	var evidence isolation.ProcessEvidence
	if err := strictjson.Decode([]byte(receipt.Attributes["process_evidence"]), &evidence); err != nil {
		return err
	}
	if err := evidence.Validate(); err != nil {
		return err
	}
	if evidence.BootID != config.BootID || evidence.Executable != "/mio/bin/mydocker-shim" {
		return errors.New("failure init is outside the original boot/program")
	}
	process, err := isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), evidence)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, process.Close()) }()
	ownerPath := filepath.Join(h.config.runtimeRoot, "owners", receipt.Owner.Token)
	runtime, err := shim.LoadRuntimeConfig(filepath.Join(ownerPath, "shim.json"))
	if err != nil {
		return err
	}
	if runtime.Owner != receipt.Owner || runtime.Mode != shim.ModeInit || runtime.WrapperEvidence != receipt.Attributes["wrapper_evidence_sha256"] || runtime.ControlSocket != filepath.Join(ownerPath, "control.sock") {
		return errors.New("failure runtime config differs from retained init receipt")
	}
	request := shim.ControlRequest{SchemaVersion: shim.SchemaVersion, RequestID: "public-io-failure-inspect", Owner: receipt.Owner, Action: shim.ActionInspect}
	response, peer, err := shim.DoControlWithExpectedPeer(ctx, runtime.ControlSocket, evidence.PID, request)
	facts["control_response"], facts["peer_pid"] = response, peer
	if err != nil {
		return err
	}
	if err := response.Validate(); err != nil {
		return err
	}
	if response.RequestID != request.RequestID || response.Error != nil || response.Observation == nil || response.Observation.Owner != receipt.Owner {
		return errors.New("failure observation is not an exact successful owner response")
	}
	if err := process.Verify(ctx); err != nil {
		return err
	}
	facts["control_identity_verified"] = true
	if response.Observation.Rootfs != nil && response.Observation.Rootfs.RootfsView != nil {
		mountErr := publicIOFailureNamespaceMounts(ctx, t, process, response.Observation.Rootfs.RootfsView.MountNamespaceInode, facts)
		if mountErr != nil {
			facts["init_mountinfo_error"] = mountErr.Error()
		}
	}
	alias, err := iobinding.OpenPrivateRoot(ownerPath)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, alias.Close()) }()
	identity, err := iobinding.ReadObjectIdentity(alias)
	if err != nil {
		return err
	}
	facts["host_runtime_alias"] = identity
	filesystem, err := storagequota.ObserveDirectory(alias)
	if err != nil {
		return err
	}
	facts["host_runtime_ext4"] = filesystem
	return process.Verify(ctx)
}

// publicIOFailureNamespaceMounts retains the original nsfs handle and strong
// process while copying bounded proc mountinfo. Raw bytes survive a failed final
// identity check, but only a complete before/after/Close observation is verified.
// This diagnostic never joins a namespace or authorizes an effect.
func publicIOFailureNamespaceMounts(ctx context.Context, t *testing.T, process *isolation.ProcessHandle, expectedInode uint64, facts map[string]any) (resultErr error) {
	namespace, err := isolation.OpenNamespaceHandle(ctx, process, isolation.NamespaceMount)
	if err != nil {
		return err
	}
	defer func() {
		resultErr = errors.Join(resultErr, namespace.Close())
		facts["init_mountinfo_identity_verified"] = resultErr == nil
	}()
	evidence, err := namespace.Evidence()
	if err != nil {
		return err
	}
	if expectedInode == 0 || evidence.Inode != expectedInode {
		return errors.New("failure mount namespace differs from original ACK")
	}
	facts["init_mount_namespace"] = evidence
	pid, err := process.VerifiedPID(ctx)
	if err != nil {
		return err
	}
	return publicIOCaptureFailureMounts(func() error {
		if err := namespace.Verify(ctx); err != nil {
			return err
		}
		return publicIOVerifyCurrentFailureNamespace(ctx, process, evidence)
	}, func() ([]byte, error) {
		return publicIORead(fmt.Sprintf("/proc/%d/mountinfo", pid), 1<<20)
	}, func(raw []byte) {
		writeRootfulM5WorkspaceBytes(t, publicIOEvidenceRoot+"/failure-init-mountinfo.raw", raw)
		facts["init_mountinfo_sha256"] = publicIOHash(raw)
	})
}

// publicIOVerifyCurrentFailureNamespace opens a fresh reference to the original
// process's current namespace, instead of mistaking a still-valid held nsfs FD
// for proof that the process has not changed namespaces. Every new FD closes
// once and a Close error invalidates the diagnostic boundary.
func publicIOVerifyCurrentFailureNamespace(ctx context.Context, process *isolation.ProcessHandle, expected isolation.NamespaceEvidence) (resultErr error) {
	current, err := isolation.OpenNamespaceHandle(ctx, process, isolation.NamespaceMount)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, current.Close()) }()
	actual, err := current.Evidence()
	if err != nil {
		return err
	}
	if actual != expected {
		return errors.New("failure original process changed its current mount namespace")
	}
	return current.Verify(ctx)
}

// publicIOCaptureFailureMounts preserves raw failed observations before the
// second strong identity check; callers must not classify a saved file as proof.
func publicIOCaptureFailureMounts(verify func() error, read func() ([]byte, error), save func([]byte)) error {
	if err := verify(); err != nil {
		return err
	}
	raw, err := read()
	if err != nil {
		return err
	}
	save(raw)
	return verify()
}

// TestPublicIOPureFailureMountCapture keeps identity loss and failed reads
// distinct from diagnostic byte preservation without reading real procfs.
func TestPublicIOPureFailureMountCapture(t *testing.T) {
	for _, fail := range []string{"", "before", "read", "after"} {
		t.Run(fail, func(t *testing.T) {
			checks, reads, saves := 0, 0, 0
			err := publicIOCaptureFailureMounts(func() error {
				checks++
				if checks == 1 && fail == "before" || checks == 2 && fail == "after" {
					return errors.New("original lost")
				}
				return nil
			}, func() ([]byte, error) {
				reads++
				if fail == "read" {
					return nil, errors.New("read unknown")
				}
				return []byte("raw rejected inventory\n"), nil
			}, func(raw []byte) {
				saves++
				if string(raw) != "raw rejected inventory\n" {
					t.Fatal("raw evidence changed")
				}
			})
			if (err != nil) != (fail != "") {
				t.Fatal(err)
			}
			if fail == "before" && (reads != 0 || saves != 0) || fail == "read" && saves != 0 || (fail == "" || fail == "after") && saves != 1 {
				t.Fatal(checks, reads, saves)
			}
		})
	}
}

// publicIOFailureInit accepts exactly one fixed-case original init receipt;
// arbitrary diagnostic JSON or numeric process IDs confer no authority.
func publicIOFailureInit(records []state.OperationRecord) (ownership.Receipt, error) {
	var result ownership.Receipt
	found := false
	for _, record := range records {
		if record.Operation.ID != "op-io-create" {
			continue
		}
		if record.Operation.Type != operation.TypeCreate || record.Operation.Target != (operation.Target{Kind: operation.TargetContainer, ID: "io-container"}) {
			return result, errors.New("failure create operation scope differs")
		}
		for _, receipt := range record.Receipts {
			if receipt.Kind != ownership.KindInitProcess {
				continue
			}
			if found || receipt.Validate() != nil || receipt.Owner.OperationID != record.Operation.ID || receipt.Owner.Target != record.Operation.Target || receipt.Attributes["attempt_id"] != "io-attempt" || receipt.Attributes["sandbox_id"] != "io-sandbox" {
				return result, errors.New("failure original init receipt is missing or ambiguous")
			}
			result, found = receipt.Clone(), true
		}
	}
	if !found {
		return result, errors.New("failure occurred before a retained init receipt")
	}
	return result, nil
}

// TestPublicIOPureFailureOriginalSelection rejects absent/duplicate/foreign
// diagnostic ownership while retaining exact strong-evidence bytes for lookup.
func TestPublicIOPureFailureOriginalSelection(t *testing.T) {
	owner, err := ownership.NewOwnerKey("op-io-create", operation.Target{Kind: operation.TargetContainer, ID: "io-container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	record := state.OperationRecord{Operation: operation.Operation{ID: "op-io-create", Type: operation.TypeCreate, Target: owner.Target}, Receipts: []ownership.Receipt{{SchemaVersion: 1, Provider: ownership.ProviderLinux, Kind: ownership.KindInitProcess, Owner: owner, LocalID: "init", EvidenceSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Attributes: map[string]string{"attempt_id": "io-attempt", "sandbox_id": "io-sandbox", "process_evidence": "actual-bound-by-later-strong-validation"}}}}
	actual, err := publicIOFailureInit([]state.OperationRecord{record})
	if err != nil || actual.Owner != owner {
		t.Fatal(actual, err)
	}
	actual.Attributes["attempt_id"] = "changed"
	if record.Receipts[0].Attributes["attempt_id"] != "io-attempt" {
		t.Fatal("diagnostic result aliases original")
	}
	for name, records := range map[string][]state.OperationRecord{"absent": nil, "duplicate": {record, record}} {
		t.Run(name, func(t *testing.T) {
			if _, err := publicIOFailureInit(records); err == nil {
				t.Fatal("ambiguous original accepted")
			}
		})
	}
	raw, _ := json.Marshal(record)
	var wrong state.OperationRecord
	if err := json.Unmarshal(raw, &wrong); err != nil {
		t.Fatal(err)
	}
	wrong.Receipts[0].Attributes["sandbox_id"] = "foreign"
	if _, err := publicIOFailureInit([]state.OperationRecord{wrong}); err == nil {
		t.Fatal("foreign scope accepted")
	}
}
