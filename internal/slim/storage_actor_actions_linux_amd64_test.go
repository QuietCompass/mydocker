//go:build linux && amd64

package slim

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

// TestStorageActorGateReplaysOnlyUnconsumedStart exercises the actor's normal
// gate coordinator with fake wrapper states. No child or local namespace runs.
func TestStorageActorGateReplaysOnlyUnconsumedStart(t *testing.T) {
	for _, c := range []struct {
		name, state string
		wrapper     shim.State
		want        []string
		fails       bool
	}{
		{"fresh", artifactStateClosed, shim.StatePrepared, []string{"inspect", "consuming", "release", "released"}, false},
		{"resume prepared", artifactStateConsuming, shim.StatePrepared, []string{"inspect", "release", "released"}, false},
		{"previous delivery", artifactStateConsuming, shim.StateTerminal, []string{"inspect", "released"}, false},
		{"replay", artifactStateReleased, shim.StateRunning, []string{"inspect"}, false},
		{"unexpected active", artifactStateClosed, shim.StateRunning, []string{"inspect"}, true},
		{"unexpected prepared", artifactStateReleased, shim.StatePrepared, []string{"inspect"}, true},
		{"foreign state", "bad", shim.StatePrepared, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls []string
			inspect := func() (shim.ControlResponse, error) {
				calls = append(calls, "inspect")
				return shim.ControlResponse{Observation: &shim.Observation{State: c.wrapper}}, nil
			}
			release := func() (shim.ControlResponse, error) {
				calls = append(calls, "release")
				return shim.ControlResponse{Observation: &shim.Observation{State: shim.StateRunning}}, nil
			}
			advance := func(next string) error { calls = append(calls, next); return nil }
			_, err := releaseStorageActorGate(c.state, inspect, release, advance)
			if (err != nil) != c.fails || !reflect.DeepEqual(calls, c.want) {
				t.Fatal(calls, err)
			}
		})
	}
}

// TestStorageActorGateRequiresDurableIntentAndTypedResult checks that a lost
// persistence result prevents start, and an actual wrapper failure stays typed.
func TestStorageActorGateRequiresDurableIntentAndTypedResult(t *testing.T) {
	inspect := func() (shim.ControlResponse, error) {
		return shim.ControlResponse{Observation: &shim.Observation{State: shim.StatePrepared}}, nil
	}
	unavailable := &shim.Error{Code: shim.CodeUnavailable, Message: "original child not ready"}
	for _, failIntent := range []bool{true, false} {
		sent := 0
		release := func() (shim.ControlResponse, error) { sent++; return shim.ControlResponse{Error: unavailable}, nil }
		advance := func(state string) error {
			if state != artifactStateConsuming {
				t.Fatal("published released on wrapper error")
			}
			if failIntent {
				return errors.New("sync lost")
			}
			return nil
		}
		got, err := releaseStorageActorGate(artifactStateClosed, inspect, release, advance)
		if failIntent && (sent != 0 || err == nil) || !failIntent && (sent != 1 || err != nil || got.Error != unavailable) {
			t.Fatal(sent, got, err)
		}
	}
}

// TestStorageActorSignalResponseBindsOriginalChildAndOperation checks the real
// client validation with independent signed facts, including a valid delivery
// returned for a different observed child or a different Kill step.
func TestStorageActorSignalResponseBindsOriginalChildAndOperation(t *testing.T) {
	_, expected, nonce := storageActorResponseFixture(t)
	ref := expected.reference
	newborn, err := newStorageActorReceipt(ref, ownership.ProviderLinux, ownership.KindInitProcess, "executor-newborn-v1", nil, "test original")
	if err != nil {
		t.Fatal(err)
	}
	newborn.Adopted = true
	call := storageActorAction{Reference: ref, Signal: &providerapi.SignalRequest{Owner: ref.Owner, Process: newborn, ActionOperationID: "kill-original", Step: providerapi.SignalStepInitial, Signal: providerapi.SignalTERM}}
	req, _, err := call.control(actorSignal, nonce)
	if err != nil {
		t.Fatal(err)
	}
	_, ack, _ := ioR3DNSFixture(t)
	wrapper := strings.Repeat("b", 64)
	final, err := newStorageActorReceipt(ref, ownership.ProviderLinux, ownership.KindRootfsMount, "namespace-executor-v1", map[string]string{"wrapper_evidence_sha256": wrapper, "rootfs_evidence_sha256": ack.EvidenceSHA256}, "test finalized")
	if err != nil {
		t.Fatal(err)
	}
	child := shim.ChildIdentity{Handle: "original-child", EvidenceSHA256: strings.Repeat("d", 64)}
	observed := shim.Observation{SchemaVersion: 1, Mode: shim.ModeInit, Owner: ref.Owner, SandboxID: ref.SandboxID, ContainerID: domain.ContainerID(ref.Owner.Target.ID), AttemptID: ref.AttemptID, State: shim.StateRunning, WrapperEvidence: wrapper, Child: &child, Rootfs: &ack}
	resignWallTimeObservation(t, &observed)
	delivery := shim.SignalDelivery{Identity: child, Signal: req.Signal, Delivered: true, DeliveredAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	delivery.EvidenceSHA256, err = ownership.EvidenceDigest(struct {
		Identity    shim.ChildIdentity `json:"identity"`
		Signal      shim.Signal        `json:"signal"`
		Delivered   bool               `json:"delivered"`
		DeliveredAt time.Time          `json:"delivered_at"`
	}{child, req.Signal, true, delivery.DeliveredAt})
	if err != nil {
		t.Fatal(err)
	}
	callDigest, err := ownership.EvidenceDigest(call)
	if err != nil {
		t.Fatal(err)
	}
	result := storageActorActionResult{Nonce: nonce, RequestSHA256: callDigest, Final: final, Subject: &observed, Control: &shim.ControlResponse{SchemaVersion: 1, RequestID: req.RequestID, Delivery: &delivery}}
	if err := result.validate(call, actorSignal, nonce); err != nil {
		t.Fatal(err)
	}
	other := observed.Clone()
	other.Child.Handle = "another-child"
	resignWallTimeObservation(t, &other)
	result.Subject = &other
	if result.validate(call, actorSignal, nonce) == nil {
		t.Fatal("accepted another live child's valid delivery")
	}
	result.Subject = &observed
	result.Control.RequestID = "inspect-" + nonce
	if result.validate(call, actorSignal, nonce) == nil {
		t.Fatal("inspection authorized signal delivery")
	}
	result.Control.RequestID = req.RequestID
	changed := *call.Signal
	changed.ActionOperationID = "kill-next"
	call.Signal = &changed
	if result.validate(call, actorSignal, nonce) == nil {
		t.Fatal("old delivery authorized a new operation")
	}
}

// TestStorageActorAdoptedControlKeepsExactCreateOriginal distinguishes the
// pre-adoption Create read from public mutations and preserves the caller's
// adopted receipt when constructing a cgroup attachment observation.
func TestStorageActorAdoptedControlKeepsExactCreateOriginal(t *testing.T) {
	birth, stage, _ := storageActorBundleFixture(t)
	ref := stage.Reference
	newborn, err := newStorageActorReceipt(ref, ownership.ProviderLinux, ownership.KindInitProcess, "executor-newborn-v1", nil, "original child")
	if err != nil {
		t.Fatal(err)
	}
	before := providerapi.AttachProcessRequest{Owner: birth.Owner, Process: newborn, Cgroup: birth.Cgroup}
	after := before
	after.Process, err = before.Process.Adopt()
	if err != nil {
		t.Fatal(err)
	}
	after.Cgroup, err = before.Cgroup.Adopt()
	if err != nil {
		t.Fatal(err)
	}
	if err := requireStorageActorReceipt(storageActorOriginalProjection(after.Process), before.Process); err != nil || !after.Process.Adopted {
		t.Fatal("adoption projection lost original", err)
	}
	copy := after.Process.Clone()
	copy.Attributes["component_sha256"] = strings.Repeat("9", 64)
	copy.EvidenceSHA256, err = storageActorReceiptDigest(copy)
	if err != nil {
		t.Fatal(err)
	}
	if err := requireStorageActorReceipt(storageActorOriginalProjection(copy), newborn); err == nil {
		t.Fatal("changed adopted receipt matched original")
	}
	observed, err := providerapi.NewAttachmentObservation(after)
	if err != nil || observed.ValidateFor(after) != nil || observed.ValidateFor(before) == nil {
		t.Fatal("attachment lost the caller's adoption phase", err)
	}
	signal := providerapi.SignalRequest{Owner: birth.Owner, Process: newborn, ActionOperationID: "op-terminate", Step: providerapi.SignalStepInitial, Signal: providerapi.SignalTERM}
	call := storageActorAction{Reference: ref, Signal: &signal}
	if _, _, err := call.control(actorSignal, "read"); err == nil {
		t.Fatal("unadopted child authorized a signal")
	}
	signal.Process = after.Process
	if _, _, err := call.control(actorSignal, "read"); err != nil {
		t.Fatal("valid adopted original rejected", err)
	}
}

// TestStorageActorRetiredObservationNeverAuthorizesDelivery proves that only
// an observed finalized terminal/prepared state can be returned by closed owners.
func TestStorageActorRetiredObservationNeverAuthorizesDelivery(t *testing.T) {
	_, expected, nonce := storageActorResponseFixture(t)
	ref := expected.reference
	process, err := newStorageActorReceipt(ref, ownership.ProviderLinux, ownership.KindInitProcess, "executor-newborn-v1", nil, "original")
	if err != nil {
		t.Fatal(err)
	}
	process.Adopted = true
	call := storageActorAction{Reference: ref, Observe: &providerapi.OwnedReceiptRequest{Owner: ref.Owner, Receipt: process}}
	_, ack, _ := ioR3DNSFixture(t)
	wrapper := strings.Repeat("e", 64)
	final, err := newStorageActorReceipt(ref, ownership.ProviderLinux, ownership.KindRootfsMount, "namespace-executor-v1", map[string]string{"wrapper_evidence_sha256": wrapper, "rootfs_evidence_sha256": ack.EvidenceSHA256}, "before close")
	if err != nil {
		t.Fatal(err)
	}
	observed := shim.Observation{SchemaVersion: 1, Mode: shim.ModeInit, Owner: ref.Owner, SandboxID: ref.SandboxID, ContainerID: domain.ContainerID(ref.Owner.Target.ID), AttemptID: ref.AttemptID, State: shim.StatePrepared, WrapperEvidence: wrapper, Rootfs: &ack}
	resignWallTimeObservation(t, &observed)
	digest, err := ownership.EvidenceDigest(call)
	if err != nil {
		t.Fatal(err)
	}
	result := storageActorActionResult{Nonce: nonce, RequestSHA256: digest, Final: final, Retired: &observed}
	if err := result.validate(call, actorObserve, nonce); err != nil {
		t.Fatal(err)
	}
	result.Control = &shim.ControlResponse{}
	if result.validate(call, actorObserve, nonce) == nil {
		t.Fatal("accepted a live response with the historical observation")
	}
	result.Control = nil
	observed.State = shim.StateStarting
	resignWallTimeObservation(t, &observed)
	if result.validate(call, actorObserve, nonce) == nil {
		t.Fatal("starting state qualified after PID1 retirement")
	}
}

// TestStorageActorUnpublishedGateRemovesOnlyOriginal verifies partial-file
// rollback using ordinary files, including an unrelated replacement of the name.
func TestStorageActorUnpublishedGateRemovesOnlyOriginal(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		dirname := t.TempDir()
		dir, err := os.Open(dirname)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dirname, "gate.tmp")
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if replaced {
			if err := os.Rename(path, filepath.Join(dirname, "moved")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		err = removeUnpublishedStorageActorGate(dir, "gate.tmp", file)
		if (err != nil) != replaced {
			t.Fatal("partial Gate rollback", replaced, err)
		}
		if closeErr := errors.Join(file.Close(), dir.Close()); closeErr != nil {
			t.Fatal(closeErr)
		}
		if replaced {
			raw, err := os.ReadFile(path)
			if err != nil || string(raw) != "replacement" {
				t.Fatal("changed replacement", err)
			}
		} else if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("partial original remained", err)
		}
	}
}
