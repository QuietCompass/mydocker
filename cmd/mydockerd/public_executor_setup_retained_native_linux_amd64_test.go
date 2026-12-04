//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
	clientapi "mydocker/pkg/client"
)

// TestNativePublicExecutorSetupRetained omits only the image's empty projection target.
// The isolated guest witnesses the original partial Create, its replay and a refused reopen.
func TestNativePublicExecutorSetupRetained(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "setup-retained" {
		t.Skip("dedicated setup-retained guest disabled")
	}
	runNativePublicExecutor(t, nil, "setup-retained")
}

const retainedCreateID = "op-smoke-create"

// retainedSetupFacts combines durable unadopted receipts with separate live observations.
// Each guest observation uses the same fixed cgroup, snapshot and immutable actor journal.
type retainedSetupFacts struct {
	Create        state.OperationRecord
	Pair          state.ContainerAttemptRecord
	Journal       []string
	Cgroup, Upper rootfulM5WorkspaceIdentity
}

// verifyPublicSetupRetained issues the original Create twice, stops the daemon and
// exercises normal startup against the retained graph without issuing a third mutation.
func verifyPublicSetupRetained(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, manager *cgroupv2.Manager, req v1.CreateContainerRequest, guest publicExecutorGuest, stage func(string)) {
	t.Helper()
	var first retainedSetupFacts
	for i, label := range []string{"first", "replay"} {
		stage("setup-" + label)
		_, err := h.Client().CreateContainer(ctx, retainedCreateID, "smoke-sandbox", req)
		var remote *clientapi.RemoteError
		if !errors.As(err, &remote) || remote.StatusCode != http.StatusInternalServerError || remote.Envelope.Error.Code != v1.CodeInternal || remote.Envelope.Error.Message != "internal server error" || remote.Envelope.OperationID != retainedCreateID {
			t.Fatalf("expected correlated public setup failure, got %v", err)
		}
		writeRootfulM5WorkspaceJSON(t, filepath.Join(executorEvidence, label+"-error.json"), remote)
		response, err := h.Client().GetOperation(ctx, retainedCreateID)
		if err != nil {
			t.Fatal(err)
		}
		op := response.Operation
		writeRootfulM5WorkspaceJSON(t, filepath.Join(executorEvidence, label+"-operation.json"), op)
		facts := captureRetainedSetup(t, h, manager, req, guest, label)
		if op.ID != retainedCreateID || op.Type != "create" || op.Target.ID != req.ContainerID || op.Stage != string(operation.StageBundlePrepare) || op.State != string(operation.StateRunning) || op.Result != string(operation.ResultPending) || (op.Fingerprint.SHA256 != facts.Create.Operation.Fingerprint.SHA256 || op.Fingerprint.Version != facts.Create.Operation.Fingerprint.Version) {
			t.Fatal("public operation differs from original incomplete Create")
		}
		if i == 0 {
			first = facts
		} else if !reflect.DeepEqual(facts, first) {
			t.Fatal("public Create replay changed original pending graph or resources")
		}
	}
	stage("reopen")
	if err := h.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(h.config.socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old UDS remained after graceful stop", err)
	}
	err := h.Start(ctx)
	if err == nil || !strings.Contains(err.Error(), "production daemon exited before UDS readiness") || !strings.Contains(err.Error(), "incomplete or ambiguous Executor operation during recovery") || h.Client() != nil {
		t.Fatalf("reopen did not refuse the original unfinished Create before UDS readiness: %v", err)
	}
	if _, err := os.Lstat(h.config.socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("UDS appeared on refused reopen", err)
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(executorEvidence, "reopen-error.json"), map[string]string{"error": err.Error()})
	stage("retained-after-reopen")
	final := captureRetainedSetup(t, h, manager, req, guest, "reopened")
	if !reflect.DeepEqual(first, final) {
		t.Fatal("refused reopen changed original partial graph or resources")
	}
}

// captureRetainedSetup checks the exact original create owner and all eight pending
// inverses against the current state file, then reads the kernel cgroup and physical upper.
func captureRetainedSetup(t *testing.T, h *rootfulDaemonHarness, manager *cgroupv2.Manager, req v1.CreateContainerRequest, guest publicExecutorGuest, label string) retainedSetupFacts {
	t.Helper()
	snap := captureRootfulM5WorkspaceState(t, h, executorEvidence, label)
	raw, err := publicIORead(filepath.Join(executorEvidence, label+"-state.json"), 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := decodeRootfulCurrentState(raw)
	if err != nil {
		t.Fatal(err)
	}
	var ops []state.OperationRecord
	if err := json.Unmarshal(fields["operations"], &ops); err != nil {
		t.Fatal(err)
	}
	var f retainedSetupFacts
	if len(snap.Sandboxes) != 1 || len(snap.Pairs) != 1 || len(ops) != 3 {
		t.Fatal("original setup inventories differ")
	}
	f.Pair = snap.Pairs[0]
	pair := f.Pair.ContainerAttempt
	for _, r := range ops {
		if r.Operation.ID == retainedCreateID {
			f.Create = r
		}
	}
	r := f.Create
	if pair.Container.ID != domain.ContainerID(req.ContainerID) || pair.Container.Spec.ImageDigest != req.ImageDigest || pair.Attempt.ID != domain.AttemptID(req.AttemptID) || pair.Attempt.SandboxID != "smoke-sandbox" || pair.Attempt.Phase != domain.AttemptCreating || len(f.Pair.HostResources) != 0 || f.Pair.FailedCreateRollbackProof != nil || f.Pair.CreateBinding == nil || f.Pair.CreateBinding.RequestFingerprint != r.Operation.Fingerprint || f.Pair.CreateBinding.CreateOperationID != retainedCreateID || f.Pair.ExecutorBinding == nil || f.Pair.ExecutorBinding.ExecutableSHA256 != guest.ExecutorSHA256 || !reflect.DeepEqual(r.ExecutorBinding, f.Pair.ExecutorBinding) {
		t.Fatal("retained pair lacks its original catalog, create binding or pending status")
	}
	if r.Operation.Validate() != nil || r.Operation.ID != retainedCreateID || r.Operation.Stage != operation.StageBundlePrepare || r.Operation.State != operation.StateRunning || r.Operation.Result != operation.ResultPending || r.RollbackCause != nil || len(r.Releases) != 0 || len(r.Receipts) != 10 || len(r.Rollback) != 8 || !ownership.IsExecutorReceiptJournal(r.Receipts) || ownership.ValidateReceiptJournalPrefix(operation.TargetContainer, r.Receipts) != nil {
		t.Fatal("incomplete setup must retain ten unadopted originals and eight pending inverses")
	}
	owner := r.Receipts[0].Owner
	if owner.OperationID != retainedCreateID || r.Receipts[9].Kind != ownership.KindBundle {
		t.Fatal("partial setup has a different owner or last receipt")
	}
	for _, receipt := range r.Receipts {
		if receipt.Owner != owner || receipt.Adopted {
			t.Fatal("foreign or adopted partial receipt", receipt.Kind)
		}
	}
	// The original init owns both namespace observations. Only these eight receipts arm distinct inverses.
	for i, index := range []int{0, 1, 2, 3, 6, 7, 8, 9} {
		inverse := r.Rollback[i]
		original, _, err := ownership.ReceiptFromDescriptor(inverse.Descriptor)
		if err != nil || inverse.Started || inverse.Succeeded || inverse.LastError != "" || inverse.Attempts != 0 || !reflect.DeepEqual(original, r.Receipts[index]) {
			t.Fatal("unproved pending inverse", i, err)
		}
	}
	var originalGroup rootfulM5WorkspaceIdentity
	f.Journal, originalGroup = readRetainedSetupJournal(t, guest, r.Receipts, label)
	path, err := manager.AttemptPath(pair.Attempt.SandboxID, pair.Attempt.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.Cgroup = readRootfulM5WorkspaceIdentity(t, path)
	if f.Cgroup != originalGroup {
		t.Fatal("current cgroup differs from actor's original pin intent")
	}
	_, dir := observePublicExecutorUpper(t, label, req.AttemptID, r.Receipts)
	f.Upper = readRootfulM5WorkspaceIdentity(t, filepath.Join(dir, "upper"))
	writeRootfulM5WorkspaceJSON(t, filepath.Join(executorEvidence, label+"-objects.json"), map[string]any{"cgroup": f.Cgroup, "upper": f.Upper, "journal_file_sha256": f.Journal})
	return f
}

type retainedSetupRecord struct {
	Index    int    `json:"index"`
	Phase    string `json:"phase"`
	Checksum string `json:"checksum"`
	Previous string `json:"previous"`
	Origin   struct {
		Boot        string `json:"boot_id"`
		Incarnation string `json:"incarnation"`
	} `json:"origin"`
	Scope   *provider.ExecutorActorReference `json:"scope"`
	Payload json.RawMessage                  `json:"payload"`
}

// readRetainedSetupJournal checks the ordered hash chain and original actor scope.
// It saves the physical pin and failure records, without copying the private shim configuration.
func readRetainedSetupJournal(t *testing.T, guest publicExecutorGuest, receipts []ownership.Receipt, label string) ([]string, rootfulM5WorkspaceIdentity) {
	t.Helper()
	dir := "/m5e/controller/journal"
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) < 6 || len(entries) > 256 {
		t.Fatal("bounded original actor records", err)
	}
	original := receipts[3]
	scope := provider.ExecutorActorReference{SchemaVersion: 1, Owner: original.Owner, Incarnation: original.Attributes["actor_incarnation"], BirthSHA256: original.Attributes["actor_birth_sha256"], SandboxID: "smoke-sandbox", AttemptID: "smoke-attempt"}
	var prior string
	var hashes []string
	var relevant []string
	var group rootfulM5WorkspaceIdentity
	for i, entry := range entries {
		name := fmt.Sprintf("record-%04d.json", i)
		if entry.Name() != name || !entry.Type().IsRegular() {
			t.Fatal("foreign journal entry", entry.Name())
		}
		raw, err := publicIORead(filepath.Join(dir, name), 1<<20)
		var rec retainedSetupRecord
		if err != nil || json.Unmarshal(raw, &rec) != nil || rec.Index != i || rec.Previous != prior || rec.Origin.Boot != guest.BootID || rec.Origin.Incarnation != scope.Incarnation {
			t.Fatal("journal scope or previous checksum differs", name, err)
		}
		var envelope map[string]json.RawMessage
		if err := json.Unmarshal(raw, &envelope); err != nil {
			t.Fatal(err)
		}
		envelope["checksum"] = json.RawMessage(`""`)
		checksum, err := ownership.EvidenceDigest(envelope)
		if err != nil || checksum != rec.Checksum {
			t.Fatal("actor journal checksum", name, err)
		}
		prior = rec.Checksum
		hashes = append(hashes, publicIOHash(raw))
		switch rec.Phase {
		case "pin-before", "bundle-complete", "finalize-before", "rootfs-metadata-ready", "pid1-exchange-unknown", "finalize-unknown":
			if rec.Scope == nil || *rec.Scope != scope {
				t.Fatal("wrong original actor scope", name)
			}
			relevant = append(relevant, rec.Phase)
			switch rec.Phase {
			case "pin-before":
				var pin struct {
					Owner  ownership.OwnerKey         `json:"owner"`
					Cgroup rootfulM5WorkspaceIdentity `json:"cgroup"`
				}
				if json.Unmarshal(rec.Payload, &pin) != nil || pin.Owner != scope.Owner || pin.Cgroup.Inode == 0 {
					t.Fatal("invalid original cgroup")
				}
				group = pin.Cgroup
			case "pid1-exchange-unknown":
				if err := validateRetainedSetupDiagnostic(rec.Payload); err != nil {
					t.Fatal(err)
				}
			case "finalize-unknown":
				var incident struct{ Step, Error string }
				if json.Unmarshal(rec.Payload, &incident) != nil || incident.Step != "exchange-finalize" || incident.Error != "storage actor PID1 finalize read-reply: EOF" {
					t.Fatal("wrong finalization incident")
				}
			}
			if rec.Phase == "pin-before" || rec.Phase == "pid1-exchange-unknown" || rec.Phase == "finalize-unknown" {
				writeRootfulM5WorkspaceBytes(t, filepath.Join(executorEvidence, label+"-"+rec.Phase+".json"), raw)
			}
		case "finalize-ready", "actor-unknown", "remove-before", "remove-closed":
			t.Fatal("unexpected completed, cleanup or lost actor stage", rec.Phase)
		}
	}
	if !reflect.DeepEqual(relevant, []string{"pin-before", "bundle-complete", "finalize-before", "rootfs-metadata-ready", "pid1-exchange-unknown", "finalize-unknown"}) {
		t.Fatal("required single ordered partial finalization", relevant)
	}
	return hashes, group
}
