//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/slim"
)

// capturePublicExecutorStartFailure observes only the finalized init receipt
// after a failed public Start. The private fixture retains the verified terminal
// cause and checksum; a missing or unrelated observation supplies no diagnosis.
func capturePublicExecutorStartFailure(t *testing.T, actor *slim.StorageActorClient, receipts []ownership.Receipt) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, receipt := range receipts {
		if receipt.Kind != ownership.KindInitProcess || !receipt.Adopted {
			continue
		}
		observed, err := actor.ObserveAttempt(ctx, provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt})
		if err != nil || observed.Validate() != nil || observed.Owner != receipt.Owner || observed.State != shim.StateTerminal || observed.Terminal == nil || len(observed.Terminal.Diagnostic) > 2048 {
			t.Log("no verified private Start terminal observation")
			return
		}
		terminal := observed.Terminal
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/start-terminal.json", map[string]any{"operation": "op-smoke-start", "attempt_id": observed.AttemptID, "reason": terminal.Reason, "diagnostic": terminal.Diagnostic, "terminal_sha256": terminal.ChecksumSHA256, "wrapper_evidence_sha256": observed.WrapperEvidence, "observation_sha256": observed.EvidenceSHA256})
		return
	}
}

// capturePublicExecutorFailure records bounded operation and journal stages when
// a native guest test fails. It reads fixture-owned paths and retains only the fixed bootstrap error
// from newborn-unknown. The original test failure and its records remain intact.
func capturePublicExecutorFailure(t *testing.T, harness *rootfulDaemonHarness) {
	t.Helper()
	if !t.Failed() {
		return
	}
	type operationState struct {
		ID     string `json:"id"`
		Stage  string `json:"stage"`
		Result string `json:"result"`
		State  string `json:"state"`
		Reason string `json:"reason"`
	}
	type journalStage struct {
		Index                   uint32  `json:"index"`
		Phase                   string  `json:"phase"`
		Checksum                string  `json:"checksum"`
		BootstrapError          string  `json:"bootstrap_error,omitempty"`
		BundleStep              string  `json:"bundle_step,omitempty"`
		BundleError             string  `json:"bundle_error,omitempty"`
		FinalizeStep            string  `json:"finalize_step,omitempty"`
		FinalizeError           string  `json:"finalize_error,omitempty"`
		PipeAction              string  `json:"pipe_action,omitempty"`
		PipeSequence            *uint64 `json:"pipe_sequence,omitempty"`
		PipeStep                string  `json:"pipe_step,omitempty"`
		PipeError               string  `json:"pipe_error,omitempty"`
		PrivateDiagnosticRead   bool    `json:"private_diagnostic_read,omitempty"`
		PrivateDiagnosticEOF    bool    `json:"private_diagnostic_eof,omitempty"`
		PrivateDiagnosticPrefix []byte  `json:"private_diagnostic_prefix,omitempty"`
		PrivateDiagnosticError  string  `json:"private_diagnostic_error,omitempty"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var operations []operationState
	if api := harness.Client(); api != nil {
		for _, id := range []string{"op-smoke-import", "op-smoke-sandbox", "op-smoke-create", "op-smoke-start", "op-smoke-stop", "op-smoke-delete", "op-smoke-stop-sandbox", "op-smoke-delete-sandbox"} {
			reply, err := api.GetOperation(ctx, id)
			if err == nil {
				op := reply.Operation
				operations = append(operations, operationState{op.ID, op.Stage, op.Result, op.State, op.Reason})
			}
		}
	}
	root := "/m5e/controller/journal"
	var stages []journalStage
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Log("read actor journal for diagnostics", err)
	}
	for _, entry := range entries {
		if len(stages) >= 256 {
			break
		}
		var index uint32
		if _, err := fmt.Sscanf(entry.Name(), "record-%04d.json", &index); err != nil || fmt.Sprintf("record-%04d.json", index) != entry.Name() || !entry.Type().IsRegular() {
			continue
		}
		raw, err := publicIORead(filepath.Join(root, entry.Name()), 1<<20)
		var stage journalStage
		if err != nil || json.Unmarshal(raw, &stage) != nil || stage.Index != index {
			t.Log("unable to read journal stage", entry.Name(), err)
			continue
		}
		if stage.Phase == "newborn-unknown" {
			var record struct {
				Payload struct {
					Error string `json:"error"`
				} `json:"payload"`
			}
			if err := json.Unmarshal(raw, &record); err == nil && len(record.Payload.Error) <= 8192 {
				stage.BootstrapError = record.Payload.Error
			}
		}
		if stage.Phase == "bundle-unknown" || stage.Phase == "finalize-unknown" {
			var record struct {
				Payload struct {
					Step  string `json:"step"`
					Error string `json:"error"`
				} `json:"payload"`
			}
			if err := json.Unmarshal(raw, &record); err == nil && len(record.Payload.Step) <= 64 && len(record.Payload.Error) <= 8192 {
				if stage.Phase == "bundle-unknown" {
					stage.BundleStep, stage.BundleError = record.Payload.Step, record.Payload.Error
				} else {
					stage.FinalizeStep, stage.FinalizeError = record.Payload.Step, record.Payload.Error
				}
			}
		}
		if stage.Phase == "pid1-exchange-unknown" {
			var record struct {
				Payload struct {
					Action    string `json:"action"`
					Sequence  uint64 `json:"sequence"`
					Step      string `json:"step"`
					Error     string `json:"error"`
					Read      bool   `json:"diagnostic_read"`
					EOF       bool   `json:"diagnostic_eof"`
					Prefix    []byte `json:"diagnostic_prefix"`
					ReadError string `json:"diagnostic_error"`
				} `json:"payload"`
			}
			if err := json.Unmarshal(raw, &record); err == nil {
				p := record.Payload
				if len(p.Action) <= 64 && len(p.Step) <= 64 && len(p.Error) <= 4096 && len(p.Prefix) <= 2048 && len(p.ReadError) <= 4096 {
					stage.PipeAction, stage.PipeSequence, stage.PipeStep, stage.PipeError = p.Action, &p.Sequence, p.Step, p.Error
					stage.PrivateDiagnosticRead, stage.PrivateDiagnosticEOF, stage.PrivateDiagnosticPrefix, stage.PrivateDiagnosticError = p.Read, p.EOF, p.Prefix, p.ReadError
				}
			}
		}
		stages = append(stages, stage)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/failure-stages.json", map[string]any{"operations": operations, "actor_records": stages})
}
