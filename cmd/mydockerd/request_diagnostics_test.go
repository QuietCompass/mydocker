package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/observability"
	"mydocker/internal/server"
)

// TestRunDaemonWiresPrivateRequestDiagnostics verifies production composition
// logs the retained API cause with valid IDs, bounds text, and omits bad IDs.
func TestRunDaemonWiresPrivateRequestDiagnostics(t *testing.T) {
	root := t.TempDir()
	var logs bytes.Buffer
	var order []string
	constructionStop := errors.New("test stops before binding a socket")
	runtime := &fakeDaemonRuntime{socketPath: filepath.Join(root, "api", "mydockerd.sock"), order: &order}
	err := runDaemon(context.Background(), validDaemonArguments(root), &logs,
		func(context.Context, daemonConfig) (daemonRuntime, error) { return runtime, nil },
		func(config server.Config, _ server.Service) (managedServer, error) {
			if config.ReportInternalError == nil {
				t.Fatal("private request diagnostic sink is not wired")
			}
			config.ReportInternalError("request-diagnostic", "op-diagnostic", v1.WrapError(v1.CodeInternal, "", "internal server error", false, errors.New("kernel\nreadback mismatch")))
			config.ReportInternalError("invalid\nrequest", "invalid\noperation", errors.New(strings.Repeat("x", 9000)))
			return nil, constructionStop
		})
	if !errors.Is(err, constructionStop) {
		t.Fatalf("runDaemon error=%v", err)
	}
	var failures []observability.LogRecord
	for _, line := range bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte{'\n'}) {
		var record observability.LogRecord
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		if err := record.Validate(); err != nil {
			t.Fatal(err)
		}
		if record.Message == "daemon API request failed internally" {
			failures = append(failures, record)
		}
	}
	if len(failures) != 2 {
		t.Fatalf("private failure records=%+v", failures)
	}
	first := failures[0]
	if first.RequestID != "request-diagnostic" || first.OperationID != "op-diagnostic" || first.Error != "kernel readback mismatch" {
		t.Fatalf("lost private cause/correlation: %+v", first)
	}
	second := failures[1]
	if second.RequestID != "" || second.OperationID != "" || len(second.Error) != 8192 {
		t.Fatalf("invalid correlation or unbounded diagnostic: request=%q operation=%q error bytes=%d", second.RequestID, second.OperationID, len(second.Error))
	}
}
