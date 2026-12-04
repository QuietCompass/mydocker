//go:build linux && amd64

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	clientapi "mydocker/pkg/client"
)

// workspaceFactsClient serves one-byte frames over a real unprivileged UDS.
// Each page independently enforces the public request bound and exact cursor;
// it never starts a daemon, shim, workload or privileged fixture.
func workspaceFactsClient(t *testing.T, payload []byte) (*clientapi.Client, *atomic.Int64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "api.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	calls := &atomic.Int64{}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(v1.HeaderRequestID, r.Header.Get(v1.HeaderRequestID))
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil || limit < 1 || limit > 100 || r.Method != http.MethodGet || r.URL.Path != "/v1/containers/container-facts/logs" || r.URL.Query().Get("attempt_id") != "attempt-facts" {
			t.Errorf("invalid public request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		after, err := v1.ParseLogCursor(v1.LogCursor(r.URL.Query().Get("after")), "container-facts", "attempt-facts")
		if err != nil || after > uint64(len(payload)) {
			t.Errorf("invalid resume cursor: %d %v", after, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		end := int(after) + limit
		if after == 0 {
			end = 5 // Initially only a partial marker is durable; later reads reveal the rest.
		}
		if end > len(payload) {
			end = len(payload)
		}
		frames := make([]v1.LogFrame, 0, end-int(after))
		for index := int(after); index < end; index++ {
			data := []byte{payload[index]}
			hash := sha256.Sum256(data)
			frames = append(frames, v1.LogFrame{ContainerID: "container-facts", AttemptID: "attempt-facts", Stream: "stdout", Cursor: uint64(index + 1), Sequence: uint64(index + 1), Payload: data, PayloadSHA256: hex.EncodeToString(hash[:])})
		}
		cursor, err := v1.NewLogCursor("container-facts", "attempt-facts", uint64(end))
		if err != nil {
			t.Error(err)
			return
		}
		response := v1.LogListResponse{Frames: frames, NextCursor: cursor, HasMore: after != 0 && end < len(payload)}
		if err := response.Validate(); err != nil {
			t.Errorf("invalid server fixture: %v", err)
			return
		}
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Error(err)
		}
	})}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve ordinary UDS: %v", err)
		}
	}()
	t.Cleanup(func() { _ = server.Close() })
	client, err := clientapi.New(clientapi.Config{SocketPath: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client, calls
}

// TestWorkspaceFactsPublicPagination reproduces the rejected 128-frame request
// through the actual client and then requires complete multi-page JSON assembly.
func TestWorkspaceFactsPublicPagination(t *testing.T) {
	payload := []byte(rootfulM5WorkspaceMarker + `{"data":"` + strings.Repeat("x", 220) + `"}` + "\n")
	client, calls := workspaceFactsClient(t, payload)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	actual, err := readWorkspaceFacts(ctx, client, "container-facts", "attempt-facts")
	if err != nil || !bytes.Equal(actual, payload) {
		t.Fatalf("complete public output: %q %v", actual, err)
	}
	if calls.Load() < 3 {
		t.Fatalf("did not traverse partial marker and multiple public pages: %d", calls.Load())
	}
}

// TestWorkspaceFactsRejectsTrailingRecord ensures a complete first JSON object
// cannot hide a second record or trailing bytes in the same retained page.
func TestWorkspaceFactsRejectsTrailingRecord(t *testing.T) {
	for _, suffix := range []string{"extra", "\n", rootfulM5WorkspaceMarker + "{}\n"} {
		client, _ := workspaceFactsClient(t, []byte(rootfulM5WorkspaceMarker+"{}\n"+suffix))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := readWorkspaceFacts(ctx, client, "container-facts", "attempt-facts")
		cancel()
		if err == nil || !strings.Contains(err.Error(), "exactly one complete JSON") {
			t.Fatalf("trailing output accepted: %q %v", suffix, err)
		}
	}
}

// TestWorkspaceFactsRejectsTrailingPage places the complete first record exactly
// at a page boundary; advertised trailing bytes cannot be hidden in the next page.
func TestWorkspaceFactsRejectsTrailingPage(t *testing.T) {
	first := rootfulM5WorkspaceMarker + `{"data":"` + strings.Repeat("x", 74) + `"}` + "\n"
	if len(first) != 105 {
		t.Fatalf("fixture must end after initial 5 and full 100-frame pages: %d", len(first))
	}
	client, _ := workspaceFactsClient(t, []byte(first+"extra"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := readWorkspaceFacts(ctx, client, "container-facts", "attempt-facts"); err == nil {
		t.Fatal("complete first page hid known trailing output")
	}
}

// TestWorkspaceFactsCanceledContext refuses to outlive the caller's single
// observation budget; no successful output can be inferred from cancellation.
func TestWorkspaceFactsCanceledContext(t *testing.T) {
	client, _ := workspaceFactsClient(t, []byte(rootfulM5WorkspaceMarker+"{}\n"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := readWorkspaceFacts(ctx, client, "container-facts", "attempt-facts"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled observation: %v", err)
	}
}
