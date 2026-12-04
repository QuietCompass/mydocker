//go:build linux && amd64

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	v1 "mydocker/api/runtime/v1"
	clientapi "mydocker/pkg/client"
)

const rootfulM5WorkspaceMarker = "M5_WORKSPACE_FACTS "

// readWorkspaceLogPage is shared by the live facts observer and final archive
// collector; both must honor the public client's 100-frame request bound.
func readWorkspaceLogPage(ctx context.Context, client *clientapi.Client, containerID, attemptID string, cursor v1.LogCursor) (v1.LogListResponse, error) {
	return client.Logs(ctx, containerID, attemptID, cursor, 100)
}

// readWorkspaceFacts accumulates exact-Attempt public pages under the caller's
// single deadline, accepting only one complete newline-terminated JSON record.
// It performs no lifecycle action and treats a partial marker as incomplete.
func readWorkspaceFacts(ctx context.Context, client *clientapi.Client, containerID, attemptID string) ([]byte, error) {
	var cursor v1.LogCursor
	var payload []byte
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		page, err := readWorkspaceLogPage(ctx, client, containerID, attemptID, cursor)
		if err != nil && clientapi.CodeOf(err) != v1.CodeUnavailable {
			return nil, fmt.Errorf("read complete Workspace facts: %w", err)
		}
		if err == nil {
			for _, frame := range page.Frames {
				if frame.Stream != "stdout" {
					return nil, fmt.Errorf("Workspace probe stderr before complete facts: %q", frame.Payload)
				}
				payload = append(payload, frame.Payload...)
			}
			if len(payload) > 32<<20 {
				return nil, errors.New("Workspace facts exceed bounded raw output")
			}
			cursor = page.NextCursor
			if newline := bytes.IndexByte(payload, '\n'); newline >= 0 {
				if page.HasMore || newline != len(payload)-1 || !bytes.HasPrefix(payload, []byte(rootfulM5WorkspaceMarker)) || bytes.Count(payload, []byte(rootfulM5WorkspaceMarker)) != 1 || !json.Valid(payload[len(rootfulM5WorkspaceMarker):newline]) {
					return nil, errors.New("Workspace output is not exactly one complete JSON facts record")
				}
				return payload, nil
			}
			if page.HasMore {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("complete Workspace facts did not arrive within the single observation budget: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}
