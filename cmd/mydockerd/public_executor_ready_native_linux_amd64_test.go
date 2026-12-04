//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/strictjson"
	"mydocker/pkg/client"
)

// verifyPublicExecutorReady checks the image application's advertised loopback
// socket and real per-process incarnation after the original controller accepts
// its independent application budget and writes the readiness frame to stdout.
func verifyPublicExecutorReady(raw []byte) error {
	var metadata publicExecutorReady
	if err := strictjson.Decode(raw, &metadata); err != nil {
		return err
	}
	return verifyPublicReadyOwner(metadata, "smoke-attempt")
}

// waitPublicExecutorApplication follows only public bounded log frames. Start
// acknowledges the runtime handshake; the reference application installs its
// graceful signal handler before publishing the independent application-ready
// event. Consuming that event avoids timing assumptions before KillContainer.
func waitPublicExecutorApplication(t *testing.T, ctx context.Context, api *client.Client) {
	t.Helper()
	frame := readPublicReadinessFrame(t, ctx, api, "smoke-container", "smoke-attempt")
	if err := verifyPublicExecutorReady(frame); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceBytes(t, executorEvidence+"/application-ready.json", frame)
}

// readPublicReadinessFrame follows the original per-Attempt quota cursor and returns one bounded complete stdout record.
func readPublicReadinessFrame(t *testing.T, ctx context.Context, api *client.Client, containerID, attemptID string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var stdout []byte
	var after v1.LogCursor
	reads := m5ReconnectLogRead{ContainerID: containerID, AttemptID: attemptID}
	defer func() { t.Logf("M5_PUBLIC_READINESS_LOG_READS %s", mustRootfulM5JSON(t, reads)) }()
	for {
		page, err := readM5LogPage(ctx, &reads, after, 32, tick.C, api.QuotaLogs, t.Logf)
		if err != nil {
			t.Fatal("public readiness logs", err)
		}
		if page.Status.State != v1.QuotaLogUnsealed {
			t.Fatal("application readiness stdout has unexpected state", page.Status.State)
		}
		for _, frame := range page.Frames {
			if frame.Stream == "stdout" {
				stdout = append(stdout, frame.Payload...)
			}
		}
		if len(stdout) > 16<<10 {
			t.Fatal("unexpectedly large external E readiness message")
		}
		if i := bytes.IndexByte(stdout, '\n'); i >= 0 {
			return stdout[:i+1]
		}
		after = page.NextCursor
		if !page.HasMore {
			select {
			case <-ctx.Done():
				t.Fatal("waiting for external E readiness", ctx.Err())
			case <-tick.C:
			}
		}
	}
}

// TestPublicExecutorReadinessOwner rejects a ready message from another Attempt
// or an incomplete external process identity independently of native opt-in.
func TestPublicExecutorReadinessOwner(t *testing.T) {
	raw := []byte(`{"address":"127.0.0.1:33123","owner":{"sandbox_id":"smoke-sandbox","attempt_id":"smoke-attempt","incarnation":"010203040506070809101112131415161718192021222324"}}`)
	if err := verifyPublicExecutorReady(raw); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"smoke-attempt", "another-attempt"}, {"127.0.0.1", "0.0.0.0"}, {"01020304", "zzzzzzzz"}} {
		if err := verifyPublicExecutorReady(bytes.ReplaceAll(raw, []byte(pair[0]), []byte(pair[1]))); err == nil {
			t.Fatal("accepted changed application readiness", pair[0])
		}
	}
}
