//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// TestStorageActorIODurableCheckpoint requires the exact peer scope, digest,
// nonce and sequence before the gated owner can continue past its Store commit.
func TestStorageActorIODurableCheckpoint(t *testing.T) {
	binding, nonce, digest := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	raw, err := json.Marshal(storageActorIOAck{nonce, digest})
	if err != nil {
		t.Fatal(err)
	}
	frame := storageActorFrame{SchemaVersion: 1, Binding: binding, Sequence: 1, Action: "admit-io-committed", Payload: raw}
	for _, tc := range []struct {
		name   string
		mutate func(*storageActorFrame)
		valid  bool
	}{
		{"original", func(f *storageActorFrame) {}, true},
		{"other actor", func(f *storageActorFrame) { f.Binding = nonce }, false},
		{"unexpected sequence", func(f *storageActorFrame) { f.Sequence++ }, false},
		{"other action", func(f *storageActorFrame) { f.Action = "verify-io" }, false},
		{"other nonce", func(f *storageActorFrame) { f.Payload, _ = json.Marshal(storageActorIOAck{digest, digest}) }, false},
		{"other intent", func(f *storageActorFrame) { f.Payload, _ = json.Marshal(storageActorIOAck{nonce, nonce}) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := frame
			tc.mutate(&f)
			var b bytes.Buffer
			if err := writeStorageActorFrame(&b, f); err != nil {
				t.Fatal(err)
			}
			if err := readActorIOCommit(&b, binding, nonce, digest); (err == nil) != tc.valid {
				t.Fatalf("unexpected result %v", err)
			}
		})
	}
	if err := readActorIOCommit(bytes.NewReader(nil), binding, nonce, digest); err != io.EOF {
		t.Fatalf("disconnected commit %v", err)
	}
}

// TestStorageActorIORequiresRetainedOriginals checks that no missing source,
// absent daemon checkpoint or receipt-only observation can enter the effect.
func TestStorageActorIORequiresRetainedOriginals(t *testing.T) {
	var client *StorageActorClient
	ctx := context.Background()
	if _, err := client.AdmitIO(ctx, providerapi.IOAdmissionRequest{}, func(ownership.IOIntent) error { t.Fatal("invalid transaction reached checkpoint"); return nil }); err == nil {
		t.Fatal("empty I/O request admitted")
	}
	if _, err := client.ObserveIOCgroup(ctx, providerapi.IOCgroupRequest{}); err == nil {
		t.Fatal("invalid cgroup reported verified")
	}
	if _, err := client.RemoveIOCgroup(ctx, providerapi.IOCgroupRequest{}); err == nil {
		t.Fatal("invalid cgroup removed")
	}
	if _, err := (*storageActorFinalRuntime)(nil).readIOView(ctx); err == nil {
		t.Fatal("missing private view reported complete")
	}
}

// TestActorIOCheckpointLossNeverSendsWriteAuthority exercises actual framed
// output at the daemon's Store/peer boundary. Both failure cases leave the
// waiting server without a single byte of commit authority.
func TestActorIOCheckpointLossNeverSendsWriteAuthority(t *testing.T) {
	binding, nonce, digest := strings.Repeat("d", 64), strings.Repeat("e", 64), strings.Repeat("f", 64)
	offer := storageActorFrame{SchemaVersion: 1, Binding: binding, Action: "admit-io-checkpoint"}
	for _, tc := range []struct {
		name                string
		failStore, failPeer bool
	}{{"Store failure", true, false}, {"actor exited after Store", false, true}, {"original after Store", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			var events []string
			e := acknowledgeActorCheckpoint(&out, offer, nonce, func(frame storageActorFrame, n string) (storageActorFrame, error) {
				events = append(events, "persist")
				if frame.Binding != binding || n != nonce {
					t.Fatal("callback changed original")
				}
				if tc.failStore {
					return storageActorFrame{}, io.ErrUnexpectedEOF
				}
				body, err := json.Marshal(storageActorIOAck{nonce, digest})
				return storageActorFrame{SchemaVersion: 1, Binding: binding, Sequence: 1, Action: "admit-io-committed", Payload: body}, err
			}, func() error {
				events = append(events, "verify-peer")
				if tc.failPeer {
					return io.ErrClosedPipe
				}
				return nil
			})
			if tc.failStore || tc.failPeer {
				if e == nil || out.Len() != 0 {
					t.Fatalf("failed confirmation sent write authority: %v", e)
				}
			} else if e != nil || readActorIOCommit(&out, binding, nonce, digest) != nil {
				t.Fatalf("original commit missing: %v", e)
			}
			want := "persist,verify-peer"
			if tc.failStore {
				want = "persist"
			}
			if strings.Join(events, ",") != want {
				t.Fatalf("unexpected checkpoint order: %v", events)
			}
		})
	}
}
