//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// TestStorageActorInspectBindsConnectionAndReceipt checks authenticated response
// decoding for both acquisition and adoption, including a stale transport replay.
func TestStorageActorInspectBindsConnectionAndReceipt(t *testing.T) {
	_, a, _ := storageActorStageFixture(t)
	acquired := a.birth.Gate
	adopted, err := acquired.Adopt()
	if err != nil {
		t.Fatal(err)
	}
	var previous string
	for _, value := range []ownership.Receipt{acquired, adopted} {
		r := providerapi.OwnedReceiptRequest{Owner: a.birth.Owner, Receipt: value}
		digest, err := inspectRequestDigest(r)
		if err != nil || digest == previous {
			t.Fatal("inspection request did not bind adoption", err)
		}
		previous = digest
		for _, name := range []string{"original", "nonce", "scope", "digest", "receipt", "reference", "action", "sequence"} {
			ref := a.reference
			obs := providerapi.ResourceObservation{Presence: providerapi.PresencePresent, Verified: true, EvidenceSHA256: value.EvidenceSHA256}
			reply := storageActorInspectReply{Nonce: "original-nonce", RequestSHA256: digest, Reference: &ref, Observation: obs}
			frame := storageActorFrame{SchemaVersion: 1, Binding: ref.Incarnation, Action: "inspect-resource-result"}
			switch name {
			case "nonce":
				reply.Nonce = "prior-nonce"
			case "scope":
				ref.Incarnation = strings.Repeat("f", 64)
			case "digest":
				reply.RequestSHA256 = "changed"
			case "receipt":
				reply.Observation.EvidenceSHA256 = strings.Repeat("1", 64)
			case "reference":
				reply.Reference = nil
			case "action":
				frame.Action = "other-result"
			case "sequence":
				frame.Sequence++
			}
			frame.Payload, err = json.Marshal(reply)
			if err != nil {
				t.Fatal(err)
			}
			got, err := validateStorageActorInspectReply(frame, "original-nonce", digest, a.reference.Incarnation, r)
			if name == "original" && (err != nil || got != obs) || name != "original" && err == nil {
				t.Fatalf("%s adopted=%t: observation=%+v, err=%v", name, value.Adopted, got, err)
			}
		}
	}
}

// TestStorageActorInspectOriginalEvidenceRequiresLiveRead exercises the actual
// routed protocol when the retained receipt lacks an original FD, after a sole
// terminal reap, and when one original EOF is still missing.
func TestStorageActorInspectOriginalEvidenceRequiresLiveRead(t *testing.T) {
	s, a, _ := storageActorStageFixture(t)
	r := providerapi.OwnedReceiptRequest{Owner: a.birth.Owner, Receipt: a.init}
	inspect := func() storageActorInspectReply {
		t.Helper()
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := s.dispatchResponse("inspect-resource", raw, "original-nonce")
		if err != nil {
			t.Fatal(err)
		}
		return reply.(storageActorInspectReply)
	}
	if reply := inspect(); reply.Reference == nil || reply.Observation.Presence != providerapi.PresenceUnknown {
		t.Fatalf("claimed a missing original: %+v", reply)
	}
	anchor := &storageActorTestAnchor{identity: isolation.CommandAnchorIdentity{PID: 155}, released: true}
	a.child = &storageActorChild{anchor: anchor, pidfd: -1, closed: true, terminal: isolation.CommandAnchorExit{PID: 155}, diagnosticEOF: true, outputEOF: true}
	if reply := inspect(); !reply.Observation.Verified || reply.Observation.Presence != providerapi.PresenceAbsent || anchor.reaps != 0 {
		t.Fatalf("consumed or lost original closure: %+v", reply)
	}
	a.child.outputEOF = false
	if reply := inspect(); reply.Observation.Presence != providerapi.PresenceUnknown {
		t.Fatalf("accepted incomplete channel close: %+v", reply)
	}
	delete(s.attempts, r.Owner.Token)
	if reply := inspect(); reply.Reference != nil || reply.Observation.Presence != providerapi.PresenceUnknown {
		t.Fatalf("unknown birth authorized absence: %+v", reply)
	}
}

// TestStorageActorInspectRollbackRejectsAdoptedOriginal ensures that an
// original create fence and an adopted delete cannot be interchanged.
func TestStorageActorInspectRollbackRejectsAdoptedOriginal(t *testing.T) {
	s, a, _ := storageActorStageFixture(t)
	fence := storageCancelAtBirth(a)
	a.cancelFence = &fence
	adopted, err := a.birth.Streams.Adopt()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.inspectOriginalResource(context.Background(), s, adopted); err == nil {
		t.Fatal("accepted adopted receipt after original rollback fence")
	}
	observed, err := a.inspectOriginalResource(context.Background(), s, a.birth.Streams)
	if err != nil || observed.Presence != providerapi.PresenceUnknown {
		t.Fatalf("lost original cancellation evidence semantics: %+v %v", observed, err)
	}
}
