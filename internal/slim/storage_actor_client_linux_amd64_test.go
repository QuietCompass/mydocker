//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// TestStorageActorExternalShimMode checks the other-execute permission at fresh
// admission. All four modes remain valid generic actor births. Only the two
// external-compatible modes can reach the independently required live peer.
func TestStorageActorExternalShimMode(t *testing.T) {
	_, journal, _ := storageActorJournalFixture(t)
	missing := filepath.Join(t.TempDir(), "missing.sock")
	for _, tc := range []struct {
		name           string
		mode           uint32
		admissibleMode bool
	}{
		{"owner", 0500, false}, {"owner-group", 0550, false},
		{"owner-other", 0501, true}, {"all", 0555, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := journal.origin
			origin.StaticShim.Mode = unix.S_IFREG | tc.mode
			if err := origin.validate(); err != nil {
				t.Fatalf("generic birth mode %04o: %v", tc.mode, err)
			}
			client := StorageActorClient{socket: missing, origin: origin}
			err := client.RequireExecutorStaticShim(context.Background())
			if tc.admissibleMode {
				var unavailable *net.OpError
				if !errors.As(err, &unavailable) || unavailable.Op != "dial" {
					t.Fatalf("mode %04o must still authenticate the original live actor: %v", tc.mode, err)
				}
			} else if !domain.IsCode(err, domain.CodeFailedPrecondition) {
				t.Fatalf("mode %04o: %v", tc.mode, err)
			}
		})
	}
}

// storageActorResponseFixture builds a canonical wire receipt only. Its values
// are test inputs to routing checks, never kernel or actor-liveness evidence.
func storageActorResponseFixture(t *testing.T) (storageActorFrame, storageActorReceiptExpectation, string) {
	t.Helper()
	fixture := newQuotaPinFixture(t)
	reference := providerapi.ExecutorActorReference{SchemaVersion: 1, Incarnation: strings.Repeat("a", 64), Owner: fixture.intent.Owner, SandboxID: fixture.intent.SandboxID, AttemptID: fixture.intent.AttemptID, BirthSHA256: strings.Repeat("b", 64)}
	expected := storageActorReceiptExpectation{reference, ownership.ProviderLinux, ownership.KindMountNamespacePin, "executor-namespace-v1"}
	receipt, err := newStorageActorReceipt(reference, expected.provider, expected.kind, expected.profile, nil, struct{ Original string }{"pin"})
	if err != nil {
		t.Fatal(err)
	}
	nonce := strings.Repeat("c", 64)
	payload, err := json.Marshal(storageActorRPCResponse{Nonce: nonce, Receipt: receipt})
	if err != nil {
		t.Fatal(err)
	}
	return storageActorFrame{SchemaVersion: 1, Binding: reference.Incarnation, Action: "pin-result", Payload: payload}, expected, nonce
}

// TestStorageActorResponseRejectsRechecksummedCrossStage proves that response
// routing joins the caller's original birth even after a forged receipt receives
// a fresh internally consistent checksum; nonce and canonical shape remain gates.
func TestStorageActorResponseRejectsRechecksummedCrossStage(t *testing.T) {
	frame, expected, nonce := storageActorResponseFixture(t)
	var wire bytes.Buffer
	if err := writeStorageActorFrame(&wire, frame); err != nil {
		t.Fatal(err)
	}
	frame, err := readStorageActorRPCResult(&wire, "pin", expected.reference.Incarnation, nonce, nil, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateStorageActorResponse(frame, "pin", nonce, expected); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"birth", "actor", "sandbox", "attempt", "owner", "provider", "kind", "profile", "component", "adopted", "nonce", "action", "sequence", "failure", "extra-field", "whitespace"} {
		t.Run(scenario, func(t *testing.T) {
			candidate := frame
			var value storageActorRPCResponse
			if err := json.Unmarshal(frame.Payload, &value); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "birth":
				value.Receipt.Attributes["actor_birth_sha256"] = strings.Repeat("d", 64)
			case "actor":
				value.Receipt.Attributes["actor_incarnation"] = strings.Repeat("d", 64)
			case "sandbox":
				value.Receipt.Attributes["sandbox_id"] = "different-sandbox"
			case "attempt":
				value.Receipt.Attributes["attempt_id"] = "different-attempt"
			case "owner":
				value.Receipt.Owner.Generation++
			case "provider":
				value.Receipt.Provider = ownership.ProviderFilesystem
			case "kind":
				value.Receipt.Kind = ownership.KindMountNamespace
			case "profile":
				value.Receipt.Attributes["profile"] = "namespace-executor-v1"
			case "component":
				value.Receipt.Attributes["component_sha256"] = ""
			case "adopted":
				value.Receipt.Adopted = true
			case "nonce":
				value.Nonce = strings.Repeat("d", 64)
			case "action":
				candidate.Action = "namespace-result"
			case "sequence":
				candidate.Sequence++
			case "failure":
				candidate.Failure = "unknown"
			}
			var err error
			value.Receipt.EvidenceSHA256, err = storageActorReceiptDigest(value.Receipt)
			if err != nil {
				t.Fatal(err)
			}
			candidate.Payload, err = json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "extra-field" {
				candidate.Payload = append(candidate.Payload[:len(candidate.Payload)-1], []byte(",\"other\":true}")...)
			}
			if scenario == "whitespace" {
				candidate.Payload = append([]byte(" "), candidate.Payload...)
			}
			if _, err := validateStorageActorResponse(candidate, "pin", nonce, expected); err == nil {
				t.Fatal("crossed response reached engine")
			}
		})
	}
}

// TestStorageActorConnectionCloseConsumesLostResponse uses an ordinary held FD
// and the real connection ownership path to prove a late Close error is sticky
// and cannot close a subsequently reused descriptor number a second time.
func TestStorageActorConnectionCloseConsumesLostResponse(t *testing.T) {
	file, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatal(errors.Join(err, closeErr))
	}
	calls := 0
	connection := &storageActorConnection{pidfd: fd, closeFD: func(value int) error {
		calls++
		return errors.Join(unix.Close(value), errors.New("pidfd Close response lost"))
	}}
	if err := connection.close(); err == nil || connection.pidfd != -1 || calls != 1 {
		t.Fatal("ambiguous original was not consumed")
	}
	if err := connection.close(); err == nil || calls != 1 {
		t.Fatal("ambiguous original was closed twice")
	}
}

// TestStorageActorReceiptFailureKeepsOriginalCause distinguishes an ordinary
// operator diagnostic from a mismatched reply without acknowledging any effect.
func TestStorageActorReceiptFailureKeepsOriginalCause(t *testing.T) {
	frame, expected, nonce := storageActorResponseFixture(t)
	frame.Payload = nil
	frame.Failure = "original directory unavailable"
	got, err := validateStorageActorResponse(frame, "pin", nonce, expected)
	if err == nil || !strings.Contains(err.Error(), frame.Failure) || got.Kind != "" || providerapi.IsNoEffect(err) {
		t.Fatal("lost original failure or acknowledged an effect", got, err)
	}
	frame.Binding = strings.Repeat("d", 64)
	if _, err := validateStorageActorResponse(frame, "pin", nonce, expected); err == nil || strings.Contains(err.Error(), frame.Failure) {
		t.Fatal("propagated failure from a different peer", err)
	}
	frame.Binding = expected.reference.Incarnation
	frame.Payload = []byte("{}")
	if _, err := validateStorageActorResponse(frame, "pin", nonce, expected); err == nil || strings.Contains(err.Error(), frame.Failure) {
		t.Fatal("propagated an ambiguous failure response", err)
	}
}

// TestStorageActorRPCFailureWire distinguishes the actor's scoped private
// rejection from a lost, mixed, misrouted or unauthenticated final reply.
func TestStorageActorRPCFailureWire(t *testing.T) {
	const cause = "inventory row changed or duplicated"
	binding := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	peerErr := errors.New("original peer unavailable")
	for _, tc := range []struct {
		name, request, response, incarnation string
		sequence                             uint64
		payload                              json.RawMessage
		peer                                 error
		keepCause                            bool
	}{
		{name: "bundle", request: "bundle", response: "bundle-result", incarnation: binding, keepCause: true},
		{name: "finalize", request: "finalize", response: "finalize-result", incarnation: binding, keepCause: true},
		{name: "mixed", request: "bundle", response: "bundle-result", incarnation: binding, payload: json.RawMessage("null")},
		{name: "action", request: "bundle", response: "finalize-result", incarnation: binding},
		{name: "binding", request: "bundle", response: "bundle-result", incarnation: other},
		{name: "sequence", request: "bundle", response: "bundle-result", incarnation: binding, sequence: 1},
		{name: "peer", request: "bundle", response: "bundle-result", incarnation: binding, peer: peerErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wire bytes.Buffer
			reply := storageActorFrame{SchemaVersion: storageActorProtocolVersion, Binding: tc.incarnation, Action: tc.response, Sequence: tc.sequence, Payload: tc.payload, Failure: cause}
			if err := writeStorageActorFrame(&wire, reply); err != nil {
				t.Fatal(err)
			}
			got, err := readStorageActorRPCResult(&wire, tc.request, binding, other, nil, func() error { return tc.peer })
			if err == nil || got.Action != "" || providerapi.IsNoEffect(err) {
				t.Fatalf("final result = %+v, error = %v", got, err)
			}
			if strings.Contains(err.Error(), cause) != tc.keepCause || (tc.peer != nil && !errors.Is(err, tc.peer)) {
				t.Fatalf("unexpected diagnostic: %v", err)
			}
			if detail := v1.ErrorDetailFrom(err); detail.Code != v1.CodeInternal || detail.Message != "internal server error" || detail.Retryable {
				t.Fatalf("public error = %+v", detail)
			}
		})
	}
}

// TestStorageActorRPCResultPreservesReadErrors checks an absent or truncated
// final response retains its real transport error and conveys no effect fact.
func TestStorageActorRPCResultPreservesReadErrors(t *testing.T) {
	binding := strings.Repeat("a", 64)
	var wire bytes.Buffer
	if err := writeStorageActorFrame(&wire, storageActorFrame{SchemaVersion: 1, Binding: binding, Action: "bundle-result", Failure: "owner read failed"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		size int
		want error
	}{
		{"EOF", 0, io.EOF}, {"short body", wire.Len() - 1, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verified := false
			got, err := readStorageActorRPCResult(bytes.NewBuffer(wire.Bytes()[:tc.size]), "bundle", binding, "", nil, func() error { verified = true; return nil })
			if !errors.Is(err, tc.want) || verified || got.Action != "" || providerapi.IsNoEffect(err) {
				t.Fatalf("result = %+v, error = %v, verified = %v", got, err, verified)
			}
		})
	}
}

// TestStorageActorRPCCheckpointFailureWire distinguishes a final refusal before
// or after a durable proposal from an invalid offer. A transport loss after
// the single acknowledgement cannot authorize replay or hide the EOF.
func TestStorageActorRPCCheckpointFailureWire(t *testing.T) {
	const cause = "device observation failed"
	binding, nonce := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, tc := range []struct {
		name                   string
		offer, badOffer, final bool
		checkpoints, verifies  int
		keepCause              bool
	}{
		{name: "before", final: true, verifies: 1, keepCause: true},
		{name: "after", offer: true, final: true, checkpoints: 1, verifies: 3, keepCause: true},
		{name: "mixed offer", offer: true, badOffer: true, verifies: 1},
		{name: "lost final reply", offer: true, checkpoints: 1, verifies: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var inbound, outbound bytes.Buffer
			if tc.offer {
				offer := storageActorFrame{SchemaVersion: 1, Binding: binding, Action: "admit-io-checkpoint", Payload: json.RawMessage("{}")}
				if tc.badOffer {
					offer.Failure = cause
				}
				if err := writeStorageActorFrame(&inbound, offer); err != nil {
					t.Fatal(err)
				}
			}
			if tc.final {
				reply := storageActorFrame{SchemaVersion: 1, Binding: binding, Action: "admit-io-result", Failure: cause}
				if err := writeStorageActorFrame(&inbound, reply); err != nil {
					t.Fatal(err)
				}
			}
			checkpoints, verifies := 0, 0
			conn := struct {
				io.Reader
				io.Writer
			}{&inbound, &outbound}
			got, err := readStorageActorRPCResult(conn, "admit-io", binding, nonce, func(frame storageActorFrame, received string) (storageActorFrame, error) {
				checkpoints++
				if received != nonce || frame.Action != "admit-io-checkpoint" {
					t.Fatal("checkpoint request changed")
				}
				return storageActorFrame{SchemaVersion: 1, Sequence: 1, Binding: binding, Action: "admit-io-committed", Payload: json.RawMessage("{}")}, nil
			}, func() error { verifies++; return nil })
			if err == nil || got.Action != "" || providerapi.IsNoEffect(err) {
				t.Fatalf("final result = %+v, error = %v", got, err)
			}
			if strings.Contains(err.Error(), cause) != tc.keepCause || errors.Is(err, io.EOF) != (!tc.final && !tc.badOffer) {
				t.Fatalf("unexpected diagnostic: %v", err)
			}
			if checkpoints != tc.checkpoints || verifies != tc.verifies {
				t.Fatalf("checkpoint count = %d, peer checks = %d", checkpoints, verifies)
			}
			if tc.checkpoints == 1 {
				ack, err := readStorageActorFrame(&outbound)
				if err != nil || ack.Sequence != 1 || ack.Action != "admit-io-committed" || ack.Binding != binding {
					t.Fatal("unusable checkpoint acknowledgement", ack, err)
				}
			}
			if outbound.Len() != 0 {
				t.Fatal("unexpected acknowledgement bytes")
			}
		})
	}
}
