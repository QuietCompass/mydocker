package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"mydocker/internal/state"
	"mydocker/internal/strictjson"
)

// rootfulCurrentStateSchema is the exact envelope emitted by this candidate's
// production FileStore. Historical migration contracts remain in internal/state;
// current native fixtures must not require their feature's original version.
const rootfulCurrentStateSchema = state.CurrentFileSchemaVersion

// decodeRootfulCurrentState verifies the current atomic envelope and complete
// compact-payload checksum without opening a second state writer. Native
// consumers still validate their exact resource graph after this common check.
func decodeRootfulCurrentState(raw []byte) (map[string]json.RawMessage, error) {
	var envelope struct {
		SchemaVersion uint32          `json:"schema_version"`
		Payload       json.RawMessage `json:"payload"`
		PayloadSHA256 string          `json:"payload_sha256"`
	}
	if err := strictjson.Decode(raw, &envelope); err != nil {
		return nil, fmt.Errorf("current state envelope: %w", err)
	}
	if envelope.SchemaVersion != rootfulCurrentStateSchema {
		return nil, fmt.Errorf("state envelope schema %d, expected %d", envelope.SchemaVersion, rootfulCurrentStateSchema)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, envelope.Payload); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(compact.Bytes())
	if hex.EncodeToString(digest[:]) != envelope.PayloadSHA256 {
		return nil, errors.New("current state payload checksum differs")
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(envelope.Payload, &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, errors.New("current state payload must be an object")
	}
	return fields, nil
}

// TestRootfulCurrentStateSnapshotMatchesWriter exercises the same decoder used
// by native devpts/Workspace/output/wall-time capture against a real current
// FileStore. It uses only an ordinary private filesystem fixture, never rootful.
func TestRootfulCurrentStateSnapshotMatchesWriter(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".rootful-state-schema-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	path, err := filepath.Abs(filepath.Join(dir, "state", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := decodeRootfulCurrentState(raw)
	if err != nil || fields["container_attempts"] == nil || fields["sandboxes"] == nil || fields["workspaces"] == nil || !bytes.Equal(fields["executor_identity_leases"], []byte("[]")) {
		t.Fatalf("native capture rejected the actual writer: %v", err)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint32{0, 10, 12, 13, 14, 15, 16, rootfulCurrentStateSchema - 1, rootfulCurrentStateSchema + 1} {
		envelope["schema_version"] = json.RawMessage(strconv.FormatUint(uint64(version), 10))
		changed, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeRootfulCurrentState(changed); err == nil {
			t.Errorf("accepted stale or unknown schema %d", version)
		}
	}
	envelope["schema_version"] = json.RawMessage(strconv.FormatUint(uint64(rootfulCurrentStateSchema), 10))
	envelope["payload_sha256"] = json.RawMessage(`"incorrect"`)
	changed, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeRootfulCurrentState(changed); err == nil {
		t.Fatal("accepted changed payload checksum")
	}
	for _, invalid := range [][]byte{
		[]byte(`{"schema_version":15,"schema_version":15}`),
		[]byte(`{"schema_version":15,"payload":null,"payload_sha256":"74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b"}`),
		append(append([]byte(nil), raw...), []byte(`{}`)...),
	} {
		if _, err := decodeRootfulCurrentState(invalid); err == nil {
			t.Errorf("accepted malformed envelope %s", invalid)
		}
	}
}

// emptyLegacyV14StateFixture projects only a real empty current writer payload
// to historical field order and checksum. It refuses nonempty lease history;
// this test-only constructor is never a state migration or runtime recovery path.
func emptyLegacyV14StateFixture(t *testing.T, raw []byte) []byte {
	t.Helper()
	if _, err := decodeRootfulCurrentState(raw); err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		SchemaVersion uint32          `json:"schema_version"`
		Payload       json.RawMessage `json:"payload"`
		PayloadSHA256 string          `json:"payload_sha256"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, envelope.Payload); err != nil {
		t.Fatal(err)
	}
	prefix := []byte(`{"executor_identity_leases":[],`)
	if !bytes.HasPrefix(compact.Bytes(), prefix) {
		t.Fatal("fresh current payload lacks exact empty Executor collection")
	}
	envelope.Payload = append([]byte("{"), compact.Bytes()[len(prefix):]...)
	envelope.SchemaVersion = 14
	checksum := sha256.Sum256(envelope.Payload)
	envelope.PayloadSHA256 = hex.EncodeToString(checksum[:])
	legacy, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return legacy
}
