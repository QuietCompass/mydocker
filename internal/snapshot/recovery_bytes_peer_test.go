package snapshot

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestPeerSnapshotDigestBindsOriginalBytes checks that formatting-only changes
// to a valid original control record are included in the recovery observation.
func TestPeerSnapshotDigestBindsOriginalBytes(t *testing.T) {
	snapshotter, _, _ := newTestSnapshotter(t)
	stage := createRecoverableStaging(t, snapshotter, "peer-original-bytes")
	before, err := recoveryDirectoryDigest(stage)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(stage, "owner.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, original, "", "  "); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(original, indented.Bytes()) {
		t.Fatal("fixture did not change raw bytes")
	}
	if err := os.WriteFile(path, indented.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOwner(stage); err != nil {
		t.Fatal(err)
	}
	after, err := recoveryDirectoryDigest(stage)
	if err != nil {
		t.Fatal(err)
	}
	if before == after {
		t.Fatal("raw control bytes changed but recovery digest did not")
	}
}
