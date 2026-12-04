package fsbench

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestInspectStorageReturnsPathFreeStableIdentity verifies repeated inspection
// of one real directory is public-schema valid and never serializes its path.
func TestInspectStorageReturnsPathFreeStableIdentity(t *testing.T) {
	root := t.TempDir()
	first, err := InspectStorage(root)
	if err != nil {
		t.Fatalf("InspectStorage(first): %v", err)
	}
	second, err := InspectStorage(root)
	if err != nil {
		t.Fatalf("InspectStorage(second): %v", err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("storage identity changed: first=%#v second=%#v", first, second)
	}
	payload, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("Marshal(storage): %v", err)
	}
	for _, forbidden := range []string{root, filepath.Dir(root)} {
		if strings.Contains(string(payload), forbidden) {
			t.Fatalf("storage identity leaked host path %q: %s", forbidden, payload)
		}
	}
}

// TestSameStorageMountFactsRejectsSuperblockDrift verifies the evaluator's
// bracket check covers hashed value-bearing options as well as VFS options.
func TestSameStorageMountFactsRejectsSuperblockDrift(t *testing.T) {
	base := storageMountEntry{
		mountID: 7, filesystem: "ext4", options: []string{"relatime", "rw"},
		superOptionsSHA256: storageSuperOptionsDigest("rw,data=ordered"), major: 8, minor: 1,
	}
	identical := base
	identical.options = append([]string(nil), base.options...)
	if !sameStorageMountFacts(base, identical) {
		t.Fatal("identical storage facts were rejected")
	}
	changed := identical
	changed.superOptionsSHA256 = storageSuperOptionsDigest("rw,data=writeback")
	if sameStorageMountFacts(base, changed) {
		t.Fatal("changed superblock options were accepted")
	}
}

// TestCopyTreeReferencePostPublishErrorLeavesExactTargetForCallerCleanup
// verifies the result contract never hides a published tree after parent sync fails.
func TestCopyTreeReferencePostPublishErrorLeavesExactTargetForCallerCleanup(t *testing.T) {
	parent := t.TempDir()
	source := filepath.Join(parent, "source")
	if err := os.Mkdir(source, 0o700); err != nil {
		t.Fatalf("Mkdir(source): %v", err)
	}
	if err := os.WriteFile(filepath.Join(source, "data"), []byte("payload"), 0o600); err != nil {
		t.Fatalf("WriteFile(source): %v", err)
	}
	target := filepath.Join(parent, "target")
	_, err := copyTreeReference(source, target, func(string) error {
		return errors.New("injected post-publication sync failure")
	}, MeasureUsage)
	if err == nil {
		t.Fatal("copyTreeReference accepted a post-publication sync failure")
	}
	if payload, readErr := os.ReadFile(filepath.Join(target, "data")); readErr != nil || string(payload) != "payload" {
		t.Fatalf("published target was hidden or changed: payload=%q err=%v", payload, readErr)
	}
	entries, readErr := os.ReadDir(parent)
	if readErr != nil {
		t.Fatalf("ReadDir(parent): %v", readErr)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".fsbench-copy-") {
			t.Fatalf("copy left a staging entry after publication: %q", entry.Name())
		}
	}
}

// TestParseWorkloadResultLineRequiresCanonicalSingleLine verifies the log-side
// parser accepts the encoder contract and rejects extra fields or lines.
func TestParseWorkloadResultLineRequiresCanonicalSingleLine(t *testing.T) {
	result := WorkloadResult{
		SchemaVersion: WorkloadResultSchemaVersion, Kind: WorkloadNoop,
		SpecDigest: strings.Repeat("a", 0), SelfBinarySHA256: "sha256:" + strings.Repeat("b", 64),
		SyncPolicy: SyncNone, ChecksumSHA256: "sha256:" + strings.Repeat("c", 64),
	}
	spec := WorkloadSpec{SchemaVersion: WorkloadSpecSchemaVersion, Kind: WorkloadNoop, SyncPolicy: SyncNone}
	digest, err := spec.DigestSHA256()
	if err != nil {
		t.Fatalf("DigestSHA256(): %v", err)
	}
	result.SpecDigest = digest
	payload, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("Marshal(result): %v", err)
	}
	payload = append(payload, '\n')
	parsed, err := ParseWorkloadResultLine(payload)
	if err != nil || !reflect.DeepEqual(parsed, result) {
		t.Fatalf("ParseWorkloadResultLine() = %#v, %v", parsed, err)
	}
	for _, malformed := range [][]byte{
		append(append([]byte(nil), payload...), '\n'),
		[]byte(strings.Replace(string(payload), "\"duration_ns\":0", "\"duration_ns\":0,\"cwd\":\"/secret\"", 1)),
		payload[:len(payload)-1],
	} {
		if _, err := ParseWorkloadResultLine(malformed); err == nil {
			t.Fatalf("ParseWorkloadResultLine(%q) accepted malformed output", malformed)
		}
	}
}
