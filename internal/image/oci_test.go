package image

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// testDigest returns the canonical SHA-256 spelling used by parser fixtures.
func testDigest(payload string) string {
	sum := sha256.Sum256([]byte(payload))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// TestParseIndexAllowsExtensionsButRejectsAmbiguity verifies OCI extension tolerance without accepting duplicate keys.
func TestParseIndexAllowsExtensionsButRejectsAmbiguity(t *testing.T) {
	digest := testDigest("manifest")
	payload := []byte(`{"schemaVersion":2,"unknown":{"future":true},"manifests":[{"mediaType":"` + MediaTypeImageManifest + `","digest":"` + digest + `","size":8,"artifactType":"future"}]}`)
	index, err := ParseIndex(payload)
	if err != nil {
		t.Fatalf("ParseIndex returned error: %v", err)
	}
	selected, err := SelectManifest(index, "")
	if err != nil || selected.Digest != digest {
		t.Fatalf("SelectManifest = %#v, %v", selected, err)
	}
	_, err = ParseIndex([]byte(`{"schemaVersion":2,"schemaVersion":2,"manifests":[]}`))
	if !errors.Is(err, ErrInvalidLayout) {
		t.Fatalf("duplicate key error = %v, want ErrInvalidLayout", err)
	}
}

// TestSelectManifestRequiresExplicitDigestForMultipleEntries prevents host-platform guessing from changing retry semantics.
func TestSelectManifestRequiresExplicitDigestForMultipleEntries(t *testing.T) {
	first := Descriptor{MediaType: MediaTypeImageManifest, Digest: testDigest("one"), Size: 1}
	second := Descriptor{MediaType: MediaTypeImageManifest, Digest: testDigest("two"), Size: 1}
	index := Index{SchemaVersion: 2, Manifests: []Descriptor{first, second}}
	if _, err := SelectManifest(index, ""); !errors.Is(err, ErrInvalidLayout) {
		t.Fatalf("SelectManifest without digest error = %v, want ErrInvalidLayout", err)
	}
	selected, err := SelectManifest(index, second.Digest)
	if err != nil || selected.Digest != second.Digest {
		t.Fatalf("explicit SelectManifest = %#v, %v", selected, err)
	}
}

// TestParseManifestAndConfigPreserveLayerOrder verifies the descriptor/diffID relationship consumed by the unpacker.
func TestParseManifestAndConfigPreserveLayerOrder(t *testing.T) {
	configDigest := testDigest("config")
	layerOne := testDigest("layer-one")
	layerTwo := testDigest("layer-two")
	manifestPayload, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     MediaTypeImageManifest,
		"config":        map[string]any{"mediaType": MediaTypeImageConfig, "digest": configDigest, "size": 6},
		"layers": []map[string]any{
			{"mediaType": MediaTypeLayerGzip, "digest": layerOne, "size": 9},
			{"mediaType": MediaTypeLayerTar, "digest": layerTwo, "size": 9},
		},
	})
	if err != nil {
		t.Fatalf("marshal manifest fixture: %v", err)
	}
	manifest, err := ParseManifest(manifestPayload)
	if err != nil {
		t.Fatalf("ParseManifest returned error: %v", err)
	}
	if manifest.Layers[0].Digest != layerOne || manifest.Layers[1].Digest != layerTwo {
		t.Fatalf("layer order changed: %#v", manifest.Layers)
	}
	diffOne := testDigest("diff-one")
	diffTwo := testDigest("diff-two")
	configPayload := []byte(`{"architecture":"` + runtime.GOARCH + `","os":"linux","rootfs":{"type":"layers","diff_ids":["` + diffOne + `","` + diffTwo + `"]},"config":{"Env":["A=1"],"Entrypoint":["/bin/app"]},"future":true}`)
	config, err := ParseConfig(configPayload, len(manifest.Layers))
	if err != nil {
		t.Fatalf("ParseConfig returned error: %v", err)
	}
	if config.RootFS.DiffIDs[0] != diffOne || config.RootFS.DiffIDs[1] != diffTwo {
		t.Fatalf("diff ID order changed: %#v", config.RootFS.DiffIDs)
	}
}

// TestParseManifestRejectsUnsupportedLayer makes unsupported compression fail before content or snapshot work.
func TestParseManifestRejectsUnsupportedLayer(t *testing.T) {
	payload := []byte(`{"schemaVersion":2,"config":{"mediaType":"` + MediaTypeImageConfig + `","digest":"` + testDigest("config") + `","size":1},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+zstd","digest":"` + testDigest("layer") + `","size":1}]}`)
	_, err := ParseManifest(payload)
	if !errors.Is(err, ErrUnsupportedMediaType) {
		t.Fatalf("ParseManifest error = %v, want ErrUnsupportedMediaType", err)
	}
}

// TestStaticCatalogUsesOpaqueIDsAndNoFollow verifies normal fd-relative reads and symlink rejection without exposing host paths to callers.
func TestStaticCatalogUsesOpaqueIDsAndNoFollow(t *testing.T) {
	root := filepath.Join(t.TempDir(), "layout")
	if err := os.MkdirAll(filepath.Join(root, "blobs", "sha256"), 0o700); err != nil {
		t.Fatalf("create layout directories: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600); err != nil {
		t.Fatalf("write layout marker: %v", err)
	}
	digest := testDigest("manifest")
	indexPayload := []byte(`{"schemaVersion":2,"manifests":[{"mediaType":"` + MediaTypeImageManifest + `","digest":"` + digest + `","size":8}]}`)
	if err := os.WriteFile(filepath.Join(root, "index.json"), indexPayload, 0o600); err != nil {
		t.Fatalf("write index: %v", err)
	}
	blobPath := filepath.Join(root, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:"))
	if err := os.WriteFile(blobPath, []byte("manifest"), 0o600); err != nil {
		t.Fatalf("write blob: %v", err)
	}
	catalog, err := NewStaticCatalog(map[LayoutID]string{"baseline": root})
	if err != nil {
		t.Fatalf("NewStaticCatalog returned error: %v", err)
	}
	source, err := catalog.Resolve("baseline")
	if err != nil {
		t.Fatalf("Resolve returned error: %v", err)
	}
	index, err := source.ReadIndex(context.Background())
	if err != nil || index.Manifests[0].Digest != digest {
		t.Fatalf("ReadIndex = %#v, %v", index, err)
	}
	handle, err := source.OpenBlob(context.Background(), index.Manifests[0])
	if err != nil {
		t.Fatalf("OpenBlob returned error: %v", err)
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("close blob: %v", err)
	}
	if err := os.Remove(blobPath); err != nil {
		t.Fatalf("remove blob: %v", err)
	}
	if err := os.Symlink(filepath.Join(root, "index.json"), blobPath); err != nil {
		t.Fatalf("replace blob with symlink: %v", err)
	}
	if _, err := source.OpenBlob(context.Background(), index.Manifests[0]); !errors.Is(err, ErrUnsafeLayoutPath) {
		t.Fatalf("symlink OpenBlob error = %v, want ErrUnsafeLayoutPath", err)
	}
}

// TestStaticCatalogRejectsParentSymlink verifies a configured layout cannot
// enter the catalog through a symlink in any parent path component.
func TestStaticCatalogRejectsParentSymlink(t *testing.T) {
	root := t.TempDir()
	realParent := filepath.Join(root, "real")
	layout := filepath.Join(realParent, "layout")
	if err := os.MkdirAll(layout, 0o700); err != nil {
		t.Fatalf("create real layout: %v", err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(realParent, alias); err != nil {
		t.Fatalf("create parent symlink: %v", err)
	}
	if _, err := NewStaticCatalog(map[LayoutID]string{"aliased": filepath.Join(alias, "layout")}); !errors.Is(err, ErrUnsafeLayoutPath) {
		t.Fatalf("parent symlink catalog error = %v, want ErrUnsafeLayoutPath", err)
	}
}

// TestLayoutSourceRejectsParentSymlinkAfterCatalogCreation verifies later path
// replacement cannot use the originally approved final inode through a symlink.
func TestLayoutSourceRejectsParentSymlinkAfterCatalogCreation(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "parent")
	layout := filepath.Join(parent, "layout")
	if err := os.MkdirAll(layout, 0o700); err != nil {
		t.Fatalf("create layout: %v", err)
	}
	catalog, err := NewStaticCatalog(map[LayoutID]string{"replaced-parent": layout})
	if err != nil {
		t.Fatalf("NewStaticCatalog() error = %v", err)
	}
	source, err := catalog.Resolve("replaced-parent")
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	relocated := filepath.Join(root, "relocated")
	if err := os.Rename(parent, relocated); err != nil {
		t.Fatalf("relocate approved parent: %v", err)
	}
	if err := os.Symlink(relocated, parent); err != nil {
		t.Fatalf("replace parent with symlink: %v", err)
	}
	if err := source.Validate(); !errors.Is(err, ErrUnsafeLayoutPath) {
		t.Fatalf("Validate() error = %v, want ErrUnsafeLayoutPath", err)
	}
	descriptor := Descriptor{MediaType: MediaTypeImageManifest, Digest: testDigest("unread"), Size: int64(len("unread"))}
	if _, err := source.OpenBlob(context.Background(), descriptor); !errors.Is(err, ErrUnsafeLayoutPath) {
		t.Fatalf("OpenBlob() error = %v, want ErrUnsafeLayoutPath", err)
	}
}

// TestLayoutBlobTraversalDoesNotLeakDirectories verifies repeated fd-relative
// traversal closes every intermediate directory even when Linux reuses descriptor numbers.
func TestLayoutBlobTraversalDoesNotLeakDirectories(t *testing.T) {
	root := filepath.Join(t.TempDir(), "layout")
	if err := os.MkdirAll(filepath.Join(root, "blobs", "sha256"), 0o700); err != nil {
		t.Fatalf("create layout directories: %v", err)
	}
	payload := []byte("manifest")
	digest := testDigest(string(payload))
	if err := os.WriteFile(filepath.Join(root, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:")), payload, 0o600); err != nil {
		t.Fatalf("write blob: %v", err)
	}
	catalog, err := NewStaticCatalog(map[LayoutID]string{"fd-check": root})
	if err != nil {
		t.Fatalf("NewStaticCatalog returned error: %v", err)
	}
	source, err := catalog.Resolve("fd-check")
	if err != nil {
		t.Fatalf("Resolve returned error: %v", err)
	}
	descriptor := Descriptor{MediaType: MediaTypeImageManifest, Digest: digest, Size: int64(len(payload))}
	before := countOpenFileDescriptors(t)
	for iteration := 0; iteration < 256; iteration++ {
		handle, openErr := source.OpenBlob(context.Background(), descriptor)
		if openErr != nil {
			t.Fatalf("OpenBlob iteration %d returned error: %v", iteration, openErr)
		}
		if closeErr := handle.Close(); closeErr != nil {
			t.Fatalf("close blob iteration %d: %v", iteration, closeErr)
		}
	}
	after := countOpenFileDescriptors(t)
	if after > before+8 {
		t.Fatalf("open file descriptors grew from %d to %d after closed traversals", before, after)
	}
}

// countOpenFileDescriptors returns the Linux process descriptor inventory used
// only to detect an unbounded traversal leak; a small runtime fluctuation is allowed.
func countOpenFileDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read process file descriptors: %v", err)
	}
	return len(entries)
}

// TestLayoutIDMatchesPublicResourceVocabulary verifies daemon configuration cannot create a source identity the v1 API cannot address.
func TestLayoutIDMatchesPublicResourceVocabulary(t *testing.T) {
	for _, id := range []LayoutID{"", "bad/layout", "bad:action", "bad id"} {
		if err := id.Validate(); err == nil {
			t.Fatalf("LayoutID %q was accepted", id)
		}
	}
	if err := LayoutID("fixture-layout").Validate(); err != nil {
		t.Fatalf("valid LayoutID: %v", err)
	}
}
