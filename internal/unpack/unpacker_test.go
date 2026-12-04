package unpack

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"mydocker/internal/content"
)

// testBlobReader is an immutable in-memory BlobReader that enforces the descriptor contract used by FileUnpacker.
type testBlobReader struct {
	mu    sync.Mutex
	blobs map[content.Digest][]byte
}

// Open returns an independent immutable byte stream for a previously installed test blob.
func (reader *testBlobReader) Open(_ context.Context, digest content.Digest) (io.ReadCloser, error) {
	reader.mu.Lock()
	data, found := reader.blobs[digest]
	reader.mu.Unlock()
	if !found {
		return nil, content.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

// Stat returns the digest and exact stored size without assigning media-type authority to storage.
func (reader *testBlobReader) Stat(_ context.Context, digest content.Digest) (content.Info, error) {
	reader.mu.Lock()
	data, found := reader.blobs[digest]
	reader.mu.Unlock()
	if !found {
		return content.Info{}, content.ErrNotFound
	}
	return content.Info{Digest: digest, Size: int64(len(data))}, nil
}

// Verify rehashes the in-memory bytes exactly as a real content store does before layer extraction.
func (reader *testBlobReader) Verify(_ context.Context, descriptor content.Descriptor) (content.Info, error) {
	if err := descriptor.Validate(); err != nil {
		return content.Info{}, err
	}
	reader.mu.Lock()
	data, found := reader.blobs[descriptor.Digest]
	reader.mu.Unlock()
	if !found {
		return content.Info{}, content.ErrNotFound
	}
	digest := sha256.Sum256(data)
	if int64(len(data)) != descriptor.Size || content.Digest("sha256:"+hex.EncodeToString(digest[:])) != descriptor.Digest {
		return content.Info{}, content.ErrContentMismatch
	}
	return content.Info{Digest: descriptor.Digest, Size: descriptor.Size}, nil
}

// tarEntry defines one intentionally small archive fixture entry.
type tarEntry struct {
	header tar.Header
	data   string
}

// makeTar writes a deterministic fixture archive, including zero-length whiteouts and hard-link headers.
func makeTar(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	for _, entry := range entries {
		header := entry.header
		if header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA {
			header.Size = int64(len(entry.data))
		}
		if err := writer.WriteHeader(&header); err != nil {
			t.Fatalf("write tar header %q: %v", header.Name, err)
		}
		if _, err := io.WriteString(writer, entry.data); err != nil {
			t.Fatalf("write tar data %q: %v", header.Name, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close tar fixture: %v", err)
	}
	return output.Bytes()
}

// gzipTar produces the exact compressed bytes stored for a gzip media-type test layer.
func gzipTar(t *testing.T, tarBytes []byte) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := gzip.NewWriter(&output)
	if _, err := writer.Write(tarBytes); err != nil {
		t.Fatalf("write gzip fixture: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close gzip fixture: %v", err)
	}
	return output.Bytes()
}

// gzipTarWithName produces a distinct compressed representation whose decoded
// tar bytes remain identical, exercising DiffID-based chain identity safely.
func gzipTarWithName(t *testing.T, tarBytes []byte, name string) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := gzip.NewWriter(&output)
	writer.Name = name
	if _, err := writer.Write(tarBytes); err != nil {
		t.Fatalf("write named gzip fixture: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close named gzip fixture: %v", err)
	}
	return output.Bytes()
}

// installLayer records a fixture blob and returns its content descriptor plus its uncompressed OCI diff ID.
func installLayer(reader *testBlobReader, mediaType string, stored, uncompressed []byte) (content.Descriptor, string) {
	blobDigest := sha256.Sum256(stored)
	diffDigest := sha256.Sum256(uncompressed)
	descriptor := content.Descriptor{MediaType: mediaType,
		Digest: content.Digest("sha256:" + hex.EncodeToString(blobDigest[:])), Size: int64(len(stored))}
	reader.mu.Lock()
	reader.blobs[descriptor.Digest] = append([]byte(nil), stored...)
	reader.mu.Unlock()
	return descriptor, "sha256:" + hex.EncodeToString(diffDigest[:])
}

// newTestUnpacker prepares an owner-only root and a matching immutable test content reader.
func newTestUnpacker(t *testing.T) (*FileUnpacker, *testBlobReader) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("make unpack root private: %v", err)
	}
	reader := &testBlobReader{blobs: make(map[content.Digest][]byte)}
	unpacker, err := NewFileUnpacker(root, reader)
	if err != nil {
		t.Fatalf("new unpacker: %v", err)
	}
	return unpacker, reader
}

// TestNewFileUnpackerRequiresDurableManagedLayout verifies fixed chain and
// staging directory creation cannot be accepted before their parent is synchronized.
func TestNewFileUnpackerRequiresDurableManagedLayout(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("make unpack root private: %v", err)
	}
	reader := &testBlobReader{blobs: make(map[content.Digest][]byte)}
	_, err := newFileUnpacker(root, reader, func(path string) error {
		if path == root {
			return errors.New("injected unpack-root sync failure")
		}
		return nil
	})
	if !errors.Is(err, ErrDurability) {
		t.Fatalf("newFileUnpacker error = %v, want ErrDurability", err)
	}
}

// TestUnpackMaterializesParentWhiteoutsAndHardlinks proves child chains are complete copies and whiteouts are order independent.
func TestUnpackMaterializesParentWhiteoutsAndHardlinks(t *testing.T) {
	unpacker, reader := newTestUnpacker(t)
	uid, gid := os.Geteuid(), os.Getegid()
	baseTar := makeTar(t,
		tarEntry{header: tar.Header{Name: "etc/", Typeflag: tar.TypeDir, Mode: 0o750, Uid: uid, Gid: gid}},
		tarEntry{header: tar.Header{Name: "etc/old", Typeflag: tar.TypeReg, Mode: 0o640, Uid: uid, Gid: gid}, data: "old"},
		tarEntry{header: tar.Header{Name: "etc/keep", Typeflag: tar.TypeReg, Mode: 0o640, Uid: uid, Gid: gid}, data: "keep"},
		tarEntry{header: tar.Header{Name: "bin/", Typeflag: tar.TypeDir, Mode: 0o755, Uid: uid, Gid: gid}},
		tarEntry{header: tar.Header{Name: "bin/tool", Typeflag: tar.TypeReg, Mode: 0o755, Uid: uid, Gid: gid}, data: "tool"},
		tarEntry{header: tar.Header{Name: "bin/tool-link", Typeflag: tar.TypeLink, Linkname: "bin/tool", Mode: 0o755, Uid: uid, Gid: gid}},
		tarEntry{header: tar.Header{Name: "bin/current", Typeflag: tar.TypeSymlink, Linkname: "tool", Mode: 0o777, Uid: uid, Gid: gid}},
	)
	baseDescriptor, baseDiffID := installLayer(reader, MediaTypeOCILayerTar, baseTar, baseTar)
	base, err := unpacker.Unpack(context.Background(), "", baseDescriptor, baseDiffID)
	if err != nil {
		t.Fatalf("unpack base: %v", err)
	}
	childTar := makeTar(t,
		tarEntry{header: tar.Header{Name: "etc/new", Typeflag: tar.TypeReg, Mode: 0o600, Uid: uid, Gid: gid}, data: "same-layer"},
		tarEntry{header: tar.Header{Name: "etc/.wh.new", Typeflag: tar.TypeReg, Mode: 0o000, Uid: uid, Gid: gid}},
		tarEntry{header: tar.Header{Name: "etc/.wh..wh..opq", Typeflag: tar.TypeReg, Mode: 0o000, Uid: uid, Gid: gid}},
	)
	childDescriptor, childDiffID := installLayer(reader, MediaTypeOCILayerTar, childTar, childTar)
	child, err := unpacker.Unpack(context.Background(), base.ID, childDescriptor, childDiffID)
	if err != nil {
		t.Fatalf("unpack child: %v", err)
	}
	if _, err := os.Stat(filepath.Join(child.RootFS, "etc", "old")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("opaque whiteout kept lower old entry: %v", err)
	}
	if _, err := os.Stat(filepath.Join(child.RootFS, "etc", "keep")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("opaque whiteout kept lower keep entry: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(child.RootFS, "etc", "new")); err != nil || string(got) != "same-layer" {
		t.Fatalf("same-layer whiteout result = %q, %v", got, err)
	}
	etc, err := os.Stat(filepath.Join(child.RootFS, "etc"))
	if err != nil {
		t.Fatalf("stat inherited etc directory: %v", err)
	}
	etcStat := etc.Sys().(*syscall.Stat_t)
	if etc.Mode().Perm() != 0o750 || int(etcStat.Uid) != uid || int(etcStat.Gid) != gid {
		t.Fatalf("inherited directory identity = mode %o uid %d gid %d", etc.Mode().Perm(), etcStat.Uid, etcStat.Gid)
	}
	tool, err := os.Stat(filepath.Join(child.RootFS, "bin", "tool"))
	if err != nil {
		t.Fatalf("stat inherited tool: %v", err)
	}
	link, err := os.Stat(filepath.Join(child.RootFS, "bin", "tool-link"))
	if err != nil {
		t.Fatalf("stat inherited hard link: %v", err)
	}
	toolStat, linkStat := tool.Sys().(*syscall.Stat_t), link.Sys().(*syscall.Stat_t)
	if toolStat.Ino != linkStat.Ino || toolStat.Dev != linkStat.Dev {
		t.Fatal("parent hard-link relationship was not retained")
	}
	if target, err := os.Readlink(filepath.Join(child.RootFS, "bin", "current")); err != nil || target != "tool" {
		t.Fatalf("inherited symlink = %q, %v", target, err)
	}
	if err := unpacker.Verify(context.Background(), child.ID); err != nil {
		t.Fatalf("verify child: %v", err)
	}
}

// TestUnpackAcceptsNondistributableGzip proves distribution policy does not alter tar+gzip extraction semantics.
func TestUnpackAcceptsNondistributableGzip(t *testing.T) {
	unpacker, reader := newTestUnpacker(t)
	uid, gid := os.Geteuid(), os.Getegid()
	raw := makeTar(t, tarEntry{header: tar.Header{Name: "payload", Typeflag: tar.TypeReg, Mode: 0o644, Uid: uid, Gid: gid}, data: "gzip"})
	descriptor, diffID := installLayer(reader, MediaTypeOCILayerNonDistributableGzip, gzipTar(t, raw), raw)
	chain, err := unpacker.Unpack(context.Background(), "", descriptor, diffID)
	if err != nil {
		t.Fatalf("unpack nondistributable gzip: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(chain.RootFS, "payload")); err != nil || string(got) != "gzip" {
		t.Fatalf("gzip payload = %q, %v", got, err)
	}
}

// TestUnpackVerifiesAlternateDescriptorBeforeReusingChain proves two valid
// compressed forms may share a DiffID while a false DiffID claim is decoded and rejected.
func TestUnpackVerifiesAlternateDescriptorBeforeReusingChain(t *testing.T) {
	unpacker, reader := newTestUnpacker(t)
	uid, gid := os.Geteuid(), os.Getegid()
	raw := makeTar(t, tarEntry{header: tar.Header{Name: "payload", Typeflag: tar.TypeReg, Mode: 0o600, Uid: uid, Gid: gid}, data: "same filesystem"})
	firstDescriptor, diffID := installLayer(reader, MediaTypeOCILayerGzip, gzipTar(t, raw), raw)
	first, err := unpacker.Unpack(context.Background(), "", firstDescriptor, diffID)
	if err != nil {
		t.Fatalf("unpack first representation: %v", err)
	}
	secondDescriptor, secondDiffID := installLayer(reader, MediaTypeOCILayerGzip, gzipTarWithName(t, raw, "alternate.tar"), raw)
	if secondDescriptor.Digest == firstDescriptor.Digest || secondDiffID != diffID {
		t.Fatalf("alternate fixture identities = descriptor %q/%q diffID %q/%q", firstDescriptor.Digest, secondDescriptor.Digest, diffID, secondDiffID)
	}
	second, err := unpacker.Unpack(context.Background(), "", secondDescriptor, secondDiffID)
	if err != nil || second.ID != first.ID || second.RootFS != first.RootFS {
		t.Fatalf("unpack valid alternate representation = %#v, %v", second, err)
	}

	other := makeTar(t, tarEntry{header: tar.Header{Name: "payload", Typeflag: tar.TypeReg, Mode: 0o600, Uid: uid, Gid: gid}, data: "different filesystem"})
	falseDescriptor, _ := installLayer(reader, MediaTypeOCILayerGzip, gzipTar(t, other), other)
	if _, err := unpacker.Unpack(context.Background(), "", falseDescriptor, diffID); !errors.Is(err, ErrInvalidLayer) {
		t.Fatalf("unpack false alternate DiffID claim = %v, want ErrInvalidLayer", err)
	}
}

// TestUsageCountsHardLinkedStorageOnce verifies the public inventory reports a
// bounded final-chain footprint without multiplying one inode by its link count.
func TestUsageCountsHardLinkedStorageOnce(t *testing.T) {
	unpacker, reader := newTestUnpacker(t)
	uid, gid := os.Geteuid(), os.Getegid()
	raw := makeTar(t,
		tarEntry{header: tar.Header{Name: "payload", Typeflag: tar.TypeReg, Mode: 0o600, Uid: uid, Gid: gid}, data: "shared bytes"},
		tarEntry{header: tar.Header{Name: "payload-link", Typeflag: tar.TypeLink, Linkname: "payload", Mode: 0o600, Uid: uid, Gid: gid}},
	)
	descriptor, diffID := installLayer(reader, MediaTypeOCILayerTar, raw, raw)
	chain, err := unpacker.Unpack(context.Background(), "", descriptor, diffID)
	if err != nil {
		t.Fatalf("Unpack returned error: %v", err)
	}
	usage, err := unpacker.Usage(context.Background(), chain.ID)
	if err != nil {
		t.Fatalf("Usage returned error: %v", err)
	}
	if usage.Inodes != 2 || usage.ApparentBytes < uint64(len("shared bytes")) {
		t.Fatalf("Usage = %#v, want root plus one shared regular-file inode", usage)
	}
	if usage.AllocatedBytes%512 != 0 {
		t.Fatalf("allocated bytes = %d, want Linux 512-byte block accounting", usage.AllocatedBytes)
	}
}

// TestUnpackRejectsEscapingSymlink verifies malicious links never become visible in a published chain.
func TestUnpackRejectsEscapingSymlink(t *testing.T) {
	unpacker, reader := newTestUnpacker(t)
	uid, gid := os.Geteuid(), os.Getegid()
	raw := makeTar(t, tarEntry{header: tar.Header{Name: "escape", Typeflag: tar.TypeSymlink, Linkname: "../../outside", Mode: 0o777, Uid: uid, Gid: gid}})
	descriptor, diffID := installLayer(reader, MediaTypeOCILayerTar, raw, raw)
	if _, err := unpacker.Unpack(context.Background(), "", descriptor, diffID); err == nil {
		t.Fatal("escaping symlink was accepted")
	}
	entries, err := os.ReadDir(unpacker.chainsRoot)
	if err != nil {
		t.Fatalf("read chains after rejected layer: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("rejected layer published chains: %v", entries)
	}
}

// TestVerifyRejectsManagedRootfsModeTampering verifies an unavailable control
// directory cannot remain an immutable available chain merely because entries still hash.
func TestVerifyRejectsManagedRootfsModeTampering(t *testing.T) {
	unpacker, reader := newTestUnpacker(t)
	uid, gid := os.Geteuid(), os.Getegid()
	raw := makeTar(t, tarEntry{header: tar.Header{Name: "value", Typeflag: tar.TypeReg, Mode: 0o600, Uid: uid, Gid: gid}, data: "one"})
	descriptor, diffID := installLayer(reader, MediaTypeOCILayerTar, raw, raw)
	chain, err := unpacker.Unpack(context.Background(), "", descriptor, diffID)
	if err != nil {
		t.Fatalf("Unpack returned error: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(chain.RootFS, 0o700) })
	if err := os.Chmod(chain.RootFS, 0o500); err != nil {
		t.Fatalf("tamper rootfs mode: %v", err)
	}
	if err := unpacker.Verify(context.Background(), chain.ID); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Verify after rootfs mode tamper = %v, want ErrCorrupt", err)
	}
}

// TestUnpackConcurrentCallsReuseOneChain proves duplicate callers observe one immutable publication without conflicts.
func TestUnpackConcurrentCallsReuseOneChain(t *testing.T) {
	unpacker, reader := newTestUnpacker(t)
	uid, gid := os.Geteuid(), os.Getegid()
	raw := makeTar(t, tarEntry{header: tar.Header{Name: "value", Typeflag: tar.TypeReg, Mode: 0o600, Uid: uid, Gid: gid}, data: "one"})
	descriptor, diffID := installLayer(reader, MediaTypeOCILayerTar, raw, raw)
	const callers = 12
	chains := make(chan Chain, callers)
	errs := make(chan error, callers)
	var group sync.WaitGroup
	for range callers {
		group.Add(1)
		go func() {
			defer group.Done()
			chain, err := unpacker.Unpack(context.Background(), "", descriptor, diffID)
			if err != nil {
				errs <- err
				return
			}
			chains <- chain
		}()
	}
	group.Wait()
	close(chains)
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent unpack: %v", err)
	}
	var id string
	for chain := range chains {
		if id == "" {
			id = chain.ID
		}
		if chain.ID != id {
			t.Fatalf("concurrent IDs differ: %q and %q", id, chain.ID)
		}
	}
	entries, err := os.ReadDir(unpacker.chainsRoot)
	if err != nil {
		t.Fatalf("read published chains: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("published chain count = %d, want 1", len(entries))
	}
}

// TestUnpackRetryConfirmsUncertainPublishedRename verifies a visible chain is
// not returned as durable until an exact retry synchronizes both rename directories.
func TestUnpackRetryConfirmsUncertainPublishedRename(t *testing.T) {
	unpacker, reader := newTestUnpacker(t)
	uid, gid := os.Geteuid(), os.Getegid()
	raw := makeTar(t, tarEntry{header: tar.Header{Name: "value", Typeflag: tar.TypeReg, Mode: 0o600, Uid: uid, Gid: gid}, data: "durable"})
	descriptor, diffID := installLayer(reader, MediaTypeOCILayerTar, raw, raw)
	originalSync := unpacker.syncDirectoryFn
	failPublishedOnce := true
	unpacker.syncDirectoryFn = func(path string) error {
		if path == unpacker.chainsRoot && failPublishedOnce {
			failPublishedOnce = false
			return errors.New("injected chain-directory sync failure")
		}
		return originalSync(path)
	}
	if _, err := unpacker.Unpack(context.Background(), "", descriptor, diffID); !errors.Is(err, ErrDurability) {
		t.Fatalf("first Unpack error = %v, want ErrDurability", err)
	}
	chainID, err := DeriveChainID("", diffID)
	if err != nil {
		t.Fatalf("derive chain ID: %v", err)
	}
	if _, err := unpacker.Get(context.Background(), chainID); err != nil {
		t.Fatalf("uncertain rename was not visible for retry: %v", err)
	}
	chain, err := unpacker.Unpack(context.Background(), "", descriptor, diffID)
	if err != nil || chain.ID != chainID {
		t.Fatalf("retry Unpack = %#v, %v, want durability-confirmed chain", chain, err)
	}
}

// TestRemoveProtectsPublishedChildrenAndRecoverPreservesUnknownStaging checks
// child retention and the complete-inventory refusal to clean beside unknowns.
func TestRemoveProtectsPublishedChildrenAndRecoverPreservesUnknownStaging(t *testing.T) {
	unpacker, reader := newTestUnpacker(t)
	uid, gid := os.Geteuid(), os.Getegid()
	baseTar := makeTar(t, tarEntry{header: tar.Header{Name: "base", Typeflag: tar.TypeReg, Mode: 0o600, Uid: uid, Gid: gid}, data: "base"})
	baseDescriptor, baseDiffID := installLayer(reader, MediaTypeOCILayerTar, baseTar, baseTar)
	base, err := unpacker.Unpack(context.Background(), "", baseDescriptor, baseDiffID)
	if err != nil {
		t.Fatalf("unpack base: %v", err)
	}
	childTar := makeTar(t, tarEntry{header: tar.Header{Name: "child", Typeflag: tar.TypeReg, Mode: 0o600, Uid: uid, Gid: gid}, data: "child"})
	childDescriptor, childDiffID := installLayer(reader, MediaTypeOCILayerTar, childTar, childTar)
	child, err := unpacker.Unpack(context.Background(), base.ID, childDescriptor, childDiffID)
	if err != nil {
		t.Fatalf("unpack child: %v", err)
	}
	if err := unpacker.Remove(context.Background(), base.ID); !errors.Is(err, ErrInUse) {
		t.Fatalf("remove parent error = %v, want ErrInUse", err)
	}
	if err := unpacker.Remove(context.Background(), child.ID); err != nil {
		t.Fatalf("remove child: %v", err)
	}
	if err := unpacker.Remove(context.Background(), base.ID); err != nil {
		t.Fatalf("remove parent after child: %v", err)
	}
	stale := filepath.Join(unpacker.stagingRoot, "chain-stale")
	if err := os.Mkdir(stale, 0o700); err != nil {
		t.Fatalf("create owned stale staging: %v", err)
	}
	unknown := filepath.Join(unpacker.stagingRoot, "keep-me")
	if err := os.WriteFile(unknown, []byte("preserve"), 0o600); err != nil {
		t.Fatalf("create unknown staging entry: %v", err)
	}
	report, err := unpacker.Recover(context.Background())
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("recover: %v, want unknown staging rejection", err)
	}
	if report.RemovedStaging != 0 {
		t.Fatalf("recovered staging count = %d, want 0", report.RemovedStaging)
	}
	if _, err := os.Stat(unknown); err != nil {
		t.Fatalf("recover removed unknown staging entry: %v", err)
	}
	if _, err := os.Stat(stale); err != nil {
		t.Fatalf("recover cleaned known staging beside unknown: %v", err)
	}
}
