package fsbench

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	runtimeimage "mydocker/internal/image"
)

// TestPrepareFixtureIsDeterministicAndVerifiable proves host paths and creation
// time do not affect any rootfs or OCI identity.
func TestPrepareFixtureIsDeterministicAndVerifiable(t *testing.T) {
	parent := t.TempDir()
	executable := bytes.Repeat([]byte("deterministic-evaluator-binary\x00"), 257)
	firstPath := filepath.Join(parent, "first")
	secondPath := filepath.Join(parent, "second")
	first, err := PrepareFixture(firstPath, executable, "amd64")
	if err != nil {
		t.Fatalf("prepare first fixture: %v", err)
	}
	second, err := PrepareFixture(secondPath, executable, "amd64")
	if err != nil {
		t.Fatalf("prepare second fixture: %v", err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("fixture identities differ:\nfirst=%#v\nsecond=%#v", first, second)
	}
	verified, err := VerifyFixture(firstPath)
	if err != nil {
		t.Fatalf("verify fixture: %v", err)
	}
	if !reflect.DeepEqual(verified, first) {
		t.Fatalf("verified identity = %#v, want %#v", verified, first)
	}
	rootInfo, err := os.Lstat(firstPath)
	if err != nil {
		t.Fatalf("stat fixture root: %v", err)
	}
	if rootInfo.Mode().Perm() != 0o700 {
		t.Fatalf("fixture root mode = %04o, want 0700", rootInfo.Mode().Perm())
	}
	binaryPath := filepath.Join(firstPath, RootFSDirectoryName, "bin", "mydocker-fs-workload")
	binary, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatalf("read fixture binary: %v", err)
	}
	if !bytes.Equal(binary, executable) {
		t.Fatal("fixture binary bytes changed")
	}
	binaryInfo, err := os.Lstat(binaryPath)
	if err != nil {
		t.Fatalf("stat fixture binary: %v", err)
	}
	if binaryInfo.Mode().Perm() != 0o755 {
		t.Fatalf("fixture binary mode = %04o, want 0755", binaryInfo.Mode().Perm())
	}
	resolverPath := filepath.Join(firstPath, RootFSDirectoryName, "etc", "resolv.conf")
	resolverInfo, err := os.Lstat(resolverPath)
	if err != nil {
		t.Fatalf("stat fixture resolver target: %v", err)
	}
	if !resolverInfo.Mode().IsRegular() || resolverInfo.Mode().Perm() != 0o644 || resolverInfo.Size() != 0 {
		t.Fatalf("fixture resolver target = mode %s size %d", resolverInfo.Mode(), resolverInfo.Size())
	}
	manifest, err := os.ReadFile(filepath.Join(firstPath, FixtureManifestName))
	if err != nil {
		t.Fatalf("read fixture manifest: %v", err)
	}
	if bytes.Contains(manifest, []byte(parent)) || bytes.Contains(manifest, []byte(firstPath)) {
		t.Fatalf("fixture manifest leaked its host path: %s", manifest)
	}
	assertOnlyRegularFilesAndDirectories(t, firstPath)
}

// TestInspectFixtureIdentityDefersContentReads verifies cold preflight trusts
// only the small manifest envelope while the mandatory postflight detects drift.
func TestInspectFixtureIdentityDefersContentReads(t *testing.T) {
	target := filepath.Join(t.TempDir(), "fixture")
	identity, err := PrepareFixture(target, []byte("original-binary"), "amd64")
	if err != nil {
		t.Fatalf("PrepareFixture(): %v", err)
	}
	if inspected, err := InspectFixtureIdentity(target); err != nil || !reflect.DeepEqual(inspected, identity) {
		t.Fatalf("InspectFixtureIdentity() = %#v, %v", inspected, err)
	}
	binary := filepath.Join(target, RootFSDirectoryName, "bin", "mydocker-fs-workload")
	if err := os.WriteFile(binary, []byte("changed-binary"), 0o755); err != nil {
		t.Fatalf("tamper fixture binary: %v", err)
	}
	if inspected, err := InspectFixtureIdentity(target); err != nil || !reflect.DeepEqual(inspected, identity) {
		t.Fatalf("manifest-only inspection unexpectedly read content: %#v, %v", inspected, err)
	}
	if _, err := VerifyFixture(target); err == nil {
		t.Fatal("VerifyFixture accepted content drift after manifest inspection")
	}
}

// TestFixtureManifestRejectsDuplicateKeys verifies the strict fixture schema
// cannot be reinterpreted by encoding the same field more than once.
func TestFixtureManifestRejectsDuplicateKeys(t *testing.T) {
	target := filepath.Join(t.TempDir(), "fixture")
	if _, err := PrepareFixture(target, []byte("binary"), "amd64"); err != nil {
		t.Fatalf("PrepareFixture(): %v", err)
	}
	manifestPath := filepath.Join(target, FixtureManifestName)
	payload, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("ReadFile(manifest): %v", err)
	}
	payload = bytes.Replace(payload, []byte(`"schema_version":1`), []byte(`"schema_version":1,"schema_version":1`), 1)
	if err := os.Chmod(manifestPath, 0o600); err != nil {
		t.Fatalf("Chmod(manifest): %v", err)
	}
	if err := os.WriteFile(manifestPath, payload, 0o644); err != nil {
		t.Fatalf("WriteFile(duplicate manifest): %v", err)
	}
	if _, err := InspectFixtureIdentity(target); err == nil {
		t.Fatal("InspectFixtureIdentity accepted a duplicate manifest key")
	}
	if _, err := VerifyFixture(target); err == nil {
		t.Fatal("VerifyFixture accepted a duplicate manifest key")
	}
}

// TestFixtureRejectsResolverTargetReplacement proves the fixed mount target
// needed by image-backed PrepareRootfs cannot become a host-following symlink.
func TestFixtureRejectsResolverTargetReplacement(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "fixture")
	if _, err := PrepareFixture(target, []byte("binary"), "amd64"); err != nil {
		t.Fatalf("prepare fixture: %v", err)
	}
	resolver := filepath.Join(target, RootFSDirectoryName, "etc", "resolv.conf")
	if err := os.Remove(resolver); err != nil {
		t.Fatalf("remove resolver target: %v", err)
	}
	outside := filepath.Join(parent, "outside-resolver")
	if err := os.WriteFile(outside, []byte("nameserver 203.0.113.1\n"), 0o600); err != nil {
		t.Fatalf("write outside resolver: %v", err)
	}
	if err := os.Symlink(outside, resolver); err != nil {
		t.Fatalf("replace resolver target with symlink: %v", err)
	}
	if _, err := VerifyFixture(target); err == nil {
		t.Fatal("fixture verifier accepted a symlink resolver target")
	}
}

// TestFixtureImageDefaultsToLifecycleProbe verifies M4A/M4B can consume this
// same OCI layout without a second test image.
func TestFixtureImageDefaultsToLifecycleProbe(t *testing.T) {
	target := filepath.Join(t.TempDir(), "fixture")
	identity, err := PrepareFixture(target, []byte("evaluator"), "arm64")
	if err != nil {
		t.Fatalf("prepare fixture: %v", err)
	}
	config, err := os.ReadFile(filepath.Join(target, OCILayoutDirectoryName, "blobs", "sha256", digestHex(identity.ConfigDigest)))
	if err != nil {
		t.Fatalf("read config blob: %v", err)
	}
	var document ociImageConfig
	if err := decodeStrictJSON(config, &document); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if !reflect.DeepEqual(document.Config.Entrypoint, []string{"/bin/mydocker-fs-workload"}) || !reflect.DeepEqual(document.Config.Cmd, []string{"--lifecycle-probe"}) || document.Config.WorkingDir != DefaultWorkRoot {
		t.Fatalf("fixture process defaults = %#v", document.Config)
	}
}

// TestFixturePassesProductionOCIParsers checks the deterministic layout against
// the actual M4A descriptor/config subset without importing it in production code.
func TestFixturePassesProductionOCIParsers(t *testing.T) {
	target := filepath.Join(t.TempDir(), "fixture")
	identity, err := PrepareFixture(target, []byte("evaluator"), "amd64")
	if err != nil {
		t.Fatalf("prepare fixture: %v", err)
	}
	layoutRoot := filepath.Join(target, OCILayoutDirectoryName)
	indexPayload, err := os.ReadFile(filepath.Join(layoutRoot, "index.json"))
	if err != nil {
		t.Fatalf("read index: %v", err)
	}
	index, err := runtimeimage.ParseIndex(indexPayload)
	if err != nil {
		t.Fatalf("parse production index: %v", err)
	}
	descriptor, err := runtimeimage.SelectManifest(index, identity.ManifestDigest)
	if err != nil {
		t.Fatalf("select production manifest: %v", err)
	}
	manifestPayload, err := os.ReadFile(filepath.Join(layoutRoot, "blobs", "sha256", digestHex(descriptor.Digest)))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	manifest, err := runtimeimage.ParseManifest(manifestPayload)
	if err != nil {
		t.Fatalf("parse production manifest: %v", err)
	}
	configPayload, err := os.ReadFile(filepath.Join(layoutRoot, "blobs", "sha256", digestHex(manifest.Config.Digest)))
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	config, err := runtimeimage.ParseConfig(configPayload, len(manifest.Layers))
	if err != nil {
		t.Fatalf("parse production config: %v", err)
	}
	if !reflect.DeepEqual(config.Process.Entrypoint, []string{"/bin/mydocker-fs-workload"}) || !reflect.DeepEqual(config.Process.Cmd, []string{"--lifecycle-probe"}) || config.Process.WorkingDir != DefaultWorkRoot {
		t.Fatalf("production process defaults = %#v", config.Process)
	}
}

// TestFixtureRequiresExplicitCGODisabledBuildSetting pins the fail-closed static
// evaluator precondition independently of the Go toolchain running this test.
func TestFixtureRequiresExplicitCGODisabledBuildSetting(t *testing.T) {
	if err := validateCGODisabled([]debug.BuildSetting{{Key: "CGO_ENABLED", Value: "0"}}); err != nil {
		t.Fatalf("CGO-disabled setting rejected: %v", err)
	}
	for _, settings := range [][]debug.BuildSetting{
		nil,
		{{Key: "CGO_ENABLED", Value: "1"}},
		{{Key: "GOARCH", Value: "amd64"}},
	} {
		if err := validateCGODisabled(settings); err == nil {
			t.Fatalf("unsafe CGO settings accepted: %#v", settings)
		}
	}
}

// TestFixtureRejectsOverwriteSymlinkSpecialAndEscape covers publication and
// verifier failure-closed behavior without deleting any pre-existing target.
func TestFixtureRejectsOverwriteSymlinkSpecialAndEscape(t *testing.T) {
	parent := t.TempDir()
	existing := filepath.Join(parent, "existing")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatalf("create existing target: %v", err)
	}
	if _, err := PrepareFixture(existing, []byte("binary"), "amd64"); err == nil {
		t.Fatal("fixture preparation overwrote an existing target")
	}
	symlink := filepath.Join(parent, "symlink")
	if err := os.Symlink(existing, symlink); err != nil {
		t.Fatalf("create target symlink: %v", err)
	}
	if _, err := PrepareFixture(symlink, []byte("binary"), "amd64"); err == nil {
		t.Fatal("fixture preparation accepted a symlink target")
	}
	if _, err := PrepareFixture("relative-fixture", []byte("binary"), "amd64"); err == nil {
		t.Fatal("fixture preparation accepted a relative target")
	}
	target := filepath.Join(parent, "fixture")
	if _, err := PrepareFixture(target, []byte("binary"), "amd64"); err != nil {
		t.Fatalf("prepare fixture: %v", err)
	}
	if err := os.Symlink(existing, filepath.Join(target, "unexpected-link")); err != nil {
		t.Fatalf("create fixture symlink: %v", err)
	}
	if _, err := VerifyFixture(target); err == nil {
		t.Fatal("fixture verifier accepted an unexpected symlink")
	}
	if err := os.Remove(filepath.Join(target, "unexpected-link")); err != nil {
		t.Fatalf("remove fixture symlink: %v", err)
	}
	if err := unix.Mkfifo(filepath.Join(target, "unexpected-fifo"), 0o600); err != nil {
		t.Fatalf("create fixture FIFO: %v", err)
	}
	if _, err := VerifyFixture(target); err == nil {
		t.Fatal("fixture verifier accepted an unexpected special file")
	}
}

// TestCopyTreeReferencePreservesContentModeAndUsesPrivateInodes verifies the
// ordinary copy reference rather than a hardlink or reflink-like identity reuse.
func TestCopyTreeReferencePreservesContentModeAndUsesPrivateInodes(t *testing.T) {
	parent := t.TempDir()
	source := filepath.Join(parent, "source")
	if err := os.Mkdir(source, 0o751); err != nil {
		t.Fatalf("create source: %v", err)
	}
	directory := filepath.Join(source, "nested")
	if err := os.Mkdir(directory, 0o750); err != nil {
		t.Fatalf("create source directory: %v", err)
	}
	sourceFile := filepath.Join(directory, "payload")
	payload := bytes.Repeat([]byte("copy-reference"), 1024)
	if err := os.WriteFile(sourceFile, payload, 0o640); err != nil {
		t.Fatalf("write source: %v", err)
	}
	if err := os.Chmod(sourceFile, 0o640); err != nil {
		t.Fatalf("chmod source: %v", err)
	}
	target := filepath.Join(parent, "target")
	result, err := CopyTreeReference(source, target)
	if err != nil {
		t.Fatalf("copy tree: %v", err)
	}
	if result.SchemaVersion != CopyResultSchemaVersion || result.Method != CopyMethod || result.DurationNS < 0 || result.Validate() != nil {
		t.Fatalf("copy result = %#v", result)
	}
	encodedResult, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal copy result: %v", err)
	}
	if bytes.Contains(encodedResult, []byte(parent)) || bytes.Contains(encodedResult, []byte(source)) || bytes.Contains(encodedResult, []byte(target)) {
		t.Fatalf("copy result leaked a host path: %s", encodedResult)
	}
	destinationFile := filepath.Join(target, "nested", "payload")
	destinationPayload, err := os.ReadFile(destinationFile)
	if err != nil {
		t.Fatalf("read destination: %v", err)
	}
	if !bytes.Equal(destinationPayload, payload) {
		t.Fatal("copy destination content differs")
	}
	sourceInfo, err := os.Lstat(sourceFile)
	if err != nil {
		t.Fatalf("stat source: %v", err)
	}
	destinationInfo, err := os.Lstat(destinationFile)
	if err != nil {
		t.Fatalf("stat destination: %v", err)
	}
	if sourceInfo.Mode().Perm() != destinationInfo.Mode().Perm() {
		t.Fatalf("destination mode = %04o, want %04o", destinationInfo.Mode().Perm(), sourceInfo.Mode().Perm())
	}
	sourceStat := sourceInfo.Sys().(*syscall.Stat_t)
	destinationStat := destinationInfo.Sys().(*syscall.Stat_t)
	if sourceStat.Dev == destinationStat.Dev && sourceStat.Ino == destinationStat.Ino {
		t.Fatal("copy destination shares the source inode")
	}
	destinationDigest, err := TreeDigest(target)
	if err != nil {
		t.Fatalf("digest destination: %v", err)
	}
	if !reflect.DeepEqual(destinationDigest, result.SourceTree) {
		t.Fatalf("destination digest = %#v, copy source = %#v", destinationDigest, result.SourceTree)
	}
	usage, err := MeasureUsage(target)
	if err != nil {
		t.Fatalf("measure destination: %v", err)
	}
	if !reflect.DeepEqual(usage, result.DestinationUsage) || usage.Inodes != 3 {
		t.Fatalf("destination usage = %#v, result = %#v", usage, result.DestinationUsage)
	}
}

// TestCopyTreeReferenceRejectsUnsafeTreesAndTargets covers all source object
// types and target relationships that would make byte-copy evidence ambiguous.
func TestCopyTreeReferenceRejectsUnsafeTreesAndTargets(t *testing.T) {
	parent := t.TempDir()
	newSource := func(name string) string {
		source := filepath.Join(parent, name)
		if err := os.Mkdir(source, 0o700); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return source
	}

	symlinkSource := newSource("symlink-source")
	if err := os.Symlink("outside", filepath.Join(symlinkSource, "link")); err != nil {
		t.Fatalf("create source symlink: %v", err)
	}
	if _, err := CopyTreeReference(symlinkSource, filepath.Join(parent, "symlink-target")); err == nil {
		t.Fatal("copy accepted a source symlink")
	}

	fifoSource := newSource("fifo-source")
	if err := unix.Mkfifo(filepath.Join(fifoSource, "fifo"), 0o600); err != nil {
		t.Fatalf("create source FIFO: %v", err)
	}
	if _, err := CopyTreeReference(fifoSource, filepath.Join(parent, "fifo-target")); err == nil {
		t.Fatal("copy accepted a source special file")
	}

	hardlinkSource := newSource("hardlink-source")
	first := filepath.Join(hardlinkSource, "first")
	if err := os.WriteFile(first, []byte("hardlink"), 0o600); err != nil {
		t.Fatalf("write hardlink source: %v", err)
	}
	if err := os.Link(first, filepath.Join(hardlinkSource, "second")); err != nil {
		t.Fatalf("link source: %v", err)
	}
	if _, err := CopyTreeReference(hardlinkSource, filepath.Join(parent, "hardlink-target")); err == nil {
		t.Fatal("copy accepted source hardlinks")
	}

	safeSource := newSource("safe-source")
	if err := os.WriteFile(filepath.Join(safeSource, "file"), []byte("safe"), 0o600); err != nil {
		t.Fatalf("write safe source: %v", err)
	}
	existingTarget := filepath.Join(parent, "existing-target")
	if err := os.Mkdir(existingTarget, 0o700); err != nil {
		t.Fatalf("create existing target: %v", err)
	}
	if _, err := CopyTreeReference(safeSource, existingTarget); err == nil {
		t.Fatal("copy overwrote an existing target")
	}
	if _, err := CopyTreeReference(safeSource, filepath.Join(safeSource, "nested-target")); err == nil {
		t.Fatal("copy accepted a target nested below its source")
	}
}

// TestMeasureUsageCountsHardlinksOnceAndDoesNotFollowSymlinks verifies the
// accounting method's inode identity and lstat portions explicitly.
func TestMeasureUsageCountsHardlinksOnceAndDoesNotFollowSymlinks(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("payload"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := os.Link(file, filepath.Join(root, "hardlink")); err != nil {
		t.Fatalf("create hardlink: %v", err)
	}
	external := filepath.Join(t.TempDir(), "external")
	if err := os.WriteFile(external, bytes.Repeat([]byte{'x'}, 1<<20), 0o600); err != nil {
		t.Fatalf("write external file: %v", err)
	}
	if err := os.Symlink(external, filepath.Join(root, "symlink")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	usage, err := MeasureUsage(root)
	if err != nil {
		t.Fatalf("measure usage: %v", err)
	}
	if usage.SchemaVersion != UsageSchemaVersion || usage.Method != UsageMethod || usage.Inodes != 3 {
		t.Fatalf("usage = %#v, want root + one regular inode + one symlink inode", usage)
	}
	if usage.ApparentBytes >= 1<<20 {
		t.Fatalf("usage appears to have followed external symlink: %#v", usage)
	}
}

// TestCanonicalWorkloadSpecRejectsUnknownAlternateAndOversizedInputs proves the
// base64 boundary accepts exactly one validated canonical struct encoding.
func TestCanonicalWorkloadSpecRejectsUnknownAlternateAndOversizedInputs(t *testing.T) {
	spec := WorkloadSpec{
		SchemaVersion: WorkloadSpecSchemaVersion,
		Kind:          WorkloadRandomWrite,
		TotalBytes:    4096,
		BlockBytes:    512,
		Operations:    8,
		Seed:          7,
		SyncPolicy:    SyncData,
	}
	canonical, err := spec.CanonicalJSON()
	if err != nil {
		t.Fatalf("canonical spec: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(canonical)
	decoded, err := ParseSpecBase64(encoded)
	if err != nil {
		t.Fatalf("parse canonical spec: %v", err)
	}
	if !reflect.DeepEqual(decoded, spec) {
		t.Fatalf("decoded spec = %#v, want %#v", decoded, spec)
	}
	invalidPayloads := [][]byte{
		append([]byte(" "), canonical...),
		[]byte(`{"kind":"random_write","schema_version":1,"total_bytes":4096,"block_bytes":512,"operations":8,"seed":7,"sync_policy":"fdatasync_and_directory_fsync"}`),
		[]byte(`{"schema_version":1,"kind":"noop","sync_policy":"none","unknown":true}`),
		[]byte(`{"schema_version":1,"kind":"noop","sync_policy":"none"}{}`),
	}
	for _, payload := range invalidPayloads {
		if _, err := ParseSpecBase64(base64.StdEncoding.EncodeToString(payload)); err == nil {
			t.Fatalf("accepted non-canonical spec %q", payload)
		}
	}
	if _, err := ParseSpecBase64(encoded + "\n"); err == nil {
		t.Fatal("accepted non-canonical base64 with ignored newline")
	}
	if _, err := ParseSpecBase64(strings.Repeat("A", MaxEncodedSpecBytes+1)); err == nil {
		t.Fatal("accepted oversized base64 spec")
	}
	for _, invalid := range []WorkloadSpec{
		{SchemaVersion: 1, Kind: WorkloadSequentialWrite, TotalBytes: MaxWorkloadBytes + 1, BlockBytes: 1, SyncPolicy: SyncData},
		{SchemaVersion: 1, Kind: WorkloadRandomWrite, TotalBytes: 4096, BlockBytes: 512, Operations: 1, Seed: MaxWorkloadSeed + 1, SyncPolicy: SyncData},
		{SchemaVersion: 1, Kind: WorkloadMetadata, Files: MaxWorkloadFiles + 1, SyncPolicy: SyncDirectory},
		{SchemaVersion: 1, Kind: WorkloadNoop, TotalBytes: 1, SyncPolicy: SyncNone},
	} {
		if err := invalid.Validate(); err == nil {
			t.Fatalf("accepted out-of-contract spec %#v", invalid)
		}
	}
}

// TestWorkloadSpecBoundsMatrix pins every workload's zero, alignment, count,
// block, seed, sync-policy, and inclusive upper-bound behavior.
func TestWorkloadSpecBoundsMatrix(t *testing.T) {
	valid := []WorkloadSpec{
		{SchemaVersion: 1, Kind: WorkloadNoop, SyncPolicy: SyncNone},
		{SchemaVersion: 1, Kind: WorkloadSequentialWrite, TotalBytes: MaxWorkloadBytes, BlockBytes: MaxWorkloadBlockBytes, SyncPolicy: SyncData},
		{SchemaVersion: 1, Kind: WorkloadRandomWrite, TotalBytes: MaxWorkloadBytes, BlockBytes: MaxWorkloadBlockBytes, Operations: MaxWorkloadOperations, Seed: MaxWorkloadSeed, SyncPolicy: SyncData},
		{SchemaVersion: 1, Kind: WorkloadMetadata, Files: MaxWorkloadFiles, SyncPolicy: SyncDirectory},
	}
	for _, spec := range valid {
		if err := spec.Validate(); err != nil {
			t.Fatalf("upper-bound spec rejected: %#v: %v", spec, err)
		}
	}
	invalid := []WorkloadSpec{
		{SchemaVersion: 2, Kind: WorkloadNoop, SyncPolicy: SyncNone},
		{SchemaVersion: 1, Kind: WorkloadSequentialWrite, BlockBytes: 1, SyncPolicy: SyncData},
		{SchemaVersion: 1, Kind: WorkloadSequentialWrite, TotalBytes: 1, SyncPolicy: SyncData},
		{SchemaVersion: 1, Kind: WorkloadSequentialWrite, TotalBytes: 1, BlockBytes: MaxWorkloadBlockBytes + 1, SyncPolicy: SyncData},
		{SchemaVersion: 1, Kind: WorkloadSequentialWrite, TotalBytes: 1, BlockBytes: 1, SyncPolicy: SyncNone},
		{SchemaVersion: 1, Kind: WorkloadRandomWrite, TotalBytes: 4097, BlockBytes: 512, Operations: 1, SyncPolicy: SyncData},
		{SchemaVersion: 1, Kind: WorkloadRandomWrite, TotalBytes: 256, BlockBytes: 512, Operations: 1, SyncPolicy: SyncData},
		{SchemaVersion: 1, Kind: WorkloadRandomWrite, TotalBytes: 512, BlockBytes: 512, SyncPolicy: SyncData},
		{SchemaVersion: 1, Kind: WorkloadRandomWrite, TotalBytes: 512, BlockBytes: 512, Operations: MaxWorkloadOperations + 1, SyncPolicy: SyncData},
		{SchemaVersion: 1, Kind: WorkloadMetadata, SyncPolicy: SyncDirectory},
		{SchemaVersion: 1, Kind: WorkloadMetadata, Files: 1, SyncPolicy: SyncNone},
		{SchemaVersion: 1, Kind: "future", SyncPolicy: SyncNone},
	}
	for _, spec := range invalid {
		if err := spec.Validate(); err == nil {
			t.Fatalf("out-of-bound spec accepted: %#v", spec)
		}
	}
}

// TestWorkloadsProduceDeterministicPathFreeEvidence executes every kind twice
// with identical clocks and validates checksums, counts, and JSON privacy.
func TestWorkloadsProduceDeterministicPathFreeEvidence(t *testing.T) {
	selfDigest := digestBytes([]byte("same-static-binary"))
	tests := []struct {
		name string
		spec WorkloadSpec
	}{
		{name: WorkloadNoop, spec: WorkloadSpec{SchemaVersion: 1, Kind: WorkloadNoop, SyncPolicy: SyncNone}},
		{name: WorkloadSequentialWrite, spec: WorkloadSpec{SchemaVersion: 1, Kind: WorkloadSequentialWrite, TotalBytes: 4097, BlockBytes: 512, SyncPolicy: SyncData}},
		{name: WorkloadRandomWrite, spec: WorkloadSpec{SchemaVersion: 1, Kind: WorkloadRandomWrite, TotalBytes: 4096, BlockBytes: 512, Operations: 16, Seed: 23, SyncPolicy: SyncData}},
		{name: WorkloadMetadata, spec: WorkloadSpec{SchemaVersion: 1, Kind: WorkloadMetadata, Files: 8, SyncPolicy: SyncDirectory}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			firstRoot := filepath.Join(t.TempDir(), "work")
			secondRoot := filepath.Join(t.TempDir(), "work")
			for _, root := range []string{firstRoot, secondRoot} {
				if err := os.Mkdir(root, 0o700); err != nil {
					t.Fatalf("create work root: %v", err)
				}
			}
			first, err := runWorkloadWithClock(test.spec, firstRoot, selfDigest, fixedClock(5*time.Millisecond))
			if err != nil {
				t.Fatalf("run first workload: %v", err)
			}
			second, err := runWorkloadWithClock(test.spec, secondRoot, selfDigest, fixedClock(5*time.Millisecond))
			if err != nil {
				t.Fatalf("run second workload: %v", err)
			}
			if !reflect.DeepEqual(first, second) {
				t.Fatalf("workload result is nondeterministic:\nfirst=%#v\nsecond=%#v", first, second)
			}
			if first.DurationNS != int64(5*time.Millisecond) || first.Validate() != nil {
				t.Fatalf("workload result = %#v", first)
			}
			payload, err := json.Marshal(first)
			if err != nil {
				t.Fatalf("marshal result: %v", err)
			}
			if bytes.Contains(payload, []byte(firstRoot)) || bytes.Contains(payload, []byte(secondRoot)) || bytes.Contains(payload, []byte(`"path"`)) || bytes.Contains(payload, []byte(`"cwd"`)) || bytes.Contains(payload, []byte(`"argv"`)) {
				t.Fatalf("workload result leaked path context: %s", payload)
			}
		})
	}
}

// TestWorkloadRejectsNonEmptySymlinkRelativeAndReversedClockInputs verifies all
// unsafe roots and invalid monotonic evidence fail before a valid result exists.
func TestWorkloadRejectsNonEmptySymlinkRelativeAndReversedClockInputs(t *testing.T) {
	spec := WorkloadSpec{SchemaVersion: 1, Kind: WorkloadNoop, SyncPolicy: SyncNone}
	selfDigest := digestBytes([]byte("binary"))
	nonEmpty := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonEmpty, "entry"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write non-empty root: %v", err)
	}
	if _, err := RunWorkload(spec, nonEmpty, selfDigest); err == nil {
		t.Fatal("workload accepted a non-empty root")
	}
	realRoot := t.TempDir()
	symlink := filepath.Join(t.TempDir(), "work-link")
	if err := os.Symlink(realRoot, symlink); err != nil {
		t.Fatalf("create root symlink: %v", err)
	}
	if _, err := RunWorkload(spec, symlink, selfDigest); err == nil {
		t.Fatal("workload accepted a symlink root")
	}
	if _, err := RunWorkload(spec, "relative-root", selfDigest); err == nil {
		t.Fatal("workload accepted a relative root")
	}
	empty := t.TempDir()
	if _, err := runWorkloadWithClock(spec, empty, selfDigest, reversedClock()); err == nil {
		t.Fatal("workload accepted a reversed clock")
	}
}

// TestLifecycleProbeEmitsOneReadyLineAndHonorsBounds verifies the default image
// command has no JSON, path, or repeated readiness output.
func TestLifecycleProbeEmitsOneReadyLineAndHonorsBounds(t *testing.T) {
	var output bytes.Buffer
	if err := RunLifecycleProbe(context.Background(), &output, time.Nanosecond); err != nil {
		t.Fatalf("run lifecycle probe: %v", err)
	}
	if output.String() != "READY\n" {
		t.Fatalf("probe output = %q", output.String())
	}
	if err := RunLifecycleProbe(context.Background(), ioDiscard{}, MaxLifecycleProbeDuration+time.Nanosecond); err == nil {
		t.Fatal("probe accepted an excessive duration")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RunLifecycleProbe(canceled, ioDiscard{}, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled probe error = %v", err)
	}
}

type ioDiscard struct{}

// Write accepts probe bytes without retaining them for bound-only tests.
func (ioDiscard) Write(payload []byte) (int, error) {
	return len(payload), nil
}

// fixedClock returns exactly two increasing monotonic-compatible wall values.
func fixedClock(step time.Duration) func() time.Time {
	now := time.Unix(1700000000, 0)
	return func() time.Time {
		value := now
		now = now.Add(step)
		return value
	}
}

// reversedClock returns two decreasing values to exercise evidence rejection.
func reversedClock() func() time.Time {
	now := time.Unix(1700000000, 0)
	return func() time.Time {
		value := now
		now = now.Add(-time.Nanosecond)
		return value
	}
}

// assertOnlyRegularFilesAndDirectories enforces the fixture's complete type grammar.
func assertOnlyRegularFilesAndDirectories(t *testing.T, root string) {
	t.Helper()
	if err := filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			t.Fatalf("fixture object type = %s", info.Mode())
		}
		return nil
	}); err != nil {
		t.Fatalf("walk fixture: %v", err)
	}
}
