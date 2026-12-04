package fsbench

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"mydocker/internal/strictjson"
)

const (
	// RootFSDirectoryName is the evaluator-owned native source tree within a fixture.
	RootFSDirectoryName = "rootfs"
	// OCILayoutDirectoryName is the deterministic OCI Image Layout within a fixture.
	OCILayoutDirectoryName = "oci-layout"
	// FixtureManifestName is the strict identity document at the fixture root.
	FixtureManifestName = "fixture-manifest.json"

	fixtureKind            = "filesystem_fixture"
	imageManifestMediaType = "application/vnd.oci.image.manifest.v1+json"
	imageConfigMediaType   = "application/vnd.oci.image.config.v1+json"
	imageLayerMediaType    = "application/vnd.oci.image.layer.v1.tar"
)

var architecturePattern = regexp.MustCompile(`^[a-z0-9_]{2,32}$`)

type ociDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type ociImageConfig struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Config       struct {
		Entrypoint []string `json:"Entrypoint"`
		Cmd        []string `json:"Cmd"`
		WorkingDir string   `json:"WorkingDir"`
	} `json:"config"`
	RootFS struct {
		Type    string   `json:"type"`
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

type ociManifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Config        ociDescriptor   `json:"config"`
	Layers        []ociDescriptor `json:"layers"`
}

type ociIndex struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Manifests     []ociDescriptor `json:"manifests"`
}

type ociLayout struct {
	ImageLayoutVersion string `json:"imageLayoutVersion"`
}

type fixtureArtifacts struct {
	identity        FixtureIdentity
	manifest        FixtureManifest
	layer           []byte
	config          []byte
	imageManifest   []byte
	index           []byte
	layout          []byte
	fixtureManifest []byte
}

// PrepareCurrentExecutable verifies that the running evaluator was built with
// CGO disabled, captures its own executable bytes, and prepares a new fixture.
func PrepareCurrentExecutable(target string) (FixtureIdentity, error) {
	if runtime.GOOS != "linux" {
		return FixtureIdentity{}, errors.New("filesystem fixture requires Linux")
	}
	if err := requireCGODisabled(); err != nil {
		return FixtureIdentity{}, err
	}
	executable, err := readCurrentExecutable()
	if err != nil {
		return FixtureIdentity{}, errors.New("cannot read evaluator executable bytes")
	}
	return PrepareFixture(target, executable, runtime.GOARCH)
}

// CurrentExecutableDigest hashes the running image through /proc/self/exe so a
// workload result binds the exact bytes actually executing.
func CurrentExecutableDigest() (string, error) {
	executable, err := readCurrentExecutable()
	if err != nil {
		return "", errors.New("cannot read workload executable bytes")
	}
	return digestBytes(executable), nil
}

// readCurrentExecutable follows only the kernel-owned /proc/self/exe handle,
// then bounds and validates the opened regular file rather than its symlink node.
func readCurrentExecutable() ([]byte, error) {
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, errors.New("cannot open current executable")
	}
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() || info.Size() < 0 || uint64(info.Size()) > MaxFixtureBinaryBytes {
		_ = file.Close()
		return nil, errors.New("current executable is not a bounded regular file")
	}
	payload, readErr := io.ReadAll(io.LimitReader(file, int64(MaxFixtureBinaryBytes)+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || int64(len(payload)) != info.Size() {
		return nil, errors.New("cannot read stable current executable")
	}
	return payload, nil
}

// PrepareFixture creates a deterministic rootfs and OCI Image Layout from the
// supplied evaluator bytes, then publishes the 0700 fixture without replacement.
func PrepareFixture(target string, executable []byte, architecture string) (FixtureIdentity, error) {
	if len(executable) == 0 || uint64(len(executable)) > MaxFixtureBinaryBytes {
		return FixtureIdentity{}, errors.New("fixture executable size is outside the supported bound")
	}
	if !architecturePattern.MatchString(architecture) {
		return FixtureIdentity{}, errors.New("fixture architecture is invalid")
	}
	parent, base, err := validateNewTarget(target)
	if err != nil {
		return FixtureIdentity{}, err
	}
	temporary, err := os.MkdirTemp(parent, "."+base+".fsbench-fixture-")
	if err != nil {
		return FixtureIdentity{}, errors.New("cannot create fixture staging directory")
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(temporary)
		}
	}()
	if err := os.Chmod(temporary, 0o700); err != nil {
		return FixtureIdentity{}, errors.New("cannot set fixture root mode")
	}
	rootfs := filepath.Join(temporary, RootFSDirectoryName)
	if err := createFixtureRootFS(rootfs, executable); err != nil {
		return FixtureIdentity{}, err
	}
	sourceTree, err := TreeDigest(rootfs)
	if err != nil {
		return FixtureIdentity{}, err
	}
	artifacts, err := buildFixtureArtifacts(executable, architecture, sourceTree)
	if err != nil {
		return FixtureIdentity{}, err
	}
	if err := writeFixtureArtifacts(temporary, artifacts); err != nil {
		return FixtureIdentity{}, err
	}
	if err := syncFixtureDirectories(temporary); err != nil {
		return FixtureIdentity{}, err
	}
	finalPath := filepath.Join(parent, base)
	if err := renameNoReplace(temporary, finalPath); err != nil {
		return FixtureIdentity{}, err
	}
	published = true
	if err := syncDirectory(parent); err != nil {
		return FixtureIdentity{}, safeError("fixture parent synchronization", err)
	}
	return artifacts.identity, nil
}

// VerifyFixture reconstructs every deterministic artifact, rejects unexpected
// files or types, and returns only the path-free durable identity.
func VerifyFixture(root string) (FixtureIdentity, error) {
	canonical, manifestPayload, manifest, err := readFixtureManifest(root)
	if err != nil {
		return FixtureIdentity{}, err
	}
	executable, err := readBoundedFile(filepath.Join(canonical, RootFSDirectoryName, "bin", "mydocker-fs-workload"), MaxFixtureBinaryBytes)
	if err != nil {
		return FixtureIdentity{}, errors.New("cannot read fixture workload binary")
	}
	sourceTree, err := TreeDigest(filepath.Join(canonical, RootFSDirectoryName))
	if err != nil {
		return FixtureIdentity{}, err
	}
	expected, err := buildFixtureArtifacts(executable, manifest.Architecture, sourceTree)
	if err != nil {
		return FixtureIdentity{}, err
	}
	if !reflect.DeepEqual(manifest, expected.manifest) || !bytes.Equal(manifestPayload, expected.fixtureManifest) {
		return FixtureIdentity{}, errors.New("fixture manifest does not match its content")
	}
	if err := verifyFixtureFiles(canonical, expected); err != nil {
		return FixtureIdentity{}, err
	}
	return expected.identity, nil
}

// InspectFixtureIdentity validates only the small out-of-band fixture manifest
// and root ownership envelope. Benchmark callers use it before a cold sample so
// source-tree and OCI content are first read inside the measured boundary; they
// must still call VerifyFixture after the final sample to seal the full content.
func InspectFixtureIdentity(root string) (FixtureIdentity, error) {
	_, _, manifest, err := readFixtureManifest(root)
	if err != nil {
		return FixtureIdentity{}, err
	}
	return manifest.Identity, nil
}

// readFixtureManifest validates the cache-neutral fixture envelope shared by
// startup inspection and the full post-sample content verifier.
func readFixtureManifest(root string) (string, []byte, FixtureManifest, error) {
	canonical, err := requireExistingDirectory(root, false)
	if err != nil {
		return "", nil, FixtureManifest{}, err
	}
	info, err := os.Lstat(canonical)
	if err != nil || info.Mode().Perm() != 0o700 {
		return "", nil, FixtureManifest{}, errors.New("fixture root mode is not 0700")
	}
	manifestPayload, err := readBoundedFile(filepath.Join(canonical, FixtureManifestName), 1<<20)
	if err != nil {
		return "", nil, FixtureManifest{}, errors.New("cannot read fixture manifest")
	}
	var manifest FixtureManifest
	if err := strictjson.Decode(manifestPayload, &manifest); err != nil {
		return "", nil, FixtureManifest{}, errors.New("fixture manifest is not strict JSON")
	}
	if manifest.SchemaVersion != FixtureSchemaVersion || manifest.Version != FixtureVersion || manifest.Kind != fixtureKind || !architecturePattern.MatchString(manifest.Architecture) || manifest.Identity.Validate() != nil {
		return "", nil, FixtureManifest{}, errors.New("fixture manifest identity is invalid")
	}
	return canonical, manifestPayload, manifest, nil
}

// createFixtureRootFS writes the only four rootfs entries with fixed modes and
// synchronizes them before OCI descriptors are constructed.
func createFixtureRootFS(root string, executable []byte) error {
	for _, directory := range []string{root, filepath.Join(root, "bin"), filepath.Join(root, "benchmark"), filepath.Join(root, "benchmark", "work"), filepath.Join(root, "etc")} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			return errors.New("cannot create fixture rootfs directory")
		}
	}
	if err := writeSyncedFile(filepath.Join(root, "bin", "mydocker-fs-workload"), executable, 0o755); err != nil {
		return err
	}
	if err := writeSyncedFile(filepath.Join(root, "etc", "resolv.conf"), []byte{}, 0o644); err != nil {
		return err
	}
	for _, directory := range []string{filepath.Join(root, "benchmark", "work"), filepath.Join(root, "benchmark"), filepath.Join(root, "etc"), filepath.Join(root, "bin"), root} {
		if err := syncDirectory(directory); err != nil {
			return safeError("fixture rootfs synchronization", err)
		}
	}
	return nil
}

// buildFixtureArtifacts produces canonical OCI JSON and an uncompressed layer
// whose digest is also its diffID.
func buildFixtureArtifacts(executable []byte, architecture string, sourceTree Digest) (fixtureArtifacts, error) {
	layer, err := buildFixtureLayer(executable)
	if err != nil {
		return fixtureArtifacts{}, err
	}
	layerDigest := digestBytes(layer)
	configDocument := ociImageConfig{Architecture: architecture, OS: "linux"}
	configDocument.Config.Entrypoint = []string{"/bin/mydocker-fs-workload"}
	configDocument.Config.Cmd = []string{"--lifecycle-probe"}
	configDocument.Config.WorkingDir = DefaultWorkRoot
	configDocument.RootFS.Type = "layers"
	configDocument.RootFS.DiffIDs = []string{layerDigest}
	config, err := json.Marshal(configDocument)
	if err != nil {
		return fixtureArtifacts{}, errors.New("cannot encode fixture image config")
	}
	configDigest := digestBytes(config)
	imageManifestDocument := ociManifest{
		SchemaVersion: 2,
		MediaType:     imageManifestMediaType,
		Config:        ociDescriptor{MediaType: imageConfigMediaType, Digest: configDigest, Size: int64(len(config))},
		Layers:        []ociDescriptor{{MediaType: imageLayerMediaType, Digest: layerDigest, Size: int64(len(layer))}},
	}
	imageManifest, err := json.Marshal(imageManifestDocument)
	if err != nil {
		return fixtureArtifacts{}, errors.New("cannot encode fixture image manifest")
	}
	manifestDigest := digestBytes(imageManifest)
	indexDocument := ociIndex{
		SchemaVersion: 2,
		MediaType:     "application/vnd.oci.image.index.v1+json",
		Manifests: []ociDescriptor{{
			MediaType:   imageManifestMediaType,
			Digest:      manifestDigest,
			Size:        int64(len(imageManifest)),
			Annotations: map[string]string{"org.opencontainers.image.ref.name": FixtureReference},
		}},
	}
	index, err := json.Marshal(indexDocument)
	if err != nil {
		return fixtureArtifacts{}, errors.New("cannot encode fixture OCI index")
	}
	layout, err := json.Marshal(ociLayout{ImageLayoutVersion: "1.0.0"})
	if err != nil {
		return fixtureArtifacts{}, errors.New("cannot encode fixture OCI layout version")
	}
	identity := FixtureIdentity{
		SchemaVersion:  FixtureSchemaVersion,
		Version:        FixtureVersion,
		Kind:           fixtureKind,
		LayoutID:       FixtureLayoutID,
		Reference:      FixtureReference,
		SourceTree:     sourceTree,
		BinaryDigest:   digestBytes(executable),
		ConfigDigest:   configDigest,
		LayerDigest:    layerDigest,
		DiffID:         layerDigest,
		ManifestDigest: manifestDigest,
	}
	manifest := FixtureManifest{SchemaVersion: FixtureSchemaVersion, Version: FixtureVersion, Kind: fixtureKind, Architecture: architecture, Identity: identity}
	fixtureManifest, err := json.Marshal(manifest)
	if err != nil {
		return fixtureArtifacts{}, errors.New("cannot encode fixture identity manifest")
	}
	fixtureManifest = append(fixtureManifest, '\n')
	return fixtureArtifacts{
		identity: identity, manifest: manifest, layer: layer, config: config,
		imageManifest: imageManifest, index: index, layout: layout, fixtureManifest: fixtureManifest,
	}, nil
}

// buildFixtureLayer writes a fixed-order USTAR stream with root-owned logical
// metadata and no timestamps derived from the host.
func buildFixtureLayer(executable []byte) ([]byte, error) {
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	epoch := time.Unix(0, 0).UTC()
	entries := []struct {
		name     string
		mode     int64
		typeflag byte
		payload  []byte
	}{
		{name: "bin/", mode: 0o755, typeflag: tar.TypeDir},
		{name: "bin/mydocker-fs-workload", mode: 0o755, typeflag: tar.TypeReg, payload: executable},
		{name: "benchmark/", mode: 0o755, typeflag: tar.TypeDir},
		{name: "benchmark/work/", mode: 0o755, typeflag: tar.TypeDir},
		{name: "etc/", mode: 0o755, typeflag: tar.TypeDir},
		{name: "etc/resolv.conf", mode: 0o644, typeflag: tar.TypeReg},
	}
	for _, entry := range entries {
		header := &tar.Header{
			Name: entry.name, Mode: entry.mode, Uid: 0, Gid: 0, Size: int64(len(entry.payload)),
			Typeflag: entry.typeflag, ModTime: epoch, Format: tar.FormatUSTAR,
		}
		if err := writer.WriteHeader(header); err != nil {
			return nil, errors.New("cannot write fixture layer header")
		}
		if len(entry.payload) > 0 {
			if _, err := writer.Write(entry.payload); err != nil {
				return nil, errors.New("cannot write fixture layer content")
			}
		}
	}
	if err := writer.Close(); err != nil {
		return nil, errors.New("cannot finish fixture layer")
	}
	return output.Bytes(), nil
}

// writeFixtureArtifacts writes all OCI blobs and strict metadata with fixed
// modes, syncing each regular file before directory publication.
func writeFixtureArtifacts(root string, artifacts fixtureArtifacts) error {
	layoutRoot := filepath.Join(root, OCILayoutDirectoryName)
	blobs := filepath.Join(layoutRoot, "blobs")
	shaRoot := filepath.Join(blobs, "sha256")
	for _, directory := range []string{layoutRoot, blobs, shaRoot} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			return errors.New("cannot create fixture OCI directory")
		}
	}
	files := []struct {
		path    string
		payload []byte
		mode    os.FileMode
	}{
		{path: filepath.Join(shaRoot, digestHex(artifacts.identity.LayerDigest)), payload: artifacts.layer, mode: 0o444},
		{path: filepath.Join(shaRoot, digestHex(artifacts.identity.ConfigDigest)), payload: artifacts.config, mode: 0o444},
		{path: filepath.Join(shaRoot, digestHex(artifacts.identity.ManifestDigest)), payload: artifacts.imageManifest, mode: 0o444},
		{path: filepath.Join(layoutRoot, "index.json"), payload: artifacts.index, mode: 0o444},
		{path: filepath.Join(layoutRoot, "oci-layout"), payload: artifacts.layout, mode: 0o444},
		{path: filepath.Join(root, FixtureManifestName), payload: artifacts.fixtureManifest, mode: 0o444},
	}
	for _, file := range files {
		if err := writeSyncedFile(file.path, file.payload, file.mode); err != nil {
			return err
		}
	}
	return nil
}

// syncFixtureDirectories persists every directory entry from leaves to the
// unpublished fixture root.
func syncFixtureDirectories(root string) error {
	for _, directory := range []string{
		filepath.Join(root, OCILayoutDirectoryName, "blobs", "sha256"),
		filepath.Join(root, OCILayoutDirectoryName, "blobs"),
		filepath.Join(root, OCILayoutDirectoryName),
		root,
	} {
		if err := syncDirectory(directory); err != nil {
			return safeError("fixture directory synchronization", err)
		}
	}
	return nil
}

// verifyFixtureFiles enforces the complete path/type inventory and byte-for-byte
// identity of all deterministic OCI and manifest artifacts.
func verifyFixtureFiles(root string, artifacts fixtureArtifacts) error {
	type expectedFile struct {
		payload []byte
		mode    os.FileMode
	}
	expectedFiles := map[string]expectedFile{
		filepath.ToSlash(filepath.Join(RootFSDirectoryName, "bin", "mydocker-fs-workload")):                                      {mode: 0o755},
		filepath.ToSlash(filepath.Join(RootFSDirectoryName, "etc", "resolv.conf")):                                               {payload: []byte{}, mode: 0o644},
		filepath.ToSlash(filepath.Join(OCILayoutDirectoryName, "blobs", "sha256", digestHex(artifacts.identity.LayerDigest))):    {payload: artifacts.layer, mode: 0o444},
		filepath.ToSlash(filepath.Join(OCILayoutDirectoryName, "blobs", "sha256", digestHex(artifacts.identity.ConfigDigest))):   {payload: artifacts.config, mode: 0o444},
		filepath.ToSlash(filepath.Join(OCILayoutDirectoryName, "blobs", "sha256", digestHex(artifacts.identity.ManifestDigest))): {payload: artifacts.imageManifest, mode: 0o444},
		filepath.ToSlash(filepath.Join(OCILayoutDirectoryName, "index.json")):                                                    {payload: artifacts.index, mode: 0o444},
		filepath.ToSlash(filepath.Join(OCILayoutDirectoryName, "oci-layout")):                                                    {payload: artifacts.layout, mode: 0o444},
		FixtureManifestName: {payload: artifacts.fixtureManifest, mode: 0o444},
	}
	expectedDirectories := map[string]os.FileMode{
		".": 0o700, RootFSDirectoryName: 0o755, filepath.ToSlash(filepath.Join(RootFSDirectoryName, "bin")): 0o755,
		filepath.ToSlash(filepath.Join(RootFSDirectoryName, "benchmark")): 0o755, filepath.ToSlash(filepath.Join(RootFSDirectoryName, "benchmark", "work")): 0o755,
		filepath.ToSlash(filepath.Join(RootFSDirectoryName, "etc")): 0o755,
		OCILayoutDirectoryName: 0o755, filepath.ToSlash(filepath.Join(OCILayoutDirectoryName, "blobs")): 0o755, filepath.ToSlash(filepath.Join(OCILayoutDirectoryName, "blobs", "sha256")): 0o755,
	}
	var visited []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return errors.New("cannot inspect fixture entry")
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return errors.New("cannot identify fixture entry")
		}
		relative = filepath.ToSlash(relative)
		visited = append(visited, relative)
		if info.IsDir() {
			expectedMode, ok := expectedDirectories[relative]
			if !ok {
				return errors.New("fixture contains an unexpected directory")
			}
			if info.Mode().Perm() != expectedMode {
				return errors.New("fixture directory mode does not match its identity")
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return errors.New("fixture contains a symlink or special file")
		}
		expected, ok := expectedFiles[relative]
		if !ok {
			return errors.New("fixture contains an unexpected file")
		}
		if info.Mode().Perm() != expected.mode {
			return errors.New("fixture file mode does not match its identity")
		}
		if expected.payload == nil {
			return nil
		}
		actual, err := readBoundedFile(path, uint64(len(expected.payload)))
		if err != nil || !bytes.Equal(actual, expected.payload) {
			return errors.New("fixture file content does not match its identity")
		}
		return nil
	})
	if err != nil {
		return safeError("fixture verification", err)
	}
	if len(visited) != len(expectedFiles)+len(expectedDirectories) {
		return errors.New("fixture path inventory is incomplete")
	}
	return nil
}

// writeSyncedFile creates one immutable fixture file, writes all bytes, applies
// its final mode, synchronizes content, and refuses replacement.
func writeSyncedFile(path string, payload []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("cannot create fixture file")
	}
	succeeded := false
	defer func() {
		_ = file.Close()
		if !succeeded {
			_ = os.Remove(path)
		}
	}()
	if err := writeAll(file, payload); err != nil {
		return errors.New("cannot write fixture file")
	}
	if err := file.Chmod(mode); err != nil {
		return errors.New("cannot apply fixture file mode")
	}
	if err := file.Sync(); err != nil {
		return errors.New("cannot synchronize fixture file")
	}
	if err := file.Close(); err != nil {
		return errors.New("cannot close fixture file")
	}
	succeeded = true
	return nil
}

// readBoundedFile reads a regular file through a fixed upper bound and rejects
// symlinks, special files, and content that grows past the declared maximum.
func readBoundedFile(path string, maximum uint64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || uint64(info.Size()) > maximum {
		return nil, errors.New("bounded regular file is unavailable")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open bounded regular file")
	}
	payload, readErr := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || uint64(len(payload)) > maximum || int64(len(payload)) != info.Size() {
		return nil, errors.New("cannot read stable bounded regular file")
	}
	return payload, nil
}

// decodeStrictJSON decodes one closed JSON document and rejects trailing values.
func decodeStrictJSON(payload []byte, destination any) error {
	return strictjson.Decode(payload, destination)
}

// requireCGODisabled reads the embedded Go build settings and fails closed if
// the evaluator cannot prove it was linked with CGO_ENABLED=0.
func requireCGODisabled() error {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return errors.New("evaluator Go build information is unavailable")
	}
	return validateCGODisabled(info.Settings)
}

// validateCGODisabled accepts only an explicit embedded CGO_ENABLED=0 build
// setting, rejecting enabled and omitted settings identically.
func validateCGODisabled(settings []debug.BuildSetting) error {
	for _, setting := range settings {
		if setting.Key == "CGO_ENABLED" {
			if setting.Value == "0" {
				return nil
			}
			return errors.New("filesystem fixture requires CGO_ENABLED=0 evaluator")
		}
	}
	return errors.New("evaluator CGO build setting is unavailable")
}

// digestHex removes the validated OCI algorithm prefix for a blobs/sha256 filename.
func digestHex(digest string) string {
	return strings.TrimPrefix(digest, "sha256:")
}
