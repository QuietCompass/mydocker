//go:build linux

package bundle

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
)

const (
	testImageDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testChainID     = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testEvidence    = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	testRemoveProof = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

// TestMergeProcessPreservesExplicitArgvAndOverlaysEnvironment verifies that
// explicit Container argv/workdir win and structured environment overrides
// retain deterministic image order and values containing '='.
func TestMergeProcessPreservesExplicitArgvAndOverlaysEnvironment(t *testing.T) {
	defaults := ImageDefaults{
		Entrypoint: []string{"/image-entry"}, Cmd: []string{"image-arg"},
		Environment:      []string{"PATH=/image/bin", "TOKEN=a=b=c"},
		WorkingDirectory: "/image", User: "1000:1000",
	}
	explicit := domain.ProcessSpec{
		Argv:             []string{"/container-entry", "arg with spaces"},
		Environment:      []domain.EnvVar{{Name: "PATH", Value: "/container/bin"}, {Name: "NEW", Value: "x=y"}},
		WorkingDirectory: "/container",
	}
	merged, user, err := MergeProcess(defaults, explicit)
	if err != nil {
		t.Fatalf("MergeProcess() error = %v", err)
	}
	if strings.Join(merged.Argv, "|") != "/container-entry|arg with spaces" || merged.WorkingDirectory != "/container" || user != "1000:1000" {
		t.Fatalf("merged process identity = %#v user=%q", merged, user)
	}
	want := []domain.EnvVar{{Name: "PATH", Value: "/container/bin"}, {Name: "TOKEN", Value: "a=b=c"}, {Name: "NEW", Value: "x=y"}}
	if payload, expected := mustJSON(t, merged.Environment), mustJSON(t, want); payload != expected {
		t.Fatalf("environment = %s, want %s", payload, expected)
	}
}

// TestMergeProcessUsesDefaultsOnlyForAbsentFields verifies nil argv and empty
// working-directory fallback while retaining an explicit empty argv as invalid.
func TestMergeProcessUsesDefaultsOnlyForAbsentFields(t *testing.T) {
	merged, _, err := MergeProcess(ImageDefaults{Entrypoint: []string{"/entry"}, Cmd: []string{"cmd"}}, domain.ProcessSpec{})
	if err != nil {
		t.Fatalf("MergeProcess() error = %v", err)
	}
	if strings.Join(merged.Argv, "|") != "/entry|cmd" || merged.WorkingDirectory != "/" {
		t.Fatalf("fallback process = %#v", merged)
	}
	if _, _, err := MergeProcess(ImageDefaults{Entrypoint: []string{"/entry"}}, domain.ProcessSpec{Argv: []string{}}); err == nil {
		t.Fatal("MergeProcess() accepted an explicitly empty argv")
	}
}

// TestMergeProcessRejectsAmbiguousEnvironment verifies missing separators and
// duplicate image or Container names fail instead of silently choosing values.
func TestMergeProcessRejectsAmbiguousEnvironment(t *testing.T) {
	tests := []struct {
		name     string
		defaults ImageDefaults
		process  domain.ProcessSpec
	}{
		{name: "missing equals", defaults: ImageDefaults{Environment: []string{"PATH"}}, process: domain.ProcessSpec{Argv: []string{"/bin/true"}}},
		{name: "empty name", defaults: ImageDefaults{Environment: []string{"=value"}}, process: domain.ProcessSpec{Argv: []string{"/bin/true"}}},
		{name: "duplicate image", defaults: ImageDefaults{Environment: []string{"A=1", "A=2"}}, process: domain.ProcessSpec{Argv: []string{"/bin/true"}}},
		{name: "duplicate explicit", process: domain.ProcessSpec{Argv: []string{"/bin/true"}, Environment: []domain.EnvVar{{Name: "A", Value: "1"}, {Name: "A", Value: "2"}}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := MergeProcess(test.defaults, test.process); err == nil {
				t.Fatal("MergeProcess() accepted ambiguous environment")
			}
		})
	}
}

// TestNewBuilderRequiresPrivateCanonicalRoot verifies relative, root, symlink,
// and non-private configured roots are rejected before managed children exist.
func TestNewBuilderRequiresPrivateCanonicalRoot(t *testing.T) {
	if _, err := NewBuilder("relative"); !errors.Is(err, ErrUnsafeRoot) {
		t.Fatalf("NewBuilder(relative) error = %v", err)
	}
	if _, err := NewBuilder("/"); !errors.Is(err, ErrUnsafeRoot) {
		t.Fatalf("NewBuilder(/) error = %v", err)
	}
	base := t.TempDir()
	unsafeRoot := filepath.Join(base, "unsafe")
	mustMkdir(t, unsafeRoot, 0o755)
	if _, err := NewBuilder(unsafeRoot); !errors.Is(err, ErrUnsafeRoot) {
		t.Fatalf("NewBuilder(0755) error = %v", err)
	}
	safeRoot := filepath.Join(base, "safe")
	mustMkdir(t, safeRoot, 0o700)
	link := filepath.Join(base, "link")
	if err := os.Symlink(safeRoot, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBuilder(link); !errors.Is(err, ErrUnsafeRoot) {
		t.Fatalf("NewBuilder(symlink) error = %v", err)
	}
}

// TestBuildGetReplayAndConflict verifies schema-v1 publication, private modes,
// owner-derived paths, exact replay, and changed-input conflict behavior.
func TestBuildGetReplayAndConflict(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	result, err := builder.Build(context.Background(), input)
	if err != nil || result.Reused {
		t.Fatalf("first Build() = %#v, %v", result, err)
	}
	if result.Bundle.SchemaVersion != SchemaVersion || result.Bundle.Owner.AttemptID != input.AttemptID || result.Bundle.Process.Argv[0] != "/bin/container" {
		t.Fatalf("published bundle = %#v", result.Bundle)
	}
	got, err := builder.Get(context.Background(), input.AttemptID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if !bundlesEqual(got, result.Bundle) {
		t.Fatalf("Get() = %#v, want %#v", got, result.Bundle)
	}
	replay, err := builder.Build(context.Background(), input)
	if err != nil || !replay.Reused {
		t.Fatalf("replay Build() = %#v, %v", replay, err)
	}
	changed := input
	changed.Process = input.Process.Clone()
	changed.Process.Argv = []string{"/bin/different"}
	if _, err := builder.Build(context.Background(), changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed Build() error = %v", err)
	}
	key := attemptKey(input.AttemptID)
	if strings.Contains(key, string(input.AttemptID)) {
		t.Fatalf("published key %q leaked Attempt ID", key)
	}
	assertMode(t, filepath.Join(builder.root, publishedDirectoryName, key), 0o700)
	assertMode(t, filepath.Join(builder.root, publishedDirectoryName, key, bundleFileName), 0o600)
}

// TestBuildHandlesAtomicEEXISTReplayAndConflict forces another Builder to win
// the no-replace rename and verifies the loser revalidates exact immutable input.
func TestBuildHandlesAtomicEEXISTReplayAndConflict(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		t.Run(map[bool]string{false: "replay", true: "conflict"}[conflict], func(t *testing.T) {
			first, input := newTestBuilderAndInput(t)
			second, err := NewBuilder(first.root)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = second.Close() })
			winner := input
			if conflict {
				winner.Process = input.Process.Clone()
				winner.Process.Argv = []string{"/bin/winner"}
			}
			original := first.files.renameNoReplace
			var once sync.Once
			first.files.renameNoReplace = func(oldDirectory int, oldName string, newDirectory int, newName string) error {
				var buildErr error
				once.Do(func() {
					_, buildErr = second.Build(context.Background(), winner)
				})
				if buildErr != nil {
					return buildErr
				}
				return original(oldDirectory, oldName, newDirectory, newName)
			}
			result, err := first.Build(context.Background(), input)
			if conflict {
				if !errors.Is(err, ErrConflict) {
					t.Fatalf("EEXIST conflict error = %v", err)
				}
				return
			}
			if err != nil || !result.Reused {
				t.Fatalf("EEXIST replay = %#v, %v", result, err)
			}
		})
	}
}

// TestBuildRejectsUnsafeRootFS verifies outside, symlinked, missing, and
// non-private managed-root inputs fail before bundle publication.
func TestBuildRejectsUnsafeRootFS(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	tests := []struct {
		name   string
		mutate func(*Input)
	}{
		{name: "outside", mutate: func(candidate *Input) { candidate.RootFS.Path = filepath.Dir(candidate.RootFS.ManagedRoot) }},
		{name: "missing", mutate: func(candidate *Input) { candidate.RootFS.Path = filepath.Join(candidate.RootFS.ManagedRoot, "missing") }},
		{name: "path-like snapshot", mutate: func(candidate *Input) { candidate.RootFS.SnapshotKey = "../snapshot" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := input
			test.mutate(&candidate)
			if _, err := builder.Build(context.Background(), candidate); err == nil {
				t.Fatal("Build() accepted unsafe rootfs")
			}
		})
	}
	symlinkTarget := filepath.Join(input.RootFS.ManagedRoot, "real")
	mustMkdir(t, symlinkTarget, 0o700)
	symlink := filepath.Join(input.RootFS.ManagedRoot, "symlink")
	if err := os.Symlink(symlinkTarget, symlink); err != nil {
		t.Fatal(err)
	}
	input.RootFS.Path = symlink
	if _, err := builder.Build(context.Background(), input); !errors.Is(err, ErrUnsafeRoot) {
		t.Fatalf("Build(symlink rootfs) error = %v", err)
	}
}

// TestBuildCleansPartialWriteAndRenameFailure verifies pre-publication faults
// remove only their private staging directory and expose no partial bundle.
func TestBuildCleansPartialWriteAndRenameFailure(t *testing.T) {
	for _, stage := range []string{"write", "rename", "file-sync"} {
		t.Run(stage, func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			injected := errors.New("injected " + stage)
			switch stage {
			case "write":
				builder.files.writeAll = func(file *os.File, payload []byte) error {
					_, _ = file.Write(payload[:len(payload)/2])
					return injected
				}
			case "rename":
				builder.files.renameNoReplace = func(int, string, int, string) error { return injected }
			case "file-sync":
				builder.files.syncFile = func(*os.File) error { return injected }
			}
			if _, err := builder.Build(context.Background(), input); !errors.Is(err, injected) {
				t.Fatalf("Build() error = %v", err)
			}
			assertDirectoryEmpty(t, filepath.Join(builder.root, stagingDirectoryName))
			assertDirectoryEmpty(t, filepath.Join(builder.root, publishedDirectoryName))
		})
	}
}

// TestBuildRetryClosesPostRenameDurabilityWindow verifies an fsync failure
// after publication leaves one valid bundle that an exact retry confirms.
func TestBuildRetryClosesPostRenameDurabilityWindow(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	injected := errors.New("published fsync")
	fail := true
	builder.files.syncDirectory = func(directory *os.File) error {
		if fail && directory == builder.publishedDir {
			fail = false
			return injected
		}
		return directory.Sync()
	}
	if _, err := builder.Build(context.Background(), input); !errors.Is(err, ErrDurability) || !errors.Is(err, injected) {
		t.Fatalf("Build() durability error = %v", err)
	}
	result, err := builder.Build(context.Background(), input)
	if err != nil || !result.Reused {
		t.Fatalf("retry Build() = %#v, %v", result, err)
	}
}

// TestGetAndRecoverRejectPublishedTamper verifies strict unknown-field decode,
// checksum checking, private permissions, and startup refusal of corruption.
func TestGetAndRecoverRejectPublishedTamper(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*testing.T, string)
	}{
		{name: "unknown field", mutate: func(t *testing.T, path string) {
			payload := mustRead(t, path)
			payload = append(payload[:len(payload)-2], []byte(",\"unknown\":true}\n")...)
			mustWrite(t, path, payload, 0o600)
		}},
		{name: "checksum", mutate: func(t *testing.T, path string) {
			var value map[string]any
			if err := json.Unmarshal(mustRead(t, path), &value); err != nil {
				t.Fatal(err)
			}
			value["cgroup_id"] = "changed-cgroup"
			mustWrite(t, path, []byte(mustJSON(t, value)), 0o600)
		}},
		{name: "permissions", mutate: func(t *testing.T, path string) {
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			if _, err := builder.Build(context.Background(), input); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(builder.root, publishedDirectoryName, attemptKey(input.AttemptID), bundleFileName)
			test.mutate(t, path)
			if _, err := builder.Get(context.Background(), input.AttemptID); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Get() error = %v", err)
			}
			if _, err := builder.Recover(context.Background()); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Recover() error = %v", err)
			}
		})
	}
}

// TestRecoverPreservesUnmarkedStaging verifies even a checksum-valid directory
// cannot authorize recovery cleanup without the durable sibling owner marker.
func TestRecoverPreservesUnmarkedStaging(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	if _, err := builder.Build(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	key := attemptKey(input.AttemptID)
	validStage := "build-" + key + "-" + strings.Repeat("1", stagingNonceBytes*2) + ".tmp"
	if err := os.Rename(filepath.Join(builder.root, publishedDirectoryName, key), filepath.Join(builder.root, stagingDirectoryName, validStage)); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(builder.root, stagingDirectoryName, "operator-data")
	mustMkdir(t, unknown, 0o700)
	partial := "build-" + key + "-" + strings.Repeat("2", stagingNonceBytes*2) + ".tmp"
	mustMkdir(t, filepath.Join(builder.root, stagingDirectoryName, partial), 0o700)
	report, err := builder.Recover(context.Background())
	if err != nil {
		t.Fatalf("Recover() error = %v", err)
	}
	if report.RemovedStaging != 0 || report.PreservedStaging != 3 || report.ValidatedBundles != 0 {
		t.Fatalf("Recover() report = %#v", report)
	}
	if _, err := os.Stat(filepath.Join(builder.root, stagingDirectoryName, validStage)); err != nil {
		t.Fatalf("unmarked valid staging was removed: %v", err)
	}
	if _, err := os.Stat(unknown); err != nil {
		t.Fatalf("unknown staging was removed: %v", err)
	}
}

// TestRecoverCleansOwnedBuildCrashWindows verifies the durable marker makes
// every observed pre-publication build state safely recoverable, while a
// completed rename leaves a valid publication and only an orphan marker.
func TestRecoverCleansOwnedBuildCrashWindows(t *testing.T) {
	for _, crashPoint := range []string{"marker", "mkdir", "partial-write", "file-fsync", "rename", "rename-fsync"} {
		t.Run(crashPoint, func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			published := prepareOwnedBuildCrashState(t, builder, input, crashPoint)
			root := builder.root
			if err := builder.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewBuilder(root)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			report, err := reopened.Recover(context.Background())
			if err != nil {
				t.Fatalf("Recover() error = %v", err)
			}
			wantValidated := 0
			if published {
				wantValidated = 1
			}
			if report.RemovedStaging != 1 || report.PreservedStaging != 0 || report.ValidatedBundles != wantValidated {
				t.Fatalf("Recover() report = %#v, want removed=1 preserved=0 validated=%d", report, wantValidated)
			}
			assertDirectoryEmpty(t, filepath.Join(root, stagingDirectoryName))
			_, getErr := reopened.Get(context.Background(), input.AttemptID)
			if published && getErr != nil {
				t.Fatalf("Get(published) error = %v", getErr)
			}
			if !published && !errors.Is(getErr, ErrNotFound) {
				t.Fatalf("Get(unpublished) error = %v", getErr)
			}
		})
	}
}

// TestRecoverCleansOwnedRemoveCrashWindows verifies withdrawal keeps its
// marker until the published directory has been safely removed, allowing
// restart cleanup before rename, after rename, after unlink, and after rmdir.
func TestRecoverCleansOwnedRemoveCrashWindows(t *testing.T) {
	for _, crashPoint := range []string{"marker", "rename", "bundle-unlink", "directory-unlink"} {
		t.Run(crashPoint, func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			if _, err := builder.Build(context.Background(), input); err != nil {
				t.Fatal(err)
			}
			published := prepareOwnedRemoveCrashState(t, builder, input, crashPoint)
			root := builder.root
			if err := builder.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewBuilder(root)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			report, err := reopened.Recover(context.Background())
			if err != nil {
				t.Fatalf("Recover() error = %v", err)
			}
			wantValidated := 0
			if published {
				wantValidated = 1
			}
			if report.RemovedStaging != 1 || report.PreservedStaging != 0 || report.ValidatedBundles != wantValidated {
				t.Fatalf("Recover() report = %#v, want removed=1 preserved=0 validated=%d", report, wantValidated)
			}
			assertDirectoryEmpty(t, filepath.Join(root, stagingDirectoryName))
		})
	}
}

// TestRecoverPreservesDamagedProofAndForeignStaging verifies recovery never
// turns a recognizable name alone into deletion authority when the marker is
// absent, nonempty, or paired with an unexpected directory shape.
func TestRecoverPreservesDamagedProofAndForeignStaging(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	key := attemptKey(input.AttemptID)
	stagingRoot := filepath.Join(builder.root, stagingDirectoryName)

	foreignStage := "build-" + key + "-" + strings.Repeat("1", stagingNonceBytes*2) + stagingDirectorySuffix
	mustMkdir(t, filepath.Join(stagingRoot, foreignStage), 0o700)

	damagedStage := "build-" + key + "-" + strings.Repeat("2", stagingNonceBytes*2) + stagingDirectorySuffix
	mustMkdir(t, filepath.Join(stagingRoot, damagedStage), 0o700)
	damagedMarker := stagingOwnershipName(damagedStage)
	mustWrite(t, filepath.Join(stagingRoot, damagedMarker), []byte("not-empty"), 0o600)

	unexpectedStage := "build-" + key + "-" + strings.Repeat("3", stagingNonceBytes*2) + stagingDirectorySuffix
	unexpectedPath := filepath.Join(stagingRoot, unexpectedStage)
	mustMkdir(t, unexpectedPath, 0o700)
	mustWrite(t, filepath.Join(stagingRoot, stagingOwnershipName(unexpectedStage)), nil, 0o600)
	mustWrite(t, filepath.Join(unexpectedPath, "foreign"), []byte("keep"), 0o600)

	report, err := builder.Recover(context.Background())
	if err != nil {
		t.Fatalf("Recover() error = %v", err)
	}
	if report.RemovedStaging != 0 || report.PreservedStaging != 5 {
		t.Fatalf("Recover() report = %#v", report)
	}
	for _, name := range []string{foreignStage, damagedStage, damagedMarker, unexpectedStage, stagingOwnershipName(unexpectedStage)} {
		if _, err := os.Lstat(filepath.Join(stagingRoot, name)); err != nil {
			t.Fatalf("preserved entry %q error = %v", name, err)
		}
	}
}

// TestRemoveRequiresNotInUseAndIsIdempotent verifies runtime-use evidence is
// mandatory and exact owner deletion can be safely retried.
func TestRemoveRequiresNotInUseAndIsIdempotent(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	built, err := builder.Build(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if err := builder.Remove(context.Background(), input.AttemptID, RuntimeUsePrecondition{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("Remove(no proof) error = %v", err)
	}
	if err := builder.Remove(context.Background(), input.AttemptID, RuntimeUsePrecondition{NotInUse: true, EvidenceSHA256: testRemoveProof}); !errors.Is(err, ErrBusy) {
		t.Fatalf("Remove(wrong bundle proof) error = %v", err)
	}
	proof := RuntimeUsePrecondition{NotInUse: true, EvidenceSHA256: built.Bundle.ChecksumSHA256}
	if err := builder.Remove(context.Background(), input.AttemptID, proof); err != nil {
		t.Fatalf("Remove() error = %v", err)
	}
	if _, err := builder.Get(context.Background(), input.AttemptID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(after Remove) error = %v", err)
	}
	if err := builder.Remove(context.Background(), input.AttemptID, proof); err != nil {
		t.Fatalf("replay Remove() error = %v", err)
	}
}

// TestRemoveDurabilityFailureLeavesRecoverableStaging verifies a withdrawal
// fsync failure never re-exposes or recursively deletes an unproven path.
func TestRemoveDurabilityFailureLeavesRecoverableStaging(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	built, err := builder.Build(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("withdraw sync")
	fail := true
	builder.files.syncDirectory = func(directory *os.File) error {
		if fail && directory == builder.publishedDir {
			fail = false
			return injected
		}
		return directory.Sync()
	}
	proof := RuntimeUsePrecondition{NotInUse: true, EvidenceSHA256: built.Bundle.ChecksumSHA256}
	if err := builder.Remove(context.Background(), input.AttemptID, proof); !errors.Is(err, ErrDurability) {
		t.Fatalf("Remove() error = %v", err)
	}
	if _, err := builder.Get(context.Background(), input.AttemptID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("withdrawn Get() error = %v", err)
	}
	report, err := builder.Recover(context.Background())
	if err != nil || report.RemovedStaging != 1 {
		t.Fatalf("Recover() = %#v, %v", report, err)
	}
}

// TestClosedAndCanceledOperationsFailWithoutMutation verifies lifecycle and
// context boundaries are checked before publication or lookup.
func TestClosedAndCanceledOperationsFailWithoutMutation(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := builder.Build(canceled, input); !errors.Is(err, context.Canceled) {
		t.Fatalf("Build(canceled) error = %v", err)
	}
	if err := builder.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := builder.Get(context.Background(), input.AttemptID); !errors.Is(err, ErrClosed) {
		t.Fatalf("Get(closed) error = %v", err)
	}
}

// newTestBuilderAndInput creates private bundle and managed-rootfs roots plus
// one complete deterministic input without requiring mount privileges.
func newTestBuilderAndInput(t *testing.T) (*Builder, Input) {
	t.Helper()
	base := t.TempDir()
	bundleRoot := filepath.Join(base, "bundles")
	mountRoot := filepath.Join(base, "mounts")
	rootfs := filepath.Join(mountRoot, "snapshot", "merged")
	mustMkdir(t, bundleRoot, 0o700)
	mustMkdir(t, mountRoot, 0o700)
	mustMkdir(t, filepath.Dir(rootfs), 0o700)
	mustMkdir(t, rootfs, 0o700)
	builder, err := NewBuilder(bundleRoot)
	if err != nil {
		t.Fatalf("NewBuilder() error = %v", err)
	}
	t.Cleanup(func() { _ = builder.Close() })
	cpumilli := int64(100)
	memory := int64(64 << 20)
	input := Input{
		AttemptID:   domain.AttemptID("attempt/opaque-not-a-path"),
		ImageDigest: testImageDigest, ChainID: testChainID,
		RootFS:     RootFSIdentity{SnapshotKey: "snapshot-key", ManagedRoot: mountRoot, Path: rootfs, EvidenceSHA256: testEvidence},
		Image:      ImageDefaults{Entrypoint: []string{"/bin/image"}, Cmd: []string{"ignored"}, Environment: []string{"PATH=/usr/bin", "IMAGE=default"}, WorkingDirectory: "/image", User: "0:0"},
		Process:    domain.ProcessSpec{Argv: []string{"/bin/container", "argument"}, Environment: []domain.EnvVar{{Name: "IMAGE", Value: "override"}}, WorkingDirectory: "/work"},
		Limits:     domain.ResolvedResourceLimits{CPULimitMilli: &cpumilli, MemoryLimitBytes: &memory, PidsLimit: 64},
		Namespaces: NamespaceInputs{SandboxUTS: "uts-id", SandboxIPC: "ipc-id", SandboxNetwork: "network-id", AttemptPID: "pidns-id", AttemptMount: "mountns-id"},
		CgroupID:   "attempt-cgroup-id",
	}
	return builder, input
}

// prepareOwnedBuildCrashState realizes one durable on-disk build phase and
// closes descriptors without normal cleanup to emulate process termination.
// It reports whether the staging directory has already become published.
func prepareOwnedBuildCrashState(t *testing.T, builder *Builder, input Input, crashPoint string) bool {
	t.Helper()
	key := attemptKey(input.AttemptID)
	if crashPoint == "marker" {
		staging, err := builder.createStagingOwnershipLocked("build", key)
		if err != nil {
			t.Fatal(err)
		}
		if err := closeOwnedStaging(staging); err != nil {
			t.Fatal(err)
		}
		return false
	}
	staging, err := builder.createStagingLocked("build", key)
	if err != nil {
		t.Fatal(err)
	}
	if crashPoint == "mkdir" {
		if err := closeOwnedStaging(staging); err != nil {
			t.Fatal(err)
		}
		return false
	}
	if crashPoint == "partial-write" {
		mustWrite(t, filepath.Join(builder.root, stagingDirectoryName, staging.name, bundleFileName), []byte(`{"schema_version":1`), 0o600)
		if err := closeOwnedStaging(staging); err != nil {
			t.Fatal(err)
		}
		return false
	}
	expected, err := bundleFromInput(input)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	payload = append(payload, '\n')
	bundlePath := filepath.Join(builder.root, stagingDirectoryName, staging.name, bundleFileName)
	mustWrite(t, bundlePath, payload, 0o600)
	bundleFile, err := os.Open(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := bundleFile.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := bundleFile.Close(); err != nil {
		t.Fatal(err)
	}
	if crashPoint == "file-fsync" {
		if err := closeOwnedStaging(staging); err != nil {
			t.Fatal(err)
		}
		return false
	}
	if err := staging.directory.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := renameNoReplace(int(builder.stagingDir.Fd()), staging.name, int(builder.publishedDir.Fd()), key); err != nil {
		t.Fatal(err)
	}
	if crashPoint == "rename-fsync" {
		if err := builder.confirmPublicationLocked(); err != nil {
			t.Fatal(err)
		}
	} else if crashPoint != "rename" {
		t.Fatalf("unknown build crash point %q", crashPoint)
	}
	if err := closeOwnedStaging(staging); err != nil {
		t.Fatal(err)
	}
	return true
}

// prepareOwnedRemoveCrashState realizes one durable on-disk withdrawal phase
// and closes descriptors without deleting the owner marker. It reports whether
// the original publication remains visible at the simulated crash point.
func prepareOwnedRemoveCrashState(t *testing.T, builder *Builder, input Input, crashPoint string) bool {
	t.Helper()
	key := attemptKey(input.AttemptID)
	ownedDirectory, err := openDirectoryBeneath(int(builder.publishedDir.Fd()), key)
	if err != nil {
		t.Fatal(err)
	}
	ownedIdentity, err := validatePrivateDirectory(ownedDirectory)
	if err != nil {
		t.Fatal(err)
	}
	staging, err := builder.createStagingOwnershipLocked("remove", key)
	if err != nil {
		t.Fatal(err)
	}
	if crashPoint == "marker" {
		if err := ownedDirectory.Close(); err != nil {
			t.Fatal(err)
		}
		if err := closeOwnedStaging(staging); err != nil {
			t.Fatal(err)
		}
		return true
	}
	if err := renameNoReplace(int(builder.publishedDir.Fd()), key, int(builder.stagingDir.Fd()), staging.name); err != nil {
		t.Fatal(err)
	}
	staging.directory = ownedDirectory
	staging.directoryIdentity = ownedIdentity
	if crashPoint == "rename" {
		if err := closeOwnedStaging(staging); err != nil {
			t.Fatal(err)
		}
		return false
	}
	if err := unix.Unlinkat(int(ownedDirectory.Fd()), bundleFileName, 0); err != nil {
		t.Fatal(err)
	}
	if crashPoint == "bundle-unlink" {
		if err := closeOwnedStaging(staging); err != nil {
			t.Fatal(err)
		}
		return false
	}
	if crashPoint != "directory-unlink" {
		t.Fatalf("unknown remove crash point %q", crashPoint)
	}
	if err := ownedDirectory.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := ownedDirectory.Close(); err != nil {
		t.Fatal(err)
	}
	staging.directory = nil
	if err := unix.Unlinkat(int(builder.stagingDir.Fd()), staging.name, unix.AT_REMOVEDIR); err != nil {
		t.Fatal(err)
	}
	if err := closeOwnedStaging(staging); err != nil {
		t.Fatal(err)
	}
	return false
}

// mustMkdir creates one test directory with the requested exact permission.
func mustMkdir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Mkdir(path, mode); err != nil {
		t.Fatalf("Mkdir(%q) error = %v", path, err)
	}
}

// mustJSON encodes a test value to deterministic JSON text.
func mustJSON(t *testing.T, value any) string {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

// mustRead reads one test file or fails immediately.
func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// mustWrite replaces one test file with explicit permissions for tamper cases.
func mustWrite(t *testing.T, path string, payload []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, payload, mode); err != nil {
		t.Fatal(err)
	}
}

// assertMode requires one path to carry the exact expected permission bits.
func assertMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != mode {
		t.Fatalf("mode(%q) = %04o, want %04o", path, info.Mode().Perm(), mode)
	}
}

// assertDirectoryEmpty requires a fault path to leave no partial owned entries.
func assertDirectoryEmpty(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("directory %q contains partial entries: %#v", path, entries)
	}
}

// TestStagingNameParserRejectsAmbiguity verifies only exact lowercase
// build/remove names can authorize recovery cleanup.
func TestStagingNameParserRejectsAmbiguity(t *testing.T) {
	key := strings.Repeat("a", 64)
	nonce := strings.Repeat("b", 32)
	valid := []string{"build-" + key + "-" + nonce + ".tmp", "remove-" + key + "-" + nonce + ".tmp"}
	for _, name := range valid {
		if parsed, ok := stagingAttemptKey(name); !ok || parsed != key {
			t.Fatalf("stagingAttemptKey(%q) = %q, %v", name, parsed, ok)
		}
	}
	invalid := []string{"other-" + key + "-" + nonce + ".tmp", "build-../x-" + nonce + ".tmp", "build-" + strings.ToUpper(key) + "-" + nonce + ".tmp", "build-" + key + "-short.tmp"}
	for _, name := range invalid {
		if _, ok := stagingAttemptKey(name); ok {
			t.Fatalf("stagingAttemptKey(%q) accepted invalid name", name)
		}
	}
	for _, name := range valid {
		marker := stagingOwnershipName(name)
		kind, parsedKey, parsedNonce, ok := parseStagingName(marker, stagingOwnershipSuffix)
		if !ok || parsedKey != key || parsedNonce != nonce || kind+"-"+parsedKey+"-"+parsedNonce+stagingDirectorySuffix != name {
			t.Fatalf("parseStagingName(%q) = %q, %q, %q, %v", marker, kind, parsedKey, parsedNonce, ok)
		}
	}
}

// TestValidateRejectsUnknownSchemaAndUnsafeFields verifies the pure bundle
// validator rejects schema drift and path-like opaque identities.
func TestValidateRejectsUnknownSchemaAndUnsafeFields(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	result, err := builder.Build(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	tests := []func(*Bundle){
		func(candidate *Bundle) { candidate.SchemaVersion++ },
		func(candidate *Bundle) { candidate.Namespaces.AttemptPID = "../pid" },
		func(candidate *Bundle) { candidate.RootFS.Path = "/outside" },
		func(candidate *Bundle) {
			candidate.Process.Environment = append(candidate.Process.Environment, candidate.Process.Environment[0])
		},
	}
	for index, mutate := range tests {
		candidate := cloneBundle(result.Bundle)
		mutate(&candidate)
		checksum, checksumErr := bundleChecksum(candidate)
		if checksumErr != nil {
			t.Fatal(checksumErr)
		}
		candidate.ChecksumSHA256 = checksum
		if err := Validate(candidate); err == nil {
			t.Fatalf("Validate() accepted unsafe case %d", index)
		}
	}
}

// TestRenameNoReplaceUsesKernelEEXIST verifies the production publication
// primitive does not replace an existing destination entry.
func TestRenameNoReplaceUsesKernelEEXIST(t *testing.T) {
	root := t.TempDir()
	oldDir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer oldDir.Close()
	if err := os.WriteFile(filepath.Join(root, "old"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "new"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := renameNoReplace(int(oldDir.Fd()), "old", int(oldDir.Fd()), "new"); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("renameNoReplace() error = %v", err)
	}
}
