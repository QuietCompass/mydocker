//go:build linux

package bundle

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestDiscoverPreservesEveryOwnedCrashWindow verifies the real read path leaves
// all build/remove crash states and publications byte-for-byte unchanged.
func TestDiscoverPreservesEveryOwnedCrashWindow(t *testing.T) {
	for _, kind := range []string{"build", "remove"} {
		points := []string{"marker", "mkdir", "partial-write", "file-fsync", "rename", "rename-fsync"}
		if kind == "remove" {
			points = []string{"marker", "rename", "bundle-unlink", "directory-unlink"}
		}
		for _, point := range points {
			t.Run(kind+"/"+point, func(t *testing.T) {
				builder, input := newTestBuilderAndInput(t)
				published := false
				if kind == "build" {
					published = prepareOwnedBuildCrashState(t, builder, input, point)
				} else {
					if _, err := builder.Build(context.Background(), input); err != nil {
						t.Fatal(err)
					}
					published = prepareOwnedRemoveCrashState(t, builder, input, point)
				}
				before := recoveryTree(t, builder.root)
				denyRecoveryWrites(t, builder)
				for i := 0; i < 2; i++ {
					report, err := builder.Discover(context.Background())
					wantPublished := 0
					if published {
						wantPublished = 1
					}
					if err != nil || report.ValidatedBundles != wantPublished || report.RemovedStaging != 0 || report.PreservedStaging != 0 {
						t.Fatalf("Discover = %#v, %v", report, err)
					}
				}
				if after := recoveryTree(t, builder.root); !reflect.DeepEqual(before, after) {
					t.Fatal("read-only discovery changed the original tree")
				}
			})
		}
	}
}

// TestRecoverUnknownGraphBlocksEarlierOwnedCleanup combines valid staging with
// later foreign or corrupt proof; one unknown must preserve every original node.
func TestRecoverUnknownGraphBlocksEarlierOwnedCleanup(t *testing.T) {
	for _, damaged := range []string{"foreign-staging", "bad-marker", "bad-directory", "bad-published", "foreign-published", "wrong-remove-owner"} {
		t.Run(damaged, func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			prepareOwnedBuildCrashState(t, builder, input, "partial-write")
			if _, err := builder.Build(context.Background(), input); err != nil {
				t.Fatal(err)
			}
			stageRoot := filepath.Join(builder.root, stagingDirectoryName)
			stageName := "remove-" + attemptKey(input.AttemptID) + "-" + strings.Repeat("f", stagingNonceBytes*2) + stagingDirectorySuffix
			switch damaged {
			case "foreign-staging":
				mustWrite(t, filepath.Join(stageRoot, "zz-foreign"), []byte("retain"), 0o600)
			case "bad-marker":
				mustWrite(t, filepath.Join(stageRoot, stagingOwnershipName(stageName)), []byte("damaged"), 0o600)
			case "bad-directory":
				mustWrite(t, filepath.Join(stageRoot, stagingOwnershipName(stageName)), nil, 0o600)
				mustMkdir(t, filepath.Join(stageRoot, stageName), 0o700)
				mustWrite(t, filepath.Join(stageRoot, stageName, "foreign"), []byte("retain"), 0o600)
			case "bad-published":
				mustWrite(t, filepath.Join(builder.root, publishedDirectoryName, attemptKey(input.AttemptID), bundleFileName), []byte("corrupt"), 0o600)
			case "foreign-published":
				mustWrite(t, filepath.Join(builder.root, publishedDirectoryName, "zz-foreign"), nil, 0o600)
			case "wrong-remove-owner":
				stageName = "remove-" + strings.Repeat("f", 64) + "-" + strings.Repeat("f", stagingNonceBytes*2) + stagingDirectorySuffix
				mustWrite(t, filepath.Join(stageRoot, stagingOwnershipName(stageName)), nil, 0o600)
				mustMkdir(t, filepath.Join(stageRoot, stageName), 0o700)
				payload := mustRead(t, filepath.Join(builder.root, publishedDirectoryName, attemptKey(input.AttemptID), bundleFileName))
				mustWrite(t, filepath.Join(stageRoot, stageName, bundleFileName), payload, 0o600)
			}
			before := recoveryTree(t, builder.root)
			denyRecoveryWrites(t, builder)
			for _, call := range []func(context.Context) (RecoveryReport, error){builder.Discover, builder.Recover} {
				report, err := call(context.Background())
				if strings.Contains(damaged, "published") {
					if !errors.Is(err, ErrCorrupt) {
						t.Fatalf("published corruption = %#v, %v", report, err)
					}
				} else if err != nil || report.PreservedStaging == 0 {
					t.Fatalf("unknown staging = %#v, %v", report, err)
				}
				if report.RemovedStaging != 0 || !reflect.DeepEqual(before, recoveryTree(t, builder.root)) {
					t.Fatal("unknown graph allowed staging cleanup")
				}
			}
		})
	}
}

// TestRecoveryRejectsOriginalInventoryChange injects a same-policy replacement
// or content edit between the complete initial read and its confirmation.
func TestRecoveryRejectsOriginalInventoryChange(t *testing.T) {
	for _, operation := range []string{"discover", "recover"} {
		for _, changed := range []string{"marker", "stage", "payload", "published", "new-unknown"} {
			t.Run(operation+"/"+changed, func(t *testing.T) {
				builder, input := newTestBuilderAndInput(t)
				prepareOwnedBuildCrashState(t, builder, input, "partial-write")
				if _, err := builder.Build(context.Background(), input); err != nil {
					t.Fatal(err)
				}
				counter := &recoveryContext{Context: context.Background()}
				_, inventory, err := builder.discoverLocked(counter)
				if err != nil || len(inventory.cleanable) != 1 {
					t.Fatalf("initial inventory = %#v, %v", inventory, err)
				}
				marker := inventory.cleanable[0]
				stage := strings.TrimSuffix(marker, stagingOwnershipSuffix) + stagingDirectorySuffix
				var expected map[string]recoveryTreeEntry
				ctx := &recoveryContext{Context: context.Background(), trigger: counter.calls + 1}
				ctx.hook = func() {
					stageRoot := filepath.Join(builder.root, stagingDirectoryName)
					switch changed {
					case "marker":
						path := filepath.Join(stageRoot, marker)
						if err := os.Rename(path, filepath.Join(t.TempDir(), "original-marker")); err != nil {
							t.Fatal(err)
						}
						mustWrite(t, path, nil, 0o600)
					case "stage":
						path := filepath.Join(stageRoot, stage)
						if err := os.Rename(path, filepath.Join(t.TempDir(), "original-stage")); err != nil {
							t.Fatal(err)
						}
						mustMkdir(t, path, 0o700)
					case "payload":
						mustWrite(t, filepath.Join(stageRoot, stage, bundleFileName), []byte("different partial bytes"), 0o600)
					case "published":
						path := filepath.Join(builder.root, publishedDirectoryName, attemptKey(input.AttemptID), bundleFileName)
						payload := mustRead(t, path)
						if err := os.Rename(path, filepath.Join(t.TempDir(), "original-bundle")); err != nil {
							t.Fatal(err)
						}
						mustWrite(t, path, payload, 0o600)
					case "new-unknown":
						mustWrite(t, filepath.Join(stageRoot, "zz-foreign"), nil, 0o600)
					}
					expected = recoveryTree(t, builder.root)
				}
				denyRecoveryWrites(t, builder)
				call := builder.Discover
				if operation == "recover" {
					call = builder.Recover
				}
				report, err := call(ctx)
				if expected == nil || !errors.Is(err, ErrCorrupt) || report.RemovedStaging != 0 {
					t.Fatalf("changed graph = %#v, %v; injection ran=%v", report, err, expected != nil)
				}
				if !reflect.DeepEqual(expected, recoveryTree(t, builder.root)) {
					t.Fatal("changed proof was modified after detection")
				}
			})
		}
	}
}

// TestRecoveryCancellationHasNoCleanup verifies cancellation before entry and
// during the complete read leaves every owned crash transaction intact.
func TestRecoveryCancellationHasNoCleanup(t *testing.T) {
	for _, operation := range []string{"discover", "recover"} {
		for _, trigger := range []int{1, 2, 3} {
			t.Run(operation+string(rune('0'+trigger)), func(t *testing.T) {
				builder, input := newTestBuilderAndInput(t)
				prepareOwnedBuildCrashState(t, builder, input, "partial-write")
				before := recoveryTree(t, builder.root)
				denyRecoveryWrites(t, builder)
				base, cancel := context.WithCancel(context.Background())
				defer cancel()
				ctx := &recoveryContext{Context: base, trigger: trigger, hook: cancel}
				call := builder.Discover
				if operation == "recover" {
					call = builder.Recover
				}
				report, err := call(ctx)
				if !errors.Is(err, context.Canceled) || report.RemovedStaging != 0 || !reflect.DeepEqual(before, recoveryTree(t, builder.root)) {
					t.Fatalf("canceled read = %#v, %v", report, err)
				}
			})
		}
	}
}

// TestRecoverRechecksGraphAfterEachCleanup proves an unknown introduced by a
// durability-boundary fault prevents later cleanup and is reported even after
// the final originally known transaction has been removed.
func TestRecoverRechecksGraphAfterEachCleanup(t *testing.T) {
	for _, laterTransaction := range []bool{false, true} {
		t.Run(map[bool]string{false: "last-cleanup", true: "before-next-cleanup"}[laterTransaction], func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			prepareOwnedBuildCrashState(t, builder, input, "partial-write")
			if laterTransaction {
				prepareOwnedBuildCrashState(t, builder, input, "partial-write")
			}
			_, inventory, err := builder.discoverLocked(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			originalSync := builder.files.syncDirectory
			injected := false
			builder.files.syncDirectory = func(file *os.File) error {
				if !injected {
					injected = true
					mustWrite(t, filepath.Join(builder.root, stagingDirectoryName, "zz-foreign"), []byte("retain"), 0o600)
				}
				return originalSync(file)
			}
			report, err := builder.Recover(context.Background())
			if !injected || !errors.Is(err, ErrCorrupt) || report.RemovedStaging != 1 {
				t.Fatalf("late unknown = %#v, %v", report, err)
			}
			if laterTransaction {
				marker := inventory.cleanable[1]
				stage := strings.TrimSuffix(marker, stagingOwnershipSuffix) + stagingDirectorySuffix
				if len(mustRead(t, filepath.Join(builder.root, stagingDirectoryName, stage, bundleFileName))) == 0 {
					t.Fatal("later partial build was removed")
				}
				if _, err := os.Lstat(filepath.Join(builder.root, stagingDirectoryName, marker)); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestRecoverCleansMultipleValidatedTransactions verifies the remaining-graph
// fence accounts for the Builder's own removals instead of treating them as
// foreign changes, and a second recovery performs no further cleanup.
func TestRecoverCleansMultipleValidatedTransactions(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	for _, point := range []string{"marker", "partial-write", "file-fsync"} {
		prepareOwnedBuildCrashState(t, builder, input, point)
	}
	if _, err := builder.Build(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	report, err := builder.Recover(context.Background())
	if err != nil || report.RemovedStaging != 3 || report.ValidatedBundles != 1 || report.PreservedStaging != 0 {
		t.Fatalf("multiple cleanup = %#v, %v", report, err)
	}
	assertDirectoryEmpty(t, filepath.Join(builder.root, stagingDirectoryName))
	report, err = builder.Recover(context.Background())
	if err != nil || report.RemovedStaging != 0 || report.ValidatedBundles != 1 {
		t.Fatalf("cleanup replay = %#v, %v", report, err)
	}
}

// recoveryContext injects a deterministic read-boundary event without adding
// test hooks or mutation callbacks to the production discovery implementation.
type recoveryContext struct {
	context.Context
	calls   int
	trigger int
	hook    func()
}

// Err runs the configured one-shot event before returning normal cancellation;
// tests use the observed read count instead of filesystem timing assumptions.
func (ctx *recoveryContext) Err() error {
	ctx.calls++
	if ctx.calls == ctx.trigger && ctx.hook != nil {
		ctx.hook()
	}
	return ctx.Context.Err()
}

// denyRecoveryWrites makes any use of the existing mutation/sync boundary fail
// the test immediately; direct changes are independently caught by tree checks.
func denyRecoveryWrites(t *testing.T, builder *Builder) {
	t.Helper()
	builder.files.syncFile = func(*os.File) error { t.Fatal("unexpected file sync"); return nil }
	builder.files.syncDirectory = func(*os.File) error { t.Fatal("unexpected directory sync"); return nil }
	builder.files.renameNoReplace = func(int, string, int, string) error { t.Fatal("unexpected rename"); return nil }
	builder.files.randomBytes = func([]byte) error { t.Fatal("unexpected nonce allocation"); return nil }
	builder.files.writeAll = func(*os.File, []byte) error { t.Fatal("unexpected write"); return nil }
}

// recoveryTreeEntry retains content and inode metadata but ignores read atime.
type recoveryTreeEntry struct {
	Stat    unix.Stat_t
	Content string
}

// recoveryTree snapshots the complete temporary fixture without following
// symlinks, including directory change times to detect undone create/unlink.
func recoveryTree(t *testing.T, root string) map[string]recoveryTreeEntry {
	t.Helper()
	result := make(map[string]recoveryTreeEntry)
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		var stat unix.Stat_t
		if err := unix.Lstat(path, &stat); err != nil {
			return err
		}
		stat.Atim = unix.Timespec{}
		content := ""
		if entry.Type().IsRegular() {
			content = string(mustRead(t, path))
		}
		result[path] = recoveryTreeEntry{Stat: stat, Content: content}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return result
}
