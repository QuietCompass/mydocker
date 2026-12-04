//go:build linux

package bundle

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestOpenBuilderPreservesExistingLayout verifies public startup retains the
// original published bundle and unknown staging bytes without publication effects.
func TestOpenBuilderPreservesExistingLayout(t *testing.T) {
	original, input := newTestBuilderAndInput(t)
	result, err := original.Build(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	root := original.root
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, stagingDirectoryName, "unknown.partial"), []byte("keep original staging"), 0600); err != nil {
		t.Fatal(err)
	}
	before := recoveryTree(t, root)
	builder, err := OpenBuilder(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = builder.Close() })
	if got := openBuilderFDs(t, root); got != 3 {
		t.Fatalf("retained descriptors = %d, want 3", got)
	}
	got, err := builder.Get(context.Background(), input.AttemptID)
	if err != nil || !bundlesEqual(got, result.Bundle) {
		t.Fatalf("read original bundle: %+v, %v", got, err)
	}
	if err := builder.Close(); err != nil {
		t.Fatal(err)
	}
	if err := builder.Close(); err != nil {
		t.Fatal(err)
	}
	if got := openBuilderFDs(t, root); got != 0 {
		t.Fatalf("closed descriptors = %d, want 0", got)
	}
	if !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatal("open, Get or Close changed the original tree")
	}
}

// TestOpenBuilderNeverUsesPublicationOperations rejects every injected write,
// synchronization, rename and entropy call while opening a complete existing layout.
func TestOpenBuilderNeverUsesPublicationOperations(t *testing.T) {
	original, _ := newTestBuilderAndInput(t)
	root := original.root
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	before := recoveryTree(t, root)
	files, calls := openBuilderForbiddenEffects()
	builder, err := openBuilder(root, files, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = builder.Close() })
	if err := builder.Close(); err != nil {
		t.Fatal(err)
	}
	if *calls != 0 || !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatalf("existing-only open invoked %d effects or changed original bytes/inodes", *calls)
	}
	if got := openBuilderFDs(t, root); got != 0 {
		t.Fatalf("closed descriptors = %d, want 0", got)
	}
}

// TestOpenBuilderRejectsIncompleteLayout proves each missing, linked,
// non-directory or non-private fixed path is rejected without repair or FD leaks.
func TestOpenBuilderRejectsIncompleteLayout(t *testing.T) {
	for _, relative := range []string{".", publishedDirectoryName, stagingDirectoryName} {
		for _, kind := range []string{"missing", "symlink", "regular", "mode"} {
			t.Run(relative+"/"+kind, func(t *testing.T) {
				base := t.TempDir()
				root := filepath.Join(base, "bundles")
				for _, name := range []string{".", publishedDirectoryName, stagingDirectoryName} {
					mustMkdir(t, filepath.Join(root, name), 0700)
				}
				path := filepath.Join(root, relative)
				if kind == "mode" {
					if err := os.Chmod(path, 0755); err != nil {
						t.Fatal(err)
					}
				} else {
					original := path + ".original"
					if err := os.Rename(path, original); err != nil {
						t.Fatal(err)
					}
					switch kind {
					case "symlink":
						if err := os.Symlink(original, path); err != nil {
							t.Fatal(err)
						}
					case "regular":
						if err := os.WriteFile(path, []byte("foreign control object"), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				before := recoveryTree(t, base)
				files, calls := openBuilderForbiddenEffects()
				builder, err := openBuilder(root, files, false)
				if !errors.Is(err, ErrUnsafeRoot) || builder != nil {
					if builder != nil {
						_ = builder.Close()
					}
					t.Fatalf("accepted invalid fixed path: %v", err)
				}
				if *calls != 0 || !reflect.DeepEqual(before, recoveryTree(t, base)) {
					t.Fatalf("failed open invoked %d effects or repaired storage", *calls)
				}
				if got := openBuilderFDs(t, base); got != 0 {
					t.Fatalf("failed open leaked %d descriptors", got)
				}
			})
		}
	}
}

// TestOpenBuilderRejectsInvalidArguments refuses malformed paths and ancestor
// symlinks without calling any publication boundary or retaining an owned FD.
func TestOpenBuilderRejectsInvalidArguments(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "bundles")
	mustMkdir(t, root, 0700)
	link := filepath.Join(base, "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	files, calls := openBuilderForbiddenEffects()
	for _, path := range []string{"", "/", "relative", root + "/.", filepath.Join(link, "child")} {
		builder, err := openBuilder(path, files, false)
		if !errors.Is(err, ErrUnsafeRoot) || builder != nil {
			if builder != nil {
				_ = builder.Close()
			}
			t.Fatalf("path %q: builder=%v err=%v", path, builder, err)
		}
	}
	if builder, err := openBuilder(root, fileOperations{}, false); err == nil || builder != nil {
		t.Fatalf("incomplete boundary: builder=%v err=%v", builder, err)
	}
	if *calls != 0 || openBuilderFDs(t, base) != 0 {
		t.Fatal("invalid arguments invoked effects or leaked descriptors")
	}
}

// TestNewBuilderStillInitializesAndSynchronizes preserves the legacy constructor's
// creation and existing-child synchronization behavior after factoring out Open.
func TestNewBuilderStillInitializesAndSynchronizes(t *testing.T) {
	root := filepath.Join(t.TempDir(), "bundles")
	mustMkdir(t, root, 0700)
	for pass := 0; pass < 2; pass++ {
		files := defaultFileOperations()
		calls := 0
		files.syncDirectory = func(directory *os.File) error {
			calls++
			return directory.Sync()
		}
		builder, err := newBuilder(root, files)
		if err != nil {
			t.Fatal(err)
		}
		if err := builder.Close(); err != nil {
			t.Fatal(err)
		}
		if calls != 2 {
			t.Fatalf("initialization pass %d: sync calls = %d, want 2", pass, calls)
		}
	}
}

// openBuilderForbiddenEffects gives startup tests complete valid operations
// that count and fail publication, including silent syncs; temporary readers
// still close their actual descriptors without treating closure as publication.
func openBuilderForbiddenEffects() (fileOperations, *int) {
	calls := 0
	deny := func() error {
		calls++
		return errors.New("existing-only open invoked a publication effect")
	}
	return fileOperations{
		syncFile:        func(*os.File) error { return deny() },
		syncDirectory:   func(*os.File) error { return deny() },
		renameNoReplace: func(int, string, int, string) error { return deny() },
		randomBytes:     func([]byte) error { return deny() },
		writeAll:        func(*os.File, []byte) error { return deny() },
		closeRead:       (*os.File).Close,
	}, &calls
}

// openBuilderFDs counts only the fixture's descriptors through read-only procfs
// so constructor error cleanup can be checked without counting Go runtime FDs.
func openBuilderFDs(t *testing.T, root string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		path, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if path == root || strings.HasPrefix(path, root+string(filepath.Separator)) {
			count++
		}
	}
	return count
}
