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

// TestBundleTemporaryCloseFailureCannotPublishOrReplay injects a late error
// after closing each actual temporary FD. Neither a new Build nor a reused
// publication may return a usable bundle when reference closure is unconfirmed.
func TestBundleTemporaryCloseFailureCannotPublishOrReplay(t *testing.T) {
	for _, role := range []string{"managed-root", "rootfs-target", "published-directory", "bundle-file"} {
		t.Run(role, func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			published := role == "published-directory" || role == "bundle-file"
			if published {
				if _, err := builder.Build(context.Background(), input); err != nil {
					t.Fatal(err)
				}
			}
			want := strings.TrimPrefix(input.RootFS.ManagedRoot, "/")
			switch role {
			case "rootfs-target":
				want, _ = filepath.Rel(input.RootFS.ManagedRoot, input.RootFS.Path)
			case "published-directory":
				want = attemptKey(input.AttemptID)
			case "bundle-file":
				want = bundleFileName
			}
			failure := errors.New("injected late close")
			calls := 0
			builder.files.closeRead = func(file *os.File) error {
				err := file.Close()
				if file.Name() == want {
					calls++
					return errors.Join(err, failure)
				}
				return err
			}
			beforeFDs := openBuilderFDs(t, filepath.Dir(builder.root))
			result, err := builder.Build(context.Background(), input)
			if !errors.Is(err, ErrReferenceClosure) || !errors.Is(err, failure) || !reflect.DeepEqual(result, BuildResult{}) || calls != 1 {
				t.Fatalf("late close produced successful bundle: result=%+v calls=%d err=%v", result, calls, err)
			}
			if after := openBuilderFDs(t, filepath.Dir(builder.root)); after != beforeFDs {
				t.Fatalf("temporary references leaked: before=%d after=%d", beforeFDs, after)
			}
			builder.files.closeRead = (*os.File).Close
			stored, err := builder.Get(context.Background(), input.AttemptID)
			if published {
				if err != nil || stored.Owner.AttemptID != input.AttemptID {
					t.Fatal("failed replay rewrote publication", err)
				}
			} else if !errors.Is(err, ErrNotFound) {
				t.Fatal("failed rootfs check published a bundle", err)
			}
		})
	}
}

// TestBundleReaderPreservesPrimaryAndCloseErrors combines a real invalid file
// mode with a late Close failure; callers receive both errors and no decoded data.
func TestBundleReaderPreservesPrimaryAndCloseErrors(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	if _, err := builder.Build(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(builder.root, publishedDirectoryName, attemptKey(input.AttemptID), bundleFileName)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("injected file close")
	fileCloses, directoryCloses := 0, 0
	builder.files.closeRead = func(file *os.File) error {
		err := file.Close()
		if file.Name() == bundleFileName {
			fileCloses++
			return errors.Join(err, failure)
		}
		directoryCloses++
		return err
	}
	result, err := builder.Get(context.Background(), input.AttemptID)
	if !errors.Is(err, ErrCorrupt) || !errors.Is(err, ErrReferenceClosure) || !errors.Is(err, failure) || !reflect.DeepEqual(result, Bundle{}) || fileCloses != 1 || directoryCloses != 1 {
		t.Fatalf("read/close errors lost: file=%d directory=%d err=%v", fileCloses, directoryCloses, err)
	}
}
