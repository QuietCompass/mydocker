package logstore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

var errCompletionFault = errors.New("injected completion boundary failure")

// completionFaultPrimitives injects one descriptor boundary and records the observable durability order.
type completionFaultPrimitives struct {
	FilePrimitives
	fail             string
	events           []string
	onSync           func()
	onDirectoryClose func()
	readOnly         bool
}

// OpenFile enforces read-only access and wraps the actual temporary log descriptor.
func (files *completionFaultPrimitives) OpenFile(path string, flags int, mode os.FileMode) (File, error) {
	files.events = append(files.events, "open")
	files.readOnly = flags == os.O_RDONLY
	if files.fail == "open" {
		return nil, errCompletionFault
	}
	file, err := files.FilePrimitives.OpenFile(path, flags, mode)
	if err != nil {
		return nil, err
	}
	return &completionFaultFile{File: file, files: files}, nil
}

// OpenDirectory wraps only the captured log parent and can fail before any parent synchronization.
func (files *completionFaultPrimitives) OpenDirectory(path string) (Directory, error) {
	files.events = append(files.events, "directory-open")
	if files.fail == "directory-open" {
		return nil, errCompletionFault
	}
	directory, err := files.FilePrimitives.OpenDirectory(path)
	if err != nil {
		return nil, err
	}
	return &completionFaultDirectory{Directory: directory, files: files}, nil
}

// completionFaultFile supplies deterministic faults without retaining a second process or privileged resource.
type completionFaultFile struct {
	File
	files   *completionFaultPrimitives
	fdCalls int
}

// Stat can reject the exact file identity before it contributes any completion evidence.
func (file *completionFaultFile) Stat() (os.FileInfo, error) {
	if file.files.fail == "stat" {
		return nil, errCompletionFault
	}
	return file.File.Stat()
}

// ReadAt records scan activity and can stop a complete-byte proof before synchronization.
func (file *completionFaultFile) ReadAt(payload []byte, offset int64) (int, error) {
	file.files.events = append(file.files.events, "read")
	if file.files.fail == "read" {
		return 0, errCompletionFault
	}
	return file.File.ReadAt(payload, offset)
}

// Sync can fail or mutate the surrounding fixture at the exact fresh-durability boundary.
func (file *completionFaultFile) Sync() error {
	file.files.events = append(file.files.events, "file-sync")
	if file.files.onSync != nil {
		file.files.onSync()
	}
	if file.files.fail == "file-sync" {
		return errCompletionFault
	}
	return file.File.Sync()
}

// Fd permits deterministic lock and unlock errors while Close still releases the real descriptor.
func (file *completionFaultFile) Fd() uintptr {
	file.fdCalls++
	if file.files.fail == "lock" || (file.files.fail == "unlock" && file.fdCalls > 1) {
		return ^uintptr(0)
	}
	return file.File.Fd()
}

// Close always releases the real descriptor while exposing a late failure that must erase any proof.
func (file *completionFaultFile) Close() error {
	file.files.events = append(file.files.events, "file-close")
	err := file.File.Close()
	if file.files.fail == "file-close" {
		return errors.Join(err, errCompletionFault)
	}
	return err
}

// completionFaultDirectory isolates parent durability and identity faults from file synchronization.
type completionFaultDirectory struct {
	Directory
	files *completionFaultPrimitives
}

// Stat can reject the directory opened for the captured-parent durability proof.
func (directory *completionFaultDirectory) Stat() (os.FileInfo, error) {
	if directory.files.fail == "directory-stat" {
		return nil, errCompletionFault
	}
	return directory.Directory.Stat()
}

// Sync records and optionally fails the parent name durability boundary.
func (directory *completionFaultDirectory) Sync() error {
	directory.files.events = append(directory.files.events, "directory-sync")
	if directory.files.fail == "directory-sync" {
		return errCompletionFault
	}
	return directory.Directory.Sync()
}

// Close releases the parent handle and can inject cancellation or a late durability failure.
func (directory *completionFaultDirectory) Close() error {
	directory.files.events = append(directory.files.events, "directory-close")
	err := directory.Directory.Close()
	if directory.files.onDirectoryClose != nil {
		directory.files.onDirectoryClose()
	}
	if directory.files.fail == "directory-close" {
		return errors.Join(err, errCompletionFault)
	}
	return err
}

// newSealedCompletionFixture creates only a private temporary log and closes its successful writer.
func newSealedCompletionFixture(t *testing.T) (string, SealRequest, *Reader) {
	t.Helper()
	path := newLogPath(t)
	request := testSealRequest(t)
	store := openTestStore(t, path, request.Identity)
	if _, err := store.Append(StreamStdout, []byte("durable output")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Seal(request); err != nil {
		t.Fatal(err)
	}
	closeTestStore(t, store)
	reader, err := OpenReader(path, request.Identity)
	if err != nil {
		t.Fatal(err)
	}
	return path, request, reader
}

// TestCompletionEveryDescriptorFailureErasesProof verifies all read, lock, sync and close failures prevent a success-shaped result.
func TestCompletionEveryDescriptorFailureErasesProof(t *testing.T) {
	for _, stage := range []string{"open", "stat", "lock", "read", "file-sync", "directory-open", "directory-stat", "directory-sync", "directory-close", "unlock", "file-close"} {
		t.Run(stage, func(t *testing.T) {
			path, request, reader := newSealedCompletionFixture(t)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			files := &completionFaultPrimitives{FilePrimitives: osFilePrimitives{}, fail: stage}
			reader.files = files
			proof, err := reader.Completion(context.Background(), request)
			if err == nil || proof != nil {
				t.Fatalf("%s = %v, %v", stage, proof, err)
			}
			if !files.readOnly {
				t.Fatal("completion opened a writable descriptor")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("completion changed bytes", err)
			}
			reader.files = osFilePrimitives{}
			if proof, err := reader.Completion(context.Background(), request); err != nil || proof == nil {
				t.Fatalf("failure leaked a lock/descriptor: %v", err)
			}
		})
	}
}

// TestCompletionHoldsReadLockThroughSync verifies another cooperative writer cannot change the proof during fresh synchronization.
func TestCompletionHoldsReadLockThroughSync(t *testing.T) {
	path, request, reader := newSealedCompletionFixture(t)
	files := &completionFaultPrimitives{FilePrimitives: osFilePrimitives{}}
	files.onSync = func() {
		file, err := osFilePrimitives{}.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if err := acquireCommitLock(file, unix.F_WRLCK, false); !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EACCES) {
			t.Fatalf("completion released its read lock early: %v", err)
		}
	}
	reader.files = files
	if proof, err := reader.Completion(context.Background(), request); err != nil || proof == nil {
		t.Fatalf("completion = %v, %v", proof, err)
	}
	joined := strings.Join(files.events, ",")
	if !strings.Contains(joined, "file-sync,directory-open,directory-sync,directory-close,file-close") {
		t.Fatalf("durability order = %s", joined)
	}
}

// TestCompletionRejectsLateIdentityAndSizeChanges verifies synchronization of an old FD cannot authenticate a replacement pathname or suffix.
func TestCompletionRejectsLateIdentityAndSizeChanges(t *testing.T) {
	for _, kind := range []string{"replace log", "replace parent", "append suffix", "late cancellation"} {
		t.Run(kind, func(t *testing.T) {
			path, request, reader := newSealedCompletionFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			files := &completionFaultPrimitives{FilePrimitives: osFilePrimitives{}}
			if kind == "late cancellation" {
				files.onDirectoryClose = cancel
			} else {
				files.onSync = func() {
					switch kind {
					case "append suffix":
						appendRaw(t, path, []byte{9})
					case "replace log":
						payload, err := os.ReadFile(path)
						if err != nil {
							t.Fatal(err)
						}
						if err := os.Rename(path, path+".old"); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(path, payload, 0o600); err != nil {
							t.Fatal(err)
						}
					case "replace parent":
						parent := filepath.Dir(path)
						moved := parent + "-moved"
						if err := os.Rename(parent, moved); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = os.RemoveAll(moved) })
						if err := os.Mkdir(parent, 0o700); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			reader.files = files
			if proof, err := reader.Completion(ctx, request); err == nil || proof != nil {
				t.Fatalf("%s = %v, %v", kind, proof, err)
			}
		})
	}
}

// TestCompletionCancellationAndUnsealedDoNotSync verifies absent footers never invent a durability operation or completion promise.
func TestCompletionCancellationAndUnsealedDoNotSync(t *testing.T) {
	path := newLogPath(t)
	request := testSealRequest(t)
	store := openTestStore(t, path, request.Identity)
	closeTestStore(t, store)
	reader, err := OpenReader(path, request.Identity)
	if err != nil {
		t.Fatal(err)
	}
	files := &completionFaultPrimitives{FilePrimitives: osFilePrimitives{}}
	reader.files = files
	if proof, err := reader.Completion(context.Background(), request); err != nil || proof != nil {
		t.Fatalf("unsealed = %v, %v", proof, err)
	}
	if strings.Contains(strings.Join(files.events, ","), "sync") {
		t.Fatalf("unsealed synchronized: %v", files.events)
	}
	files.events = nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if proof, err := reader.Completion(ctx, request); !errors.Is(err, context.Canceled) || proof != nil {
		t.Fatalf("canceled = %v, %v", proof, err)
	}
	if len(files.events) != 0 {
		t.Fatal("canceled request accessed log")
	}
}
