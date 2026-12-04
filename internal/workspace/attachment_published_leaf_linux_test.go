//go:build linux

package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/provider"
)

// TestAttachmentPinTargetsPublishedDentry rejects mounting on the anonymous
// temporary descriptor; only the published directory entry may receive the pin.
// It uses ordinary files and the injected mount backend, never a real mount.
func TestAttachmentPinTargetsPublishedDentry(t *testing.T) {
	f := newAttachmentFixture(t)
	var published *os.File
	moves := 0
	move := f.store.ops.move
	f.store.ops.move = func(tree, target *os.File) error {
		moves++
		published = target
		held, err := target.Stat()
		if err != nil {
			return err
		}
		named, err := os.Stat(filepath.Join(f.pinRoot, f.pin.Intent.PinKey))
		if err != nil {
			return err
		}
		if !os.SameFile(held, named) || fixtureStat(target).Nlink != 1 {
			return errors.New("mount target is not the published linked dentry")
		}
		return move(tree, target)
	}
	receipt, err := f.store.EnsurePin(context.Background(), f.pin)
	if err != nil || receipt.EvidenceSHA256 == "" || moves != 1 || published == nil {
		t.Fatalf("published pin target: moves=%d receipt=%+v error=%v", moves, receipt, err)
	}
	requireWorkspaceClosedFile(t, published)
}

// TestAttachmentPinRejectsPublishedLeafReplacement checks every journaled
// identity field and missing/symlink/error paths after link publication. No
// replacement is mounted and no successful receipt escapes these failures.
func TestAttachmentPinRejectsPublishedLeafReplacement(t *testing.T) {
	for _, scenario := range []string{"missing", "symlink", "identity-error", "uuid", "inode", "generation", "device", "mount-id", "unique-mount-id", "mode", "uid", "gid", "magic"} {
		t.Run(scenario, func(t *testing.T) {
			f := newAttachmentFixture(t)
			linked := false
			link := f.store.ops.link
			f.store.ops.link = func(file, root *os.File, name string) error {
				if err := link(file, root, name); err != nil {
					return err
				}
				if name != f.pin.Intent.PinKey {
					return nil
				}
				linked = true
				path := filepath.Join(f.pinRoot, name)
				switch scenario {
				case "missing", "symlink":
					if err := os.Remove(path); err != nil {
						return err
					}
					if scenario == "symlink" {
						return os.Symlink(f.sourcePath, path)
					}
				default:
					identity := f.named[name]
					switch scenario {
					case "uuid":
						identity.UUID = "22222222222222222222222222222222"
					case "inode":
						identity.Inode++
					case "generation":
						identity.Generation++
					case "device":
						identity.Device++
					case "mount-id":
						identity.MountID++
					case "unique-mount-id":
						identity.UniqueMountID++
					case "mode":
						identity.Mode = unix.S_IFREG | 0o644
					case "uid":
						identity.UID++
					case "gid":
						identity.GID++
					case "magic":
						identity.Magic++
					}
					f.named[name] = identity
				}
				return nil
			}
			identity := f.store.ops.identity
			f.store.ops.identity = func(file *os.File) (attachmentIdentity, error) {
				if scenario == "identity-error" && linked && file.Name() == f.pin.Intent.PinKey {
					return attachmentIdentity{}, errors.New("published identity unavailable")
				}
				return identity(file)
			}
			moves := 0
			f.store.ops.move = func(*os.File, *os.File) error {
				moves++
				return nil
			}
			receipt, err := f.store.EnsurePin(context.Background(), f.pin)
			if err == nil || receipt.EvidenceSHA256 != "" || !linked || moves != 0 {
				t.Fatalf("replacement accepted: linked=%t moves=%d receipt=%+v error=%v", linked, moves, receipt, err)
			}
			if scenario == "symlink" {
				target, err := os.Readlink(filepath.Join(f.pinRoot, f.pin.Intent.PinKey))
				if err != nil || target != f.sourcePath {
					t.Fatalf("foreign symlink changed after rejection: %q %v", target, err)
				}
			}
		})
	}
}

// TestAttachmentPublishedLeafCloseFailureRevokesSuccess keeps a completed
// realization recoverable after a failed final close without returning success
// or allowing the tainted backend to forget that failure in the same process.
func TestAttachmentPublishedLeafCloseFailureRevokesSuccess(t *testing.T) {
	f := newAttachmentFixture(t)
	var published *os.File
	closeErr := errors.New("published descriptor close failed")
	closeFile := f.ops.close
	f.ops.close = func(file *os.File) error {
		err := closeFile(file)
		if file == published {
			return errors.Join(err, closeErr)
		}
		return err
	}
	f.reopen()
	move := f.store.ops.move
	f.store.ops.move = func(tree, target *os.File) error {
		published = target
		return move(tree, target)
	}
	receipt, err := f.store.EnsurePin(context.Background(), f.pin)
	if !errors.Is(err, closeErr) || receipt.EvidenceSHA256 != "" || !f.store.tainted || published == nil {
		t.Fatalf("close error escaped the result boundary: receipt=%+v tainted=%t error=%v", receipt, f.store.tainted, err)
	}
	if _, err := f.store.InspectPin(context.Background(), f.pin); err == nil {
		t.Fatal("tainted backend accepted a fresh observation")
	}
	f.reopen()
	observed, err := f.store.InspectPin(context.Background(), f.pin)
	if err != nil || observed.Presence != provider.PresencePresent || observed.Receipt == nil {
		t.Fatalf("reopened backend lost the exact retained pin: %+v %v", observed, err)
	}
}
