//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
	"mydocker/internal/storagequota"
)

// ioRuntimeModel uses ordinary temp directory FDs only as ownership tokens;
// all filesystem/namespace facts are injected and are not native evidence.
type ioRuntimeModel struct {
	t             *testing.T
	path          string
	objects       map[*os.File]iobinding.ObjectIdentity
	closes        map[*os.File]int
	closeFailure  *os.File
	identityHook  func(*os.File, *iobinding.ObjectIdentity) error
	directoryHook func(*os.File, *storagequota.DirectoryObservation) error
}

// newIORuntimeModel creates a private, nonprivileged FD fixture.
func newIORuntimeModel(t *testing.T) *ioRuntimeModel {
	return &ioRuntimeModel{t: t, path: t.TempDir(), objects: map[*os.File]iobinding.ObjectIdentity{}, closes: map[*os.File]int{}}
}

// file opens one real directory FD whose injected identity is independent of
// the test machine's ext4/mount capabilities; cleanup cannot leak the token.
func (model *ioRuntimeModel) file(identity iobinding.ObjectIdentity) *os.File {
	file, err := os.Open(model.path)
	if err != nil {
		model.t.Fatal(err)
	}
	model.objects[file] = identity
	model.t.Cleanup(func() {
		if model.closes[file] == 0 {
			if err := model.close(file); err != nil {
				model.t.Error(err)
			}
		}
	})
	return file
}

// close consumes each real token once and injects an error after its close.
func (model *ioRuntimeModel) close(file *os.File) error {
	model.closes[file]++
	if model.closes[file] != 1 {
		model.t.Errorf("token closed %d times", model.closes[file])
	}
	err := file.Close()
	if file == model.closeFailure {
		err = errors.Join(err, errors.New("injected close uncertainty"))
	}
	return err
}

// ops returns independently faultable statx, ext4 and close operations.
func (model *ioRuntimeModel) ops() ioRuntimeOps {
	return ioRuntimeOps{identity: func(file *os.File) (iobinding.ObjectIdentity, error) {
		id := model.objects[file]
		if model.identityHook != nil {
			if err := model.identityHook(file, &id); err != nil {
				return id, err
			}
		}
		return id, nil
	}, directory: func(file *os.File) (storagequota.DirectoryObservation, error) {
		id := model.objects[file]
		d := storagequota.DirectoryObservation{FilesystemUUID: strings.Repeat("a", 32), Inode: id.Inode, Device: id.Device, MountID: id.MountID, UID: id.UID, GID: id.GID, Mode: id.Mode}
		if model.directoryHook != nil {
			if err := model.directoryHook(file, &d); err != nil {
				return d, err
			}
		}
		return d, nil
	}, close: model.close}
}

// ioRuntimeOriginal supplies a private root-owned directory with complete mount IDs.
func ioRuntimeOriginal() iobinding.ObjectIdentity {
	return iobinding.ObjectIdentity{Device: unix.Mkdev(8, 1), Inode: 42, MountID: 20, UniqueMountID: 200, Mode: 0o40700}
}

// TestIORuntimeOriginalSelection proves FD numbers alone confer no authority,
// multiple descriptors of one object are accepted, and all extras are consumed.
func TestIORuntimeOriginalSelection(t *testing.T) {
	for _, name := range []string{"duplicates", "none", "over-bound", "leading-zero", "duplicate-number", "open-error", "read-error", "close-error"} {
		t.Run(name, func(t *testing.T) {
			m := newIORuntimeModel(t)
			id := ioRuntimeOriginal()
			names := []string{"9", "3", "4", "0"}
			opened := []*os.File{}
			if name == "over-bound" {
				names = make([]string, ioRuntimeFDLimit+1)
			}
			if name == "leading-zero" {
				names = []string{"03"}
			}
			if name == "duplicate-number" {
				names = []string{"3", "3"}
			}
			open := func(n string) (*os.File, error) {
				if name == "open-error" {
					return nil, unix.EACCES
				}
				if n == "4" {
					return nil, unix.ENOTDIR
				}
				actual := id
				if name == "none" {
					actual.UniqueMountID++
				}
				f := m.file(actual)
				opened = append(opened, f)
				if name == "close-error" && n == "9" {
					m.closeFailure = f
				}
				return f, nil
			}
			if name == "read-error" {
				m.identityHook = func(*os.File, *iobinding.ObjectIdentity) error { return errors.New("statx failed") }
			}
			got, number, err := retainIORuntimeOriginal(names, open, m.ops(), ioOwnershipObject(id))
			if name == "duplicates" {
				if err != nil || got == nil || number != "3" {
					t.Fatal(got, number, err)
				}
				if m.closes[opened[1]] != 1 || m.closes[got] != 0 {
					t.Fatal("extra alias was not consumed")
				}
				if err := m.close(got); err != nil {
					t.Fatal(err)
				}
			} else {
				if err == nil || got != nil {
					t.Fatal("unsafe inventory accepted", got, err)
				}
				for _, f := range opened {
					if m.closes[f] != 1 {
						t.Fatal("failure leaked original token")
					}
				}
			}
		})
	}
}

// TestIORuntimeJoinKeepsSeparateMounts checks the actual same-inode/UUID/
// generation bridge, rejecting even a single-side mount or metadata drift.
func TestIORuntimeJoinKeepsSeparateMounts(t *testing.T) {
	for _, name := range []string{"valid-zero-generation", "same-mount", "wrong-inode", "wrong-owner", "uuid", "generation", "read-error", "statx-drift", "observer-disagreement"} {
		t.Run(name, func(t *testing.T) {
			m := newIORuntimeModel(t)
			id := ioRuntimeOriginal()
			aliasID := id
			aliasID.MountID = 30
			aliasID.UniqueMountID = 300
			if name == "same-mount" {
				aliasID = id
			}
			if name == "wrong-inode" {
				aliasID.Inode++
			}
			if name == "wrong-owner" {
				aliasID.UID++
			}
			original, alias := m.file(id), m.file(aliasID)
			reads := 0
			m.identityHook = func(f *os.File, v *iobinding.ObjectIdentity) error {
				if f == original {
					reads++
					if name == "statx-drift" && reads == 2 {
						v.UniqueMountID++
					}
				}
				return nil
			}
			m.directoryHook = func(f *os.File, v *storagequota.DirectoryObservation) error {
				if f == alias {
					switch name {
					case "uuid":
						v.FilesystemUUID = strings.Repeat("b", 32)
					case "generation":
						v.Generation = 1
					case "read-error":
						return errors.New("ioctl failed")
					case "observer-disagreement":
						v.MountID++
					}
				}
				return nil
			}
			join, err := readIORuntimeJoin(original, alias, ioOwnershipObject(id), m.ops())
			if name == "valid-zero-generation" {
				if err != nil || join.Original.MountID != 20 || join.HostAlias.MountID != 30 || join.Generation != 0 {
					t.Fatal(join, err)
				}
			} else if err == nil {
				t.Fatal("invalid original/alias join accepted", join)
			}
		})
	}
}

// TestIORuntimeLeaseVerificationAndStickyClose covers process/namespace and
// proc table drift, reused FD numbers, original close uncertainty and no retry.
func TestIORuntimeLeaseVerificationAndStickyClose(t *testing.T) {
	for _, name := range []string{"valid", "strong-owner-lost", "proc-replaced", "fd-reused", "alias-replaced", "close-error", "verify-close-error"} {
		t.Run(name, func(t *testing.T) {
			m := newIORuntimeModel(t)
			id := ioRuntimeOriginal()
			aid := id
			aid.MountID = 30
			aid.UniqueMountID = 300
			original, alias := m.file(id), m.file(aid)
			join, err := readIORuntimeJoin(original, alias, ioOwnershipObject(id), m.ops())
			if err != nil {
				t.Fatal(err)
			}
			guards := 0
			lease := &ioRuntimeLease{original: original, alias: alias, expected: ioOwnershipObject(id), name: "3", join: join, ops: m.ops(), guard: func(context.Context) error {
				guards++
				if name == "strong-owner-lost" {
					return errors.New("pidfd/namespace changed")
				}
				return nil
			}}
			for n := 0; n < 3; n++ {
				v := id
				v.Inode = uint64(100 + n)
				f := m.file(v)
				lease.proc = append(lease.proc, f)
				lease.procIdentity = append(lease.procIdentity, v)
			}
			lease.table = lease.proc[2]
			lease.openOriginal = func(string) (*os.File, error) {
				v := id
				if name == "fd-reused" {
					v.UniqueMountID++
				}
				f := m.file(v)
				if name == "verify-close-error" {
					m.closeFailure = f
				}
				return f, nil
			}
			if name == "proc-replaced" {
				v := m.objects[lease.proc[1]]
				v.Inode++
				m.objects[lease.proc[1]] = v
			}
			if name == "alias-replaced" {
				v := m.objects[alias]
				v.UniqueMountID++
				m.objects[alias] = v
			}
			err = lease.Verify(context.Background())
			if name == "valid" || name == "close-error" {
				if err != nil || guards != 2 {
					t.Fatal(err, guards)
				}
			} else if err == nil {
				t.Fatal("changed original lease verified")
			}
			if err != nil {
				before := guards
				if lease.Verify(context.Background()) == nil || guards != before {
					t.Fatal("failed Verify was not permanently tainted")
				}
			}
			if name == "close-error" {
				m.closeFailure = original
			}
			first := lease.Close()
			second := lease.Close()
			if (first != nil) != (name == "close-error" || name == "verify-close-error") || second != first {
				t.Fatal("Close did not retain uncertainty", first, second)
			}
			if lease.Verify(context.Background()) == nil {
				t.Fatal("closed lease authorized another gate")
			}
			if m.closes[alias] != 0 {
				t.Fatal("lease closed caller alias")
			}
		})
	}

}
