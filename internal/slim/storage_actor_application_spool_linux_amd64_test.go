//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	providerapi "mydocker/internal/provider"
)

// storageActorSpoolFixture uses real private files and descriptor operations,
// while explicitly substituting root credentials and ext4 mount/generation
// observations. It exercises ownership ordering, never native confinement.
type storageActorSpoolFixture struct {
	parent         *os.File
	parentID       quotaPinIdentity
	birth          providerapi.ExecutorNewbornRequest
	reference      providerapi.ExecutorActorReference
	ops            storageActorSpoolOps
	phases         []string
	fault          string
	unlinks        int
	executorWrites bool
}

// newStorageActorSpoolFixture keeps the production NOFOLLOW opens/listing and
// close behavior; only metadata requiring privileged/native facilities is fake.
func newStorageActorSpoolFixture(t *testing.T) *storageActorSpoolFixture {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := parent.Close(); err != nil {
			t.Error(err)
		}
	})
	birth, request, _ := storageActorBundleFixture(t)
	birth.Streams.Attributes = map[string]string{"purpose": "root-output"}
	birth.Executor.ApplicationSpool = &domain.ExecutorApplicationSpoolPolicy{Profile: domain.ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("c", 64), EncodedBytes: 4096, MaxCommands: 8, MaxActive: 2, MaxMutations: 16}
	request.Reference.BirthSHA256, err = birth.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	f := &storageActorSpoolFixture{parent: parent, birth: birth, reference: request.Reference, ops: systemStorageActorSpoolOps()}
	identities := map[uint64]quotaPinIdentity{}
	f.ops.identity = func(file *os.File) (quotaPinIdentity, error) {
		var st unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &st); err != nil {
			return quotaPinIdentity{}, err
		}
		id, exists := identities[st.Ino]
		if !exists {
			id = quotaPinIdentity{Device: 11, Inode: st.Ino, Generation: uint32(st.Ino), MountID: 13, UniqueMountID: 14, Mode: st.Mode, Magic: unix.EXT4_SUPER_MAGIC}
			if f.executorWrites {
				id.UID = 65532
				id.GID = 65532
			}
			identities[st.Ino] = id
		}
		return id, nil
	}
	f.ops.chown = func(file *os.File, uid, gid uint32) error {
		if f.fault == "chown" {
			return errors.New("chown fault")
		}
		id, err := f.ops.identity(file)
		if err != nil {
			return err
		}
		id.UID = uid
		id.GID = gid
		identities[id.Inode] = id
		return nil
	}
	chmod := f.ops.chmod
	f.ops.chmod = func(file *os.File, mode uint32) error {
		if f.fault == "chmod" {
			return errors.New("chmod fault")
		}
		return chmod(file, mode)
	}
	mkdir := f.ops.mkdir
	f.ops.mkdir = func(file *os.File, name string) error {
		if f.fault == "mkdir" {
			return errors.New("mkdir fault")
		}
		return mkdir(file, name)
	}
	child := f.ops.child
	f.ops.child = func(file *os.File, name string, dir bool) (*os.File, error) {
		if f.fault == "open" {
			return nil, errors.New("open fault")
		}
		return child(file, name, dir)
	}
	sync := f.ops.sync
	f.ops.sync = func(file *os.File) error {
		if f.fault == "sync" {
			return errors.New("sync fault")
		}
		return sync(file)
	}
	closeFile := f.ops.close
	f.ops.close = func(file *os.File) error {
		err := closeFile(file)
		if f.fault == "named-close" {
			return errors.Join(err, errors.New("late original Close fault"))
		}
		return err
	}
	unlink := f.ops.unlink
	f.ops.unlink = func(file *os.File, name string, dir bool) error { f.unlinks++; return unlink(file, name, dir) }
	stat := f.ops.stat
	f.ops.stat = func(file *os.File) (unix.Stat_t, error) {
		value, err := stat(file)
		if err != nil {
			return value, err
		}
		id, err := f.ops.identity(file)
		value.Dev = id.Device
		value.Ino = id.Inode
		value.Mode = id.Mode
		value.Uid = id.UID
		value.Gid = id.GID
		return value, err
	}
	f.parentID, err = f.ops.identity(parent)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// create retains every partial returned FD until test cleanup, matching the
// production requirement that failed construction must not drop its owner.
func (f *storageActorSpoolFixture) create(t *testing.T) (*storageActorApplicationSpool, error) {
	t.Helper()
	owned, err := newStorageActorApplicationSpoolWith(context.Background(), f.reference, f.birth, f.parent, f.parentID, func() error { return nil }, func(ctx context.Context, phase string, value any) error {
		f.phases = append(f.phases, phase)
		if phase == f.fault {
			return errors.New("journal fault")
		}
		return nil
	}, f.ops)
	if owned != nil {
		t.Cleanup(func() {
			for _, slot := range []**os.File{&owned.leaf, &owned.parent} {
				if *slot != nil {
					file := *slot
					*slot = nil
					if err := file.Close(); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
	return owned, err
}

// TestStorageActorApplicationSpoolNewbornCancellation exchanges the actual
// cancellation over pipes. The original parent can release the empty source
// only after child wait and both EOFs. A failed final wait retains the leaf.
func TestStorageActorApplicationSpoolNewbornCancellation(t *testing.T) {
	for _, failWait := range []bool{false, true} {
		f := newStorageActorSpoolFixture(t)
		owned, err := f.create(t)
		if err != nil {
			t.Fatal(err)
		}
		sender, record, err := owned.BirthFile()
		if err != nil {
			t.Fatal(err)
		}
		child, role, anchor, diagnostic, done := storageActorCancelFixture(t)
		role.applicationSpool, err = duplicateStorageActorSpoolFile(sender)
		if err := errors.Join(err, sender.Close()); err != nil {
			t.Fatal(err)
		}
		child.birth.ApplicationSpool = &record
		role.input.ApplicationSpool = &record
		if err := owned.bindNewborn(child); err != nil {
			t.Fatal(err)
		}
		if err := owned.bindNewborn(child); err == nil {
			t.Fatal("duplicate newborn binding accepted")
		}
		if failWait {
			anchor.reapErr = errors.New("injected wait failure")
		}
		go storageActorServeCancel(role, diagnostic, done)
		err = child.cancelNewborn(context.Background())
		if roleErr := <-done; roleErr != nil {
			t.Fatal(roleErr)
		}
		if (err != nil) != failWait || owned.removed == failWait || anchor.reaps != 1 || (f.unlinks == 1) == failWait {
			t.Fatalf("failWait=%t removed=%t reaps=%d unlinks=%d err=%v", failWait, owned.removed, anchor.reaps, f.unlinks, err)
		}
		if retry := child.cancelNewborn(context.Background()); (retry != nil) != failWait || anchor.reaps != 1 {
			t.Fatalf("cancellation retried consuming wait: %v", retry)
		}
	}
}

// TestStorageActorApplicationSpoolLateRemovalFailure keeps the removal journal
// incomplete if the original name persists or the final parent close fails.
func TestStorageActorApplicationSpoolLateRemovalFailure(t *testing.T) {
	for _, cause := range []string{"unlink-without-effect", "replacement", "parent-close"} {
		t.Run(cause, func(t *testing.T) {
			f := newStorageActorSpoolFixture(t)
			owned, err := f.create(t)
			if err != nil {
				t.Fatal(err)
			}
			parent, closeFile, unlink := owned.parent, owned.ops.close, owned.ops.unlink
			owned.ops.unlink = func(dir *os.File, name string, isDir bool) error {
				if cause == "unlink-without-effect" {
					return nil
				}
				if err := unlink(dir, name, isDir); err != nil {
					return err
				}
				if cause == "replacement" {
					return unix.Mkdirat(int(dir.Fd()), name, 0700)
				}
				return nil
			}
			owned.ops.close = func(file *os.File) error {
				err := closeFile(file)
				if file == parent && cause == "parent-close" {
					return errors.Join(err, errors.New("parent close fault"))
				}
				return err
			}
			if err := owned.CloseBeforeBirth(context.Background()); err == nil || owned.unknown == nil || owned.removed {
				t.Fatalf("unexpected removal result: %v", err)
			}
			if last := f.phases[len(f.phases)-1]; last != "application-spool-remove-before" {
				t.Fatalf("unexpected terminal journal phase %s", last)
			}
		})
	}
}

// TestStorageActorApplicationSpoolCreatesAndCancelsBeforeBirth proves real
// exclusive creation, exact lease transition, durable phase order and one-shot
// empty removal without exposing the parent or changing root output artifacts.
func TestStorageActorApplicationSpoolCreatesAndCancelsBeforeBirth(t *testing.T) {
	f := newStorageActorSpoolFixture(t)
	owned, err := f.create(t)
	if err != nil {
		t.Fatal(err)
	}
	f.birth.Executor.ApplicationSpool.EncodedBytes++
	if owned.record.Policy.EncodedBytes != 4096 || owned.record.Leaf.UID != 65532 || owned.record.Leaf.GID != 65532 {
		t.Fatal("application source lost its immutable independent policy/identity")
	}
	if !reflect.DeepEqual(f.phases, []string{"application-spool-before", "application-spool-created", "application-spool-ready"}) {
		t.Fatal("publication preceded original effects", f.phases)
	}
	if err := owned.CloseBeforeBirth(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := owned.CloseBeforeBirth(context.Background()); err != nil || f.unlinks != 1 || owned.parent != nil || owned.leaf != nil {
		t.Fatal("pre-birth removal was repeated or retained a known FD", err)
	}
	if _, err := openStorageActorSpoolChild(f.parent, storageActorApplicationSpoolLeaf, true); !errors.Is(err, unix.ENOENT) {
		t.Fatal("source name remains", err)
	}
}

// TestStorageActorApplicationSpoolBirthIrreversiblyFencesRemoval verifies the
// only exported descriptor is the leaf, never its parent; closing that duplicate
// cannot establish that no PID1 inherited it or re-enable pre-birth cleanup.
func TestStorageActorApplicationSpoolBirthIrreversiblyFencesRemoval(t *testing.T) {
	f := newStorageActorSpoolFixture(t)
	owned, err := f.create(t)
	if err != nil {
		t.Fatal(err)
	}
	file, record, err := owned.BirthFile()
	if err != nil {
		t.Fatal(err)
	}
	id, err := f.ops.identity(file)
	if err != nil || id != record.Leaf || id == record.Parent {
		t.Fatal("birth exposed wrong object", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	record.Streams.Attributes["caller"] = "changed"
	if owned.record.Streams.Attributes["caller"] != "" {
		t.Fatal("birth receipt aliases original")
	}
	if _, _, err := owned.BirthFile(); err == nil {
		t.Fatal("repeated birth duplicate")
	}
	if err := owned.CloseBeforeBirth(context.Background()); err == nil || f.unlinks != 0 {
		t.Fatal("closed sender FD was mistaken for child closure")
	}
}

// TestStorageActorApplicationSpoolPartialFailureRemainsUnknown injects each
// creation/publication boundary and late lookup Close; no failed source can be
// borrowed, retried or silently deleted as if its partial effects were absent.
func TestStorageActorApplicationSpoolPartialFailureRemainsUnknown(t *testing.T) {
	for _, fault := range []string{"application-spool-before", "mkdir", "open", "application-spool-created", "chown", "chmod", "sync", "named-close", "application-spool-ready"} {
		t.Run(fault, func(t *testing.T) {
			f := newStorageActorSpoolFixture(t)
			f.fault = fault
			owned, err := f.create(t)
			if err == nil || owned == nil || owned.unknown == nil {
				t.Fatal("failed creation lost partial owner", err)
			}
			f.fault = ""
			if _, _, err := owned.BirthFile(); err == nil {
				t.Fatal("unknown source offered")
			}
			if err := owned.CloseBeforeBirth(context.Background()); err == nil || f.unlinks != 0 {
				t.Fatal("unknown source was retried or removed")
			}
		})
	}
}

// TestStorageActorApplicationSpoolNamesBoundedAndNoFollow covers bounded native
// directory reading without invoking mount, namespace, cgroup or chown effects.
func TestStorageActorApplicationSpoolNamesBoundedAndNoFollow(t *testing.T) {
	path := t.TempDir()
	parent, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(path+"/"+name, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := storageActorSpoolNames(parent, 1); err == nil {
		t.Fatal("excess entries admitted")
	}
	names, err := storageActorSpoolNames(parent, 2)
	if err != nil || !reflect.DeepEqual(names, []string{"a", "b"}) {
		t.Fatal(names, err)
	}
	if err := os.Symlink("a", path+"/link"); err != nil {
		t.Fatal(err)
	}
	if file, err := openStorageActorSpoolChild(parent, "link", false); err == nil {
		file.Close()
		t.Fatal("source followed a symbolic link")
	}
	for _, name := range []string{"..", "../a", "/a", "a/b", "a\n"} {
		if file, err := openStorageActorSpoolChild(parent, name, false); err == nil {
			file.Close()
			t.Fatal("invalid component", name)
		}
	}
}
