//go:build linux && amd64

package slim

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
)

// transitionGate durably publishes exactly the next Gate state in the held
// owner directory. The old file is kept until the kernel exchange identifies
// both names and the replacement is synchronized. Any partial effect is sticky.
func (owned *storageActorArtifacts) transitionGate(state string) (resultErr error) {
	if err := owned.verify(); err != nil {
		return err
	}
	old := owned.records[0]
	if old.Kind != ownership.KindStartGate || !((old.State == artifactStateClosed && state == artifactStateConsuming) || (old.State == artifactStateConsuming && state == artifactStateReleased)) {
		return errors.New("actor Gate transition conflicts with original state")
	}
	next, err := newArtifactRecord(old.Owner, old.Kind, old.ReceiptEvidence, state)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	dir := int(owned.owner.Fd())
	temp := ".actor-gate-" + hex.EncodeToString(nonce[:])
	name := old.LocalID + ".json"
	fd, err := unix.Openat(dir, temp, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	fresh := os.NewFile(uintptr(fd), "next-original-actor-gate")
	exchanged := false
	defer func() {
		if fresh != nil {
			if !exchanged {
				resultErr = errors.Join(resultErr, removeUnpublishedStorageActorGate(owned.owner, temp, fresh))
			}
			resultErr = errors.Join(resultErr, fresh.Close())
		}
		if resultErr != nil {
			owned.unknown = errors.Join(owned.unknown, resultErr)
		}
	}()
	if err := writeFull(fresh, append(raw, '\n')); err != nil {
		return err
	}
	if err := fresh.Sync(); err != nil {
		return err
	}
	newID, err := readQuotaPinIdentity(fresh)
	if err != nil {
		return err
	}
	record, err := readStorageActorArtifact(fresh, newID, owned.ownerID)
	if err != nil || record != next {
		return errors.Join(errors.New("new actor Gate bytes differ"), err)
	}
	if err := verifyStorageActorGateName(owned.owner, temp, fresh, newID); err != nil {
		return err
	}
	if err := owned.verify(); err != nil {
		return err
	}
	if err := unix.Renameat2(dir, temp, dir, name, unix.RENAME_EXCHANGE); err != nil {
		return err
	}
	exchanged = true
	previous := owned.files[0]
	if err := verifyStorageActorGateName(owned.owner, name, fresh, newID); err != nil {
		return err
	}
	if err := verifyStorageActorGateName(owned.owner, temp, previous, owned.identities[0]); err != nil {
		return err
	}
	if err := unix.Unlinkat(dir, temp, 0); err != nil {
		return err
	}
	if err := owned.owner.Sync(); err != nil {
		return err
	}
	if err := verifyStorageActorGateName(owned.owner, name, fresh, newID); err != nil {
		return err
	}
	owned.files[0], owned.identities[0], owned.records[0] = fresh, newID, next
	fresh = nil
	if err := previous.Close(); err != nil {
		return err
	}
	return owned.verify()
}

// verifyStorageActorGateName compares the current single named entry against
// the held Gate file. Its metadata is freshly captured after a rename.
func verifyStorageActorGateName(dir *os.File, name string, file *os.File, id quotaPinIdentity) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		return err
	}
	return verifyStorageActorNamedFile(dir, name, id, st)
}

// removeUnpublishedStorageActorGate undoes a partially written private temp
// only if its directory name still identifies the held, single-link regular file.
func removeUnpublishedStorageActorGate(dir *os.File, name string, file *os.File) error {
	var held, named unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &held); err != nil {
		return err
	}
	parent := int(dir.Fd())
	if err := unix.Fstatat(parent, name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if held.Nlink != 1 || named.Nlink != 1 || held.Dev != named.Dev || held.Ino != named.Ino || held.Mode != named.Mode || held.Mode&unix.S_IFMT != unix.S_IFREG || held.Uid != named.Uid {
		return errors.New("actor unpublished Gate file changed")
	}
	if err := unix.Unlinkat(parent, name, 0); err != nil {
		return err
	}
	return dir.Sync()
}
