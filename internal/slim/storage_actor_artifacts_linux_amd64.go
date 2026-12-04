//go:build linux && amd64

package slim

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

// storageActorArtifacts keeps the actual root, owner directory and both
// preexisting Gate/Streams inodes during preparation. Finalize also retains
// its published configuration; artifact closure preserves that historical file.
type storageActorArtifacts struct {
	runtimeRoot     string
	paths           ArtifactPaths
	root, owner     *os.File
	rootID, ownerID quotaPinIdentity
	files           [2]*os.File
	identities      [2]quotaPinIdentity
	records         [2]artifactRecord
	configuration   *storageActorOwnerConfig
	unknown         error
}

// openStorageActorArtifacts opens only operator-derived private paths before
// clone, retaining partial originals on error. A caller must keep the returned
// partial owner and its uncertainty; it must never replace a missing Gate.
func openStorageActorArtifacts(runtimeRoot string, birth providerapi.ExecutorNewbornRequest) (owned *storageActorArtifacts, resultErr error) {
	paths, err := deriveArtifactPaths(runtimeRoot, birth.Owner)
	if err != nil || birth.Validate() != nil || runtimeRoot == "/tmp" || strings.HasPrefix(runtimeRoot, "/tmp/") {
		return nil, errors.Join(errors.New("actor runtime root is absent or hidden by scratch"), err)
	}
	owned = &storageActorArtifacts{runtimeRoot: runtimeRoot, paths: paths}
	defer func() {
		if resultErr != nil {
			owned.unknown = errors.Join(owned.unknown, resultErr)
		}
	}()
	owned.root, err = openQuotaPinRoot(runtimeRoot)
	if err != nil {
		return owned, err
	}
	owned.rootID, err = readQuotaPinIdentity(owned.root)
	if err != nil || !storageActorArtifactDirectory(owned.rootID) {
		return owned, errors.Join(errors.New("actor runtime root unsafe"), err)
	}
	owned.owner, err = openQuotaPinRoot(paths.OwnerRoot)
	if err != nil {
		return owned, err
	}
	owned.ownerID, err = readQuotaPinIdentity(owned.owner)
	if err != nil || !storageActorArtifactDirectory(owned.ownerID) || owned.ownerID.Device != owned.rootID.Device || owned.ownerID.MountID != owned.rootID.MountID || owned.ownerID.UniqueMountID != owned.rootID.UniqueMountID {
		return owned, errors.Join(errors.New("actor owner directory escaped runtime root"), err)
	}
	for index, receipt := range []ownership.Receipt{birth.Gate, birth.Streams} {
		if err := validateSlimReceipt(receipt); err != nil {
			return owned, err
		}
		fd, err := unix.Openat(int(owned.owner.Fd()), localIDFor(receipt.Kind)+".json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return owned, err
		}
		owned.files[index] = os.NewFile(uintptr(fd), "actor-original-artifact")
		owned.identities[index], err = readQuotaPinIdentity(owned.files[index])
		if err != nil {
			return owned, err
		}
		owned.records[index], err = readStorageActorArtifact(owned.files[index], owned.identities[index], owned.ownerID)
		if err != nil {
			return owned, err
		}
		want := artifactStateClosed
		if receipt.Kind == ownership.KindStreams {
			want = artifactStateReady
		}
		if owned.records[index].Owner != birth.Owner || owned.records[index].Kind != receipt.Kind || owned.records[index].ReceiptEvidence != receipt.EvidenceSHA256 || owned.records[index].State != want {
			return owned, errors.New("actor original Gate/Streams receipt or state differs")
		}
	}
	return owned, owned.verify()
}

// storageActorArtifactDirectory admits root-only directories while the safe
// walker separately validates every ancestor and rejects all symbolic links.
func storageActorArtifactDirectory(id quotaPinIdentity) bool {
	return id.Mode == unix.S_IFDIR|0700 && id.UID == 0 && id.GID == 0 && id.Device != 0 && id.Inode != 0 && id.MountID != 0 && id.UniqueMountID != 0
}

// readStorageActorArtifact uses offset-zero bounded reads without changing the
// shared cursor and rejects nonregular/FIFO inputs before reading any bytes.
func readStorageActorArtifact(file *os.File, expected, directory quotaPinIdentity) (artifactRecord, error) {
	return readStorageActorArtifactWith(file, expected, directory, readQuotaPinIdentity, func(file *os.File) (unix.Stat_t, error) {
		var value unix.Stat_t
		err := unix.Fstat(int(file.Fd()), &value)
		return value, err
	})
}

// readStorageActorArtifactWith preserves the real offset-zero FD read while
// allowing deterministic unsafe identity and late-stat failures in pure tests.
func readStorageActorArtifactWith(file *os.File, expected, directory quotaPinIdentity, identity func(*os.File) (quotaPinIdentity, error), stat func(*os.File) (unix.Stat_t, error)) (artifactRecord, error) {
	var zero artifactRecord
	if file == nil || identity == nil || stat == nil {
		return zero, errors.New("actor artifact original missing")
	}
	before, err := identity(file)
	if err != nil {
		return zero, err
	}
	st, err := stat(file)
	if err != nil {
		return zero, err
	}
	if before != expected || before.Mode != unix.S_IFREG|0600 || before.UID != 0 || before.GID != 0 || before.Device != directory.Device || before.MountID != directory.MountID || before.UniqueMountID != directory.UniqueMountID || st.Nlink != 1 || st.Size <= 0 || st.Size > maxArtifactBytes {
		return zero, errors.New("actor artifact original unsafe")
	}
	raw, err := io.ReadAll(io.NewSectionReader(file, 0, maxArtifactBytes+1))
	if err != nil || int64(len(raw)) != st.Size {
		return zero, errors.Join(io.ErrUnexpectedEOF, err)
	}
	var record artifactRecord
	if err := strictjson.Decode(raw, &record); err != nil {
		return zero, err
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(append(canonical, '\n'), raw) {
		return zero, errors.Join(errors.New("actor artifact is not original canonical bytes"), err)
	}
	if err := record.Validate(); err != nil {
		return zero, err
	}
	after, err := identity(file)
	if err != nil {
		return zero, err
	}
	again, err := stat(file)
	if err != nil {
		return zero, err
	}
	if after != before || again.Size != st.Size || again.Nlink != st.Nlink || again.Mtim != st.Mtim || again.Ctim != st.Ctim {
		return zero, errors.New("actor artifact changed during read")
	}
	return record, nil
}

// verify rechecks retained objects and their complete named path binding.
// Every temporary path handle is consumed once; even a late Close permanently
// prevents this owner from publishing or retrying a final configuration.
func (owned *storageActorArtifacts) verify() (resultErr error) {
	if owned == nil {
		return errors.New("actor artifact owner missing")
	}
	if owned.unknown != nil {
		return errors.Join(errors.New("actor artifact owner unknown"), owned.unknown)
	}
	defer func() {
		if resultErr != nil {
			owned.unknown = errors.Join(owned.unknown, resultErr)
		}
	}()
	for _, entry := range []struct {
		path string
		file *os.File
		id   quotaPinIdentity
	}{{owned.runtimeRoot, owned.root, owned.rootID}, {owned.paths.OwnerRoot, owned.owner, owned.ownerID}} {
		actual, err := readQuotaPinIdentity(entry.file)
		if err != nil || actual != entry.id {
			return errors.Join(errors.New("actor retained artifact directory changed"), err)
		}
		opened, err := openQuotaPinRoot(entry.path)
		if err != nil {
			return err
		}
		named, readErr := readQuotaPinIdentity(opened)
		closeErr := opened.Close()
		if readErr != nil || closeErr != nil || named != entry.id {
			return errors.Join(errors.New("actor named artifact directory changed"), readErr, closeErr)
		}
	}
	for index, file := range owned.files {
		record, err := readStorageActorArtifact(file, owned.identities[index], owned.ownerID)
		if err != nil || record != owned.records[index] {
			return errors.Join(errors.New("actor retained artifact changed"), err)
		}
		name := filepath.Base(localIDFor(record.Kind) + ".json")
		fd, err := unix.Openat(int(owned.owner.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		named := os.NewFile(uintptr(fd), "actor-artifact-named-readback")
		actual, readErr := readStorageActorArtifact(named, owned.identities[index], owned.ownerID)
		closeErr := named.Close()
		if readErr != nil || closeErr != nil || actual != record {
			return errors.Join(errors.New("actor artifact named original changed"), readErr, closeErr)
		}
	}
	return nil
}

// close consumes only actor-held references; it does not mutate the daemon's
// artifact files. A close error is sticky and cannot be retried on reused FDs.
func (owned *storageActorArtifacts) close() error {
	if owned == nil {
		return nil
	}
	if owned.configuration != nil {
		owned.unknown = errors.Join(owned.unknown, owned.configuration.file.Close())
		owned.configuration = nil
	}
	for index := len(owned.files) - 1; index >= 0; index-- {
		file := owned.files[index]
		owned.files[index] = nil
		if file != nil {
			owned.unknown = errors.Join(owned.unknown, file.Close())
		}
	}
	for _, slot := range []**os.File{&owned.owner, &owned.root} {
		file := *slot
		*slot = nil
		if file != nil {
			owned.unknown = errors.Join(owned.unknown, file.Close())
		}
	}
	return owned.unknown
}
