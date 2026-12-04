//go:build linux && amd64

package slim

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// storageActorOwnerConfig pins the read-only inode originally linked by Finalize.
// Replays can prove its name and bytes without ever creating a replacement.
type storageActorOwnerConfig struct {
	file *os.File
	id   quotaPinIdentity
}

// verifyConfigDirectory checks the original private owner and its current
// operator-derived name before publishing or confirming the configuration.
func (owned *storageActorArtifacts) verifyConfigDirectory(ops quotaPinOps) error {
	if owned == nil || owned.owner == nil || owned.unknown != nil || !storageActorArtifactDirectory(owned.ownerID) || owned.paths.Config != filepath.Join(owned.paths.OwnerRoot, "shim.json") {
		return errors.New("actor configuration owner unavailable")
	}
	held, err := ops.identity(owned.owner)
	if err != nil || held != owned.ownerID {
		return errors.Join(errors.New("actor configuration owner differs"), err)
	}
	named, err := ops.openRoot(owned.paths.OwnerRoot)
	if err != nil {
		return err
	}
	id, err := ops.identity(named)
	if err = errors.Join(err, ops.close(named)); err != nil || id != held {
		return errors.Join(errors.New("actor configuration owner name differs"), err)
	}
	return nil
}

// publishConfiguration is called under the Attempt lock after the PID1 ACK and
// rootfs receipt bind the exact Builder bytes. The only visible file is a
// complete, synced original. Failure after link leaves that name for inspection.
func (owned *storageActorArtifacts) publishConfiguration(raw []byte, digest string, ops quotaPinOps) (resultErr error) {
	if len(raw) == 0 || len(raw) > maxLauncherConfigBytes {
		return errors.New("actor configuration exceeds publication bounds")
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != digest {
		return errors.New("actor configuration digest differs before publication")
	}
	if err := owned.verifyConfigDirectory(ops); err != nil {
		return err
	}
	if owned.configuration != nil {
		return owned.verifyConfiguration(raw, ops)
	}
	temp, err := ops.temporary(owned.owner)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, ops.close(temp)) }()
	if err := writeFull(temp, raw); err != nil {
		return err
	}
	if err := ops.sync(temp); err != nil {
		return err
	}
	id, err := ops.identity(temp)
	parent := owned.ownerID
	if err != nil || id.Mode != unix.S_IFREG|0600 || id.UID != 0 || id.GID != 0 || id.Inode == 0 || id.Device != parent.Device || id.MountID != parent.MountID || id.UniqueMountID != parent.UniqueMountID {
		return errors.Join(errors.New("actor unpublished configuration identity differs"), err)
	}
	if err := ops.link(temp, owned.owner, "shim.json"); err != nil {
		return err
	}
	if err := ops.sync(owned.owner); err != nil {
		return err
	}
	file, err := openStorageActorSpoolChild(owned.owner, "shim.json", false)
	if err != nil {
		return err
	}
	owned.configuration = &storageActorOwnerConfig{file: file, id: id}
	return owned.verifyConfiguration(raw, ops)
}

// verifyConfiguration confirms the bounded original bytes, unchanged metadata
// and current path, using only reads. A missing historical file stays missing.
func (owned *storageActorArtifacts) verifyConfiguration(raw []byte, ops quotaPinOps) error {
	if owned == nil || owned.configuration == nil || owned.configuration.file == nil || len(raw) == 0 || len(raw) > maxLauncherConfigBytes {
		return errors.New("actor lacks its published configuration original")
	}
	if err := owned.verifyConfigDirectory(ops); err != nil {
		return err
	}
	original := owned.configuration
	stat := systemStorageActorSpoolOps().stat
	before, err := stat(original.file)
	if err != nil || before.Nlink != 1 || before.Size != int64(len(raw)) {
		return errors.Join(errors.New("actor published configuration size or link count differs"), err)
	}
	id, err := ops.identity(original.file)
	if err != nil || id != original.id {
		return errors.Join(errors.New("actor published configuration inode differs"), err)
	}
	body, err := io.ReadAll(io.NewSectionReader(original.file, 0, int64(len(raw))+1))
	if err != nil || !bytes.Equal(body, raw) {
		return errors.Join(errors.New("actor published configuration bytes differ"), err)
	}
	if err := verifyStorageActorNamedFileWith(owned.owner, "shim.json", original.id, before, storageActorNamedFileOps{
		open: func(_ int, name string) (*os.File, error) {
			return openStorageActorSpoolChild(owned.owner, name, false)
		},
		identity: ops.identity, stat: stat, close: ops.close,
	}); err != nil {
		return err
	}
	return owned.verifyConfigDirectory(ops)
}

// verifyFinalConfiguration fences routine control and retirement against the
// retained receipt and the original file, including after a daemon reconnect.
func (attempt *storageActorAttempt) verifyFinalConfiguration() error {
	bundle := attempt.bundleResult
	if attempt.journal == nil || len(bundle.Configuration) == 0 || len(bundle.Configuration) > maxLauncherConfigBytes {
		return errors.New("actor finalized configuration publication missing")
	}
	sum := sha256.Sum256(bundle.Configuration)
	if hex.EncodeToString(sum[:]) != bundle.ConfigurationSHA256 || attempt.finalReceipt.Attributes["configuration_sha256"] != bundle.ConfigurationSHA256 || attempt.finalObservation.ConfigurationSHA256 != bundle.ConfigurationSHA256 {
		return errors.New("actor finalized configuration receipt or acknowledgement differs")
	}
	return attempt.artifacts.verifyConfiguration(bundle.Configuration, attempt.journal.ops)
}
