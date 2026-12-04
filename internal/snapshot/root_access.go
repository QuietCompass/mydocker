package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// RootAccessProfile identifies the fixed fresh-snapshot policy: upper 0755 behind a private 0700 parent, with work 0700.
const RootAccessProfile = "traversable-root-v1"

// RootAccessProof binds the fixed root-access policy to all three directory identities; it is absent from historical schema-1 evidence.
type RootAccessProof struct {
	Profile string            `json:"profile"`
	Parent  DirectoryIdentity `json:"parent"`
	Upper   DirectoryIdentity `json:"upper"`
	Work    DirectoryIdentity `json:"work"`
}

// Clone returns a detached proof while preserving the nil legacy discriminator.
func (proof *RootAccessProof) Clone() *RootAccessProof {
	if proof == nil {
		return nil
	}
	copy := *proof
	return &copy
}

// Validate rejects unsupported policies, incomplete identities and overlapping writable/control directories before filesystem access.
func (proof RootAccessProof) Validate() error {
	if proof.Profile != RootAccessProfile || proof.Parent.Name != "." || proof.Upper.Name != "upper" || proof.Work.Name != "work" {
		return errors.New("snapshot root access policy or relative names differ")
	}
	if proof.Parent.Device == 0 || proof.Parent.Inode == 0 || proof.Upper.Inode == 0 || proof.Work.Inode == 0 || proof.Parent.Device != proof.Upper.Device || proof.Parent.Device != proof.Work.Device || proof.Parent.Inode == proof.Upper.Inode || proof.Parent.Inode == proof.Work.Inode || proof.Upper.Inode == proof.Work.Inode {
		return errors.New("snapshot root access identities are incomplete or overlap")
	}
	return nil
}

// snapshotRootAccessValid preserves schema-1 absence and requires schema-2 evidence to bind the same published upper/work identities.
func snapshotRootAccessValid(metadata snapshotMetadata) bool {
	if metadata.SchemaVersion == 1 {
		return metadata.RootAccess == nil
	}
	return metadata.SchemaVersion == metadataSchemaVersion && metadata.RootAccess != nil && metadata.RootAccess.Validate() == nil && metadata.RootAccess.Upper == metadata.Upper && metadata.RootAccess.Work == metadata.Work
}

// validateSnapshotRootVocabulary rejects even explicit null new vocabulary in legacy prepared records without upgrading their checksum projection.
func validateSnapshotRootVocabulary(payload []byte, version uint32) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	if _, present := fields["root_access"]; present && version == 1 {
		return errors.New("schema-1 snapshot contains root_access vocabulary")
	}
	return nil
}

// validateRootAccess proves the private parent and fixed sibling leaves through retained no-follow descriptors and rechecks the pathname before returning.
func validateRootAccess(directory string, proof *RootAccessProof) (resultErr error) {
	if proof == nil {
		return errors.New("snapshot root access proof is required")
	}
	if err := proof.Validate(); err != nil {
		return err
	}
	parent, err := openRootAccessDirectory(directory)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	if err := verifyRootAccessDirectory(parent, proof.Parent, 0o700); err != nil {
		return err
	}
	for _, item := range []struct {
		identity DirectoryIdentity
		mode     uint32
	}{{proof.Upper, 0o755}, {proof.Work, 0o700}} {
		fd, err := unix.Openat(int(parent.Fd()), item.identity.Name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		child := os.NewFile(uintptr(fd), item.identity.Name)
		if err := errors.Join(verifyRootAccessDirectory(child, item.identity, item.mode), child.Close()); err != nil {
			return err
		}
	}
	reopened, err := openRootAccessDirectory(directory)
	if err != nil {
		return err
	}
	return errors.Join(verifyRootAccessDirectory(reopened, proof.Parent, 0o700), reopened.Close())
}

// verifyRootAccessDirectory compares descriptor type, owner, exact mode and device/inode without trusting a path string as ownership.
func verifyRootAccessDirectory(file *os.File, identity DirectoryIdentity, mode uint32) error {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return err
	}
	if stat.Mode != unix.S_IFDIR|mode || stat.Uid != uint32(os.Geteuid()) || uint64(stat.Dev) != identity.Device || stat.Ino != identity.Inode {
		return fmt.Errorf("snapshot %s mode, owner or directory identity differs", identity.Name)
	}
	return nil
}

// openRootAccessDirectory walks a clean absolute directory without following any path component; callers retain and close the returned descriptor.
func openRootAccessDirectory(path string) (*os.File, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("snapshot proof path is not a clean absolute directory")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if component == "" {
			continue
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		closeErr := unix.Close(fd)
		if err := errors.Join(openErr, closeErr); err != nil {
			if openErr == nil {
				err = errors.Join(err, unix.Close(next))
			}
			return nil, err
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

// validateSnapshotUpper keeps the historical exact-0700 check and allows 0755 only under a complete matching schema-2 proof.
func validateSnapshotUpper(directory string, owner ownerMetadata, metadata snapshotMetadata) error {
	if metadata.SchemaVersion == 1 {
		return identityMatches(filepath.Join(directory, "upper"), metadata.Upper)
	}
	if metadata.RootAccess == nil || metadata.RootAccess.Parent != owner.Directory {
		return errors.New("snapshot root access parent differs from owner")
	}
	return validateRootAccess(directory, metadata.RootAccess)
}

// validateOptionalStagingChild permits the private pre-chmod intermediate of a fresh upper; published metadata still requires the complete 0755 proof.
func validateOptionalStagingChild(path string, mode os.FileMode) error {
	if mode == 0o700 {
		return validateOptionalEmptyOwnedDirectory(path)
	}
	identity, err := directoryIdentity(path, filepath.Base(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm() == 0o700 {
		return validateOptionalEmptyOwnedDirectory(path)
	}
	file, err := openRootAccessDirectory(path)
	if err != nil {
		return err
	}
	if err := errors.Join(verifyRootAccessDirectory(file, identity, uint32(mode)), file.Close()); err != nil {
		return err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("unpublished snapshot child is not empty")
	}
	return nil
}
