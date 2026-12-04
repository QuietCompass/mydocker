package state

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// replaceStartupStateFile commits one already validated startup projection.
// Original state/absence and anchors are rechecked around each pre-rename effect;
// a duplicate of the original temporary FD survives its required pre-rename Close.
// Failures retain temporary names for diagnosis, never unlink unknown replacements,
// and close only this function's descriptors. Fresh publication cannot overwrite.
func replaceStartupStateFile(ctx context.Context, directory *os.File, name, path string, encoded []byte, files filePrimitives, verifyBefore, verifyAnchors func() error) (identity fileIdentity, renamed bool, resultErr error) {
	if ctx == nil || directory == nil || verifyBefore == nil || verifyAnchors == nil || name != filepath.Base(path) || name == "." || name == string(filepath.Separator) || len(encoded) == 0 || int64(len(encoded)) > MaxEnvelopeBytes {
		return fileIdentity{}, false, ErrInvalidRecord
	}
	if err := validateFilePrimitives(files); err != nil {
		return fileIdentity{}, false, err
	}
	root, err := readDiscoveredStateDirectory(int(directory.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return fileIdentity{}, false, err
	}
	anchors := func() error {
		return verifyStartupCommitAnchors(ctx, directory, path, root, verifyAnchors)
	}
	before := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := verifyBefore(); err != nil {
			return err
		}
		return anchors()
	}
	if err := before(); err != nil {
		return fileIdentity{}, false, err
	}
	var original unix.Stat_t
	statErr := unix.Fstatat(int(directory.Fd()), name, &original, unix.AT_SYMLINK_NOFOLLOW)
	fresh := errors.Is(statErr, unix.ENOENT)
	if statErr != nil && !fresh {
		return fileIdentity{}, false, statErr
	}
	temporary, temporaryName, err := createTemporaryStateFile(directory, "."+name+".tmp-", path)
	if err != nil {
		return fileIdentity{}, false, err
	}
	var witness *os.File
	defer func() {
		resultErr = errors.Join(resultErr, closeStartupStateFile(temporary, files), closeStartupStateFile(witness, files))
	}()
	var birth unix.Stat_t
	if err := unix.Fstat(int(temporary.Fd()), &birth); err != nil {
		return fileIdentity{}, false, err
	}
	if birth.Mode&unix.S_IFMT != unix.S_IFREG || birth.Nlink != 1 || birth.Size != 0 || birth.Uid != uint32(os.Geteuid()) || uint64(birth.Dev) != root.device {
		return fileIdentity{}, false, ErrInvalidRecord
	}
	if err := before(); err != nil {
		return fileIdentity{}, false, err
	}
	var namedBirth, heldBirth unix.Stat_t
	if err := unix.Fstatat(int(directory.Fd()), temporaryName, &namedBirth, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fileIdentity{}, false, err
	}
	if err := unix.Fstat(int(temporary.Fd()), &heldBirth); err != nil || !sameDiscoveredStateStat(birth, namedBirth) || !sameDiscoveredStateStat(birth, heldBirth) {
		return fileIdentity{}, false, errors.Join(ErrInvalidRecord, err)
	}
	if err := files.chmodFile(temporary, filePermission); err != nil {
		return fileIdentity{}, false, err
	}
	if err := before(); err != nil {
		return fileIdentity{}, false, err
	}
	if _, err := captureStartupTemporary(temporary, directory, temporaryName, birth, nil); err != nil {
		return fileIdentity{}, false, err
	}
	if err := files.writeFile(temporary, encoded); err != nil {
		return fileIdentity{}, false, err
	}
	if err := before(); err != nil {
		return fileIdentity{}, false, err
	}
	prepared, err := captureStartupTemporary(temporary, directory, temporaryName, birth, encoded)
	if err != nil {
		return fileIdentity{}, false, err
	}
	if err := files.syncFile(temporary); err != nil {
		return fileIdentity{}, false, err
	}
	if err := before(); err != nil {
		return fileIdentity{}, false, err
	}
	if err := verifyDiscoveredStateRecord(prepared, int(directory.Fd()), temporaryName); err != nil {
		return fileIdentity{}, false, err
	}
	duplicate, err := unix.FcntlInt(temporary.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fileIdentity{}, false, err
	}
	witness = os.NewFile(uintptr(duplicate), temporary.Name())
	prepared.file = witness
	closeErr := closeStartupStateFile(temporary, files)
	temporary = nil
	if closeErr != nil {
		return fileIdentity{}, false, closeErr
	}
	if err := before(); err != nil {
		return fileIdentity{}, false, err
	}
	if err := verifyDiscoveredStateRecord(prepared, int(directory.Fd()), temporaryName); err != nil {
		return fileIdentity{}, false, err
	}
	identity = fileIdentity{device: uint64(birth.Dev), inode: birth.Ino}
	if fresh {
		err = unix.Renameat2(int(directory.Fd()), temporaryName, int(directory.Fd()), name, unix.RENAME_NOREPLACE)
	} else {
		err = files.renameAt(directory, temporaryName, name)
	}
	if err != nil {
		var observed unix.Stat_t
		// A fault wrapper can report failure after the actual rename. Preserve
		// that observable crossed boundary instead of claiming no disk effect.
		if unix.Fstatat(int(directory.Fd()), name, &observed, unix.AT_SYMLINK_NOFOLLOW) == nil {
			renamed = uint64(observed.Dev) == identity.device && observed.Ino == identity.inode
		}
		return identity, renamed, err
	}
	renamed = true
	if err := anchors(); err != nil {
		return identity, true, err
	}
	published, err := captureStartupTemporary(witness, directory, name, birth, encoded)
	if err != nil {
		return identity, true, err
	}
	if published.stat.Mtim != prepared.stat.Mtim {
		return identity, true, fmt.Errorf("startup rename changed payload modification time: %w", ErrInvalidRecord)
	}
	if err := files.syncDirectory(directory); err != nil {
		return identity, true, err
	}
	if err := anchors(); err != nil {
		return identity, true, err
	}
	if err := verifyDiscoveredStateRecord(published, int(directory.Fd()), name); err != nil {
		return identity, true, err
	}
	closeErr = closeStartupStateFile(witness, files)
	witness = nil
	if closeErr != nil {
		return identity, true, closeErr
	}
	if err := anchors(); err != nil {
		return identity, true, err
	}
	var final unix.Stat_t
	if err := unix.Fstatat(int(directory.Fd()), name, &final, unix.AT_SYMLINK_NOFOLLOW); err != nil || !sameDiscoveredStateStat(final, published.stat) {
		return identity, true, errors.Join(ErrInvalidRecord, err)
	}
	return identity, true, ctx.Err()
}

// verifyStartupCommitAnchors follows the caller's original lock/root verifier
// with native held/named directory checks, so a late callback cannot redirect
// a write or Sync to a replacement of the originally retained directory.
func verifyStartupCommitAnchors(ctx context.Context, directory *os.File, path string, original discoveredStateDirectory, verify func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := verify(); err != nil {
		return err
	}
	held, err := readDiscoveredStateDirectory(int(directory.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return err
	}
	named, err := readDiscoveredStateDirectory(unix.AT_FDCWD, filepath.Dir(path), unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || held != original || named != original {
		return errors.Join(ErrInvalidRecord, err)
	}
	return ctx.Err()
}

// captureStartupTemporary freezes only the originally created inode with the
// exact expected bytes after a controlled write or chmod. Subsequent Sync and
// Close checks use the frozen record without accepting a new metadata baseline.
func captureStartupTemporary(file, directory *os.File, name string, birth unix.Stat_t, expected []byte) (discoveredStateRecord, error) {
	record, err := captureDiscoveredStateRecord(file, int(directory.Fd()), name)
	if err != nil {
		return discoveredStateRecord{}, err
	}
	if record.stat.Dev != birth.Dev || record.stat.Ino != birth.Ino || record.stat.Uid != birth.Uid || record.stat.Gid != birth.Gid || record.stat.Nlink != 1 || !bytes.Equal(record.raw, expected) {
		return discoveredStateRecord{}, fmt.Errorf("startup temporary original changed: %w", ErrInvalidRecord)
	}
	return record, nil
}
