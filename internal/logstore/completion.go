package logstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Completion revalidates one immutable footer and freshly synchronizes its exact
// read-only descriptor and private parent before returning durable completion.
// It never creates, repairs or appends bytes. Missing footers return nil; every
// failure returns no proof. Context cancellation cannot interrupt an in-flight
// kernel fsync, but is checked at scan and publication boundaries.
func (reader *Reader) Completion(ctx context.Context, request SealRequest) (proof *SealRecord, resultErr error) {
	defer func() {
		if resultErr != nil {
			proof = nil
		}
	}()
	if reader == nil {
		return nil, ErrClosed
	}
	if reader.quota != nil {
		return nil, ErrQuotaRequired
	}
	if ctx == nil {
		return nil, errors.New("completion context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := request.Validate(); err != nil {
		return nil, err
	}
	if request.Identity != reader.identity {
		return nil, ErrIdentityMismatch
	}
	parent, err := reader.files.Lstat(filepath.Dir(reader.path))
	if err != nil {
		return nil, fmt.Errorf("%w: capture completion parent: %v", ErrUnsafePath, err)
	}
	if err := validateOwnedMode(parent, os.ModeDir|0o700, true); err != nil {
		return nil, fmt.Errorf("%w: completion parent: %v", ErrUnsafePath, err)
	}
	before, err := validateSecurePath(reader.files, reader.path)
	if err != nil {
		return nil, err
	}
	if before == nil {
		return nil, ErrNotFound
	}
	file, err := reader.files.OpenFile(reader.path, os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("open completion log: %w", err)
	}
	locked := false
	defer func() {
		if locked {
			resultErr = errors.Join(resultErr, releaseCommitLock(file))
		}
		resultErr = errors.Join(resultErr, file.Close())
		if ctx.Err() != nil {
			resultErr = errors.Join(resultErr, ctx.Err())
		}
	}()
	if err := validateOpenedFile(reader.files, reader.path, before, file); err != nil {
		return nil, err
	}
	if err := acquireCommitLock(file, unix.F_RDLCK, false); err != nil {
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES) {
			return nil, ErrReadUnavailable
		}
		return nil, fmt.Errorf("lock completion log: %w", err)
	}
	locked = true
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	scan, err := scanFramePage(completionScanFile{File: file, ctx: ctx}, reader.identity, info.Size(), 0, 0, false, false)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if scan.seal == nil {
		return nil, nil
	}
	if err := scan.seal.ValidateFor(request); err != nil {
		return nil, err
	}
	if err := file.Sync(); err != nil {
		return nil, fmt.Errorf("synchronize completion log: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := syncCompletionParent(reader.files, reader.path, parent); err != nil {
		return nil, err
	}
	if err := validateOpenedFile(reader.files, reader.path, before, file); err != nil {
		return nil, err
	}
	if err := validateCompletionParent(reader.files, reader.path, parent); err != nil {
		return nil, err
	}
	final, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if final.Size() != info.Size() {
		return nil, fmt.Errorf("%w: completion log changed size", ErrCorrupt)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	clone := scan.seal.Clone()
	return &clone, nil
}

// completionScanFile checks cancellation between bounded reads without changing ordinary paging behavior.
type completionScanFile struct {
	File
	ctx context.Context
}

// ReadAt checks cancellation before each bounded read performed by the full-history validator.
func (file completionScanFile) ReadAt(payload []byte, offset int64) (int, error) {
	if err := file.ctx.Err(); err != nil {
		return 0, err
	}
	return file.File.ReadAt(payload, offset)
}

// validateCompletionParent ties later path observations to the private directory captured before opening the log.
func validateCompletionParent(files FilePrimitives, path string, expected os.FileInfo) error {
	current, err := files.Lstat(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("%w: reinspect completion parent: %v", ErrUnsafePath, err)
	}
	if err := validateOwnedMode(current, os.ModeDir|0o700, true); err != nil {
		return fmt.Errorf("%w: completion parent: %v", ErrUnsafePath, err)
	}
	if !os.SameFile(expected, current) {
		return fmt.Errorf("%w: completion parent identity changed", ErrUnsafePath)
	}
	return nil
}

// syncCompletionParent synchronizes only the captured directory and propagates its close failure before proof publication.
func syncCompletionParent(files FilePrimitives, path string, expected os.FileInfo) (resultErr error) {
	if err := validateCompletionParent(files, path, expected); err != nil {
		return err
	}
	directory, err := files.OpenDirectory(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open completion parent: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, directory.Close()) }()
	opened, err := directory.Stat()
	if err != nil {
		return err
	}
	if err := validateOwnedMode(opened, os.ModeDir|0o700, true); err != nil {
		return fmt.Errorf("%w: opened completion parent: %v", ErrUnsafePath, err)
	}
	if !os.SameFile(expected, opened) {
		return fmt.Errorf("%w: opened completion parent identity changed", ErrUnsafePath)
	}
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("synchronize completion parent: %w", err)
	}
	return validateCompletionParent(files, path, expected)
}
