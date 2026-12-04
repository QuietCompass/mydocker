package logstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// MaxQuotaPageFrames bounds retained page memory independently of spool size.
// Each frame has at most outputquota.MaxPayloadBytes bytes of raw payload.
const MaxQuotaPageFrames = 100

// QuotaSnapshot comes from one complete scan of one locked log descriptor.
// Inventory counts all retained data, even when Frames contains only one page.
// EncodedSpoolBytes includes control records. An absent marker or Final does
// not establish absence of loss or output completion respectively.
type QuotaSnapshot struct {
	Frames            []Frame
	Inventory         QuotaInventory
	EncodedSpoolBytes uint64
	Observation       QuotaObservation
}

// OpenQuotaReader validates explicit external authority and a fresh durable
// snapshot with cancellation checks during path inspection and every data read.
// It never creates or repairs a log, adopts header policy, or retries as legacy.
// The returned reader retains no descriptor or constructor context.
func OpenQuotaReader(ctx context.Context, path string, identity Identity, binding QuotaBinding, options ...Option) (*Reader, error) {
	if ctx == nil {
		return nil, errors.New("quota reader requires context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bound := make([]Option, 0, len(options)+1)
	bound = append(bound, WithOutputQuota(binding))
	bound = append(bound, options...)
	reader, err := newReader(path, identity, bound...)
	if err != nil {
		return nil, err
	}
	if _, err := reader.ReadQuotaSnapshot(ctx, 0, 0, nil); err != nil {
		return nil, err
	}
	return reader, nil
}

// ReadQuotaSnapshot validates one shared-lock snapshot and synchronizes that
// same FD and captured private parent before exposing frames or proof. Limit 0
// collects no frames; positive limits are bounded by MaxQuotaPageFrames. Future
// cursors fail even for limit 0. Nil terminal authority never exposes Final.
// Any scan, identity, terminal, I/O, unlock, Close or cancellation failure erases
// the entire result. Context cannot interrupt an already-running kernel fsync.
func (reader *Reader) ReadQuotaSnapshot(ctx context.Context, after Cursor, limit int, request *SealRequest) (out QuotaSnapshot, resultErr error) {
	defer func() {
		if ctx != nil {
			if contextErr := ctx.Err(); contextErr != nil && !errors.Is(resultErr, contextErr) {
				resultErr = errors.Join(resultErr, contextErr)
			}
		}
		if resultErr != nil {
			out = QuotaSnapshot{}
		}
	}()
	if reader == nil {
		return out, ErrClosed
	}
	if ctx == nil {
		return out, errors.New("quota snapshot requires context")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if reader.quota == nil {
		return out, ErrQuotaRequired
	}
	if limit < 0 || limit > MaxQuotaPageFrames {
		return out, ErrInvalidLimit
	}
	if request != nil {
		copy := *request
		request = &copy
		if err := reader.quota.validateFor(copy); err != nil {
			return out, err
		}
	}
	files := quotaReadPrimitives{FilePrimitives: reader.files, ctx: ctx}
	parent, err := files.Lstat(filepath.Dir(reader.path))
	if err != nil {
		return out, err
	}
	if err = validateOwnedMode(parent, os.ModeDir|0700, true); err != nil {
		return out, err
	}
	before, err := validateSecurePath(files, reader.path)
	if err != nil {
		return out, err
	}
	if before == nil {
		return out, ErrNotFound
	}
	file, err := files.OpenFile(reader.path, os.O_RDONLY, 0)
	if err != nil {
		return out, err
	}
	locked := false
	defer func() {
		if locked {
			resultErr = errors.Join(resultErr, releaseCommitLock(file))
		}
		resultErr = errors.Join(resultErr, file.Close())
	}()
	if err = validateOpenedFile(files, reader.path, before, file); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = acquireCommitLock(file, unix.F_RDLCK, false); err != nil {
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES) {
			return out, ErrReadUnavailable
		}
		return out, err
	}
	locked = true
	info, err := file.Stat()
	if err != nil {
		return out, err
	}
	scan, err := scanQuotaPage(file, *reader.quota, info.Size(), after, limit, limit > 0)
	if err != nil {
		return out, err
	}
	if request != nil && scan.final != nil {
		if err = scan.final.ValidateFor(*request); err != nil {
			return out, err
		}
	}
	if err = file.Sync(); err != nil {
		return out, err
	}
	if err = syncCompletionParent(files, reader.path, parent); err != nil {
		return out, err
	}
	if err = validateOpenedFile(files, reader.path, before, file); err != nil {
		return out, err
	}
	if err = validateCompletionParent(files, reader.path, parent); err != nil {
		return out, err
	}
	final, err := file.Stat()
	if err != nil {
		return out, err
	}
	if final.Size() != info.Size() {
		return out, ErrCorrupt
	}
	out.Frames = scan.frames
	out.Inventory = scan.inventory
	out.EncodedSpoolBytes = uint64(info.Size())
	out.Observation.Header = scan.header
	if scan.truncation != nil {
		copy := *scan.truncation
		out.Observation.Truncation = &copy
	}
	if request != nil && scan.final != nil {
		copy := *scan.final
		out.Observation.Final = &copy
	}
	return out, nil
}

// quotaReadPrimitives adds per-path cancellation while preserving the injected
// and production no-follow boundaries; cleanup remains unconditional.
type quotaReadPrimitives struct {
	FilePrimitives
	ctx context.Context
}

// Lstat checks cancellation before each component in secure path validation.
func (files quotaReadPrimitives) Lstat(path string) (os.FileInfo, error) {
	if err := files.ctx.Err(); err != nil {
		return nil, err
	}
	return files.FilePrimitives.Lstat(path)
}

// OpenFile performs no open after cancellation and wraps each subsequent read.
func (files quotaReadPrimitives) OpenFile(path string, flag int, mode os.FileMode) (File, error) {
	if err := files.ctx.Err(); err != nil {
		return nil, err
	}
	file, err := files.FilePrimitives.OpenFile(path, flag, mode)
	if err != nil {
		return nil, err
	}
	return quotaReadFile{File: file, ctx: files.ctx}, nil
}

// OpenDirectory preserves exact parent authority and makes its checks cancellable.
func (files quotaReadPrimitives) OpenDirectory(path string) (Directory, error) {
	if err := files.ctx.Err(); err != nil {
		return nil, err
	}
	directory, err := files.FilePrimitives.OpenDirectory(path)
	if err != nil {
		return nil, err
	}
	return quotaReadDirectory{Directory: directory, ctx: files.ctx}, nil
}

// quotaReadFile keeps scan, metadata and synchronization on one descriptor.
type quotaReadFile struct {
	File
	ctx context.Context
}

// ReadAt checks cancellation before every bounded scanner read.
func (file quotaReadFile) ReadAt(payload []byte, offset int64) (int, error) {
	if err := file.ctx.Err(); err != nil {
		return 0, err
	}
	return file.File.ReadAt(payload, offset)
}

// Stat checks cancellation before the next descriptor identity/size boundary.
func (file quotaReadFile) Stat() (os.FileInfo, error) {
	if err := file.ctx.Err(); err != nil {
		return nil, err
	}
	return file.File.Stat()
}

// Sync avoids starting fresh durability I/O after cancellation is observed.
func (file quotaReadFile) Sync() error {
	if err := file.ctx.Err(); err != nil {
		return err
	}
	return file.File.Sync()
}

// quotaReadDirectory preserves the captured parent with cancellable durability checks.
type quotaReadDirectory struct {
	Directory
	ctx context.Context
}

// Stat refuses to start another parent identity read after cancellation.
func (directory quotaReadDirectory) Stat() (os.FileInfo, error) {
	if err := directory.ctx.Err(); err != nil {
		return nil, err
	}
	return directory.Directory.Stat()
}

// Sync checks context before parent synchronization, without skipping Close.
func (directory quotaReadDirectory) Sync() error {
	if err := directory.ctx.Err(); err != nil {
		return err
	}
	return directory.Directory.Sync()
}
