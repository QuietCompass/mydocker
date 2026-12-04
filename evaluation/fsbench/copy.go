package fsbench

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const copyBufferBytes = 128 << 10

// CopyTreeReference performs the evaluator-owned eager-copy reference with
// sorted traversal, userspace read/write, file and directory synchronization,
// and a no-replace atomic publication. It rejects links and special files.
func CopyTreeReference(source, target string) (result CopyResult, resultErr error) {
	return copyTreeReference(source, target, syncDirectory, MeasureUsage)
}

// copyTreeReference keeps post-publication synchronization and accounting
// injectable for fault tests while the exported contract always uses production hooks.
func copyTreeReference(source, target string, syncParent func(string) error, measureUsage func(string) (Usage, error)) (result CopyResult, resultErr error) {
	started := time.Now()
	canonicalSource, err := requireExistingDirectory(source, false)
	if err != nil {
		return CopyResult{}, err
	}
	parent, base, err := validateNewTarget(target)
	if err != nil {
		return CopyResult{}, err
	}
	targetPath := filepath.Join(parent, base)
	relativeTarget, err := filepath.Rel(canonicalSource, targetPath)
	if err != nil || relativeTarget == "." || (relativeTarget != ".." && !strings.HasPrefix(relativeTarget, ".."+string(filepath.Separator))) {
		return CopyResult{}, errors.New("copy target must be outside the source tree")
	}

	temporary, err := os.MkdirTemp(parent, "."+base+".fsbench-copy-")
	if err != nil {
		return CopyResult{}, errors.New("cannot create evaluator-owned copy staging directory")
	}
	published := false
	defer func() {
		if !published {
			removeErr := os.RemoveAll(temporary)
			if _, statErr := os.Lstat(temporary); !errors.Is(statErr, os.ErrNotExist) {
				removeErr = errors.Join(removeErr, errors.New("copy staging directory still exists after cleanup"))
			}
			if removeErr == nil {
				removeErr = syncDirectory(parent)
			}
			if removeErr != nil {
				resultErr = errors.Join(resultErr, safeError("copy staging cleanup", removeErr))
			}
		}
	}()

	records, directoryModes, err := copyRegularTree(canonicalSource, temporary)
	if err != nil {
		return CopyResult{}, err
	}
	if err := finalizeCopiedDirectories(temporary, directoryModes); err != nil {
		return CopyResult{}, err
	}
	if err := renameNoReplace(temporary, targetPath); err != nil {
		return CopyResult{}, err
	}
	published = true
	if err := syncParent(parent); err != nil {
		return CopyResult{}, safeError("copy parent synchronization", err)
	}
	duration := time.Since(started).Nanoseconds()
	if duration < 0 {
		return CopyResult{}, errors.New("copy monotonic duration is invalid")
	}
	usage, err := measureUsage(targetPath)
	if err != nil {
		return CopyResult{}, err
	}
	return CopyResult{
		SchemaVersion:    CopyResultSchemaVersion,
		Method:           CopyMethod,
		SourceTree:       digestTreeRecords(records),
		DurationNS:       duration,
		DestinationUsage: usage,
	}, nil
}

// copyRegularTree copies every bounded source entry into a private staging
// directory and returns records that bind the bytes read during the copy.
func copyRegularTree(source, staging string) ([]treeRecord, map[string]os.FileMode, error) {
	var records []treeRecord
	directoryModes := make(map[string]os.FileMode)
	seenFiles := make(map[inodeKey]struct{})
	var totalBytes uint64
	err := filepath.Walk(source, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return errors.New("cannot inspect copy source entry")
		}
		if uint64(len(records)) >= MaxCopyTreeEntries {
			return errors.New("copy source contains too many entries")
		}
		relative, err := filepath.Rel(source, path)
		if err != nil || relative == "" || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return errors.New("copy source entry escapes its root")
		}
		destination := staging
		if relative != "." {
			destination = filepath.Join(staging, relative)
		}
		record := treeRecord{relativePath: filepath.ToSlash(relative), mode: info.Mode().Perm()}
		switch {
		case info.IsDir():
			record.kind = "directory"
			directoryModes[relative] = info.Mode().Perm()
			if relative != "." {
				if err := os.Mkdir(destination, 0o700); err != nil {
					return errors.New("cannot create copy destination directory")
				}
			}
		case info.Mode().IsRegular():
			if info.Size() < 0 {
				return errors.New("copy source file has a negative size")
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || stat.Nlink != 1 {
				return errors.New("copy source hard links are not supported")
			}
			key := inodeKey{device: uint64(stat.Dev), inode: stat.Ino}
			if _, exists := seenFiles[key]; exists {
				return errors.New("copy source aliases a regular-file inode")
			}
			seenFiles[key] = struct{}{}
			record.kind = "regular"
			record.size = uint64(info.Size())
			if math.MaxUint64-totalBytes < record.size || totalBytes+record.size > MaxCopyTreeBytes {
				return errors.New("copy source content exceeds the supported bound")
			}
			totalBytes += record.size
			digest, err := copyRegularFile(path, destination, info, stat)
			if err != nil {
				return err
			}
			record.contentDigest = digest
		default:
			return errors.New("copy source contains a symlink or special file")
		}
		records = append(records, record)
		return nil
	})
	if err != nil {
		return nil, nil, safeError("byte-copy reference", err)
	}
	sort.Slice(records, func(left, right int) bool {
		return records[left].relativePath < records[right].relativePath
	})
	return records, directoryModes, nil
}

// copyRegularFile uses explicit read/write loops so the reference cannot be
// silently converted into reflink, hardlink, splice, or copy_file_range.
func copyRegularFile(source, destination string, expected os.FileInfo, expectedStat *syscall.Stat_t) (string, error) {
	fd, err := unix.Open(source, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", errors.New("cannot open copy source file")
	}
	input := os.NewFile(uintptr(fd), "fsbench-copy-source")
	if input == nil {
		_ = unix.Close(fd)
		return "", errors.New("cannot own copy source descriptor")
	}
	defer input.Close()
	output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", errors.New("cannot create copy destination file")
	}
	succeeded := false
	defer func() {
		_ = output.Close()
		if !succeeded {
			_ = os.Remove(destination)
		}
	}()

	hash := sha256.New()
	buffer := make([]byte, copyBufferBytes)
	var copied uint64
	for {
		read, readErr := input.Read(buffer)
		if read > 0 {
			if math.MaxUint64-copied < uint64(read) {
				return "", errors.New("copy byte count overflows")
			}
			if _, err := hash.Write(buffer[:read]); err != nil {
				return "", errors.New("cannot hash copied bytes")
			}
			if err := writeAll(output, buffer[:read]); err != nil {
				return "", errors.New("cannot write copy destination file")
			}
			copied += uint64(read)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return "", errors.New("cannot read copy source file")
		}
		if read == 0 {
			return "", errors.New("copy source made no read progress")
		}
	}
	if expected.Size() < 0 || copied != uint64(expected.Size()) {
		return "", errors.New("copy source size changed")
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || uint64(after.Dev) != uint64(expectedStat.Dev) || after.Ino != expectedStat.Ino || after.Size != expected.Size() || after.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", errors.New("copy source identity changed")
	}
	if err := output.Chmod(expected.Mode().Perm()); err != nil {
		return "", errors.New("cannot apply copy destination mode")
	}
	if err := output.Sync(); err != nil {
		return "", errors.New("cannot synchronize copy destination file")
	}
	if err := output.Close(); err != nil {
		return "", errors.New("cannot close copy destination file")
	}
	succeeded = true
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

// writeAll persists one userspace buffer through explicit File.Write calls and
// rejects a zero-progress write instead of delegating to kernel copy helpers.
func writeAll(output *os.File, payload []byte) error {
	for len(payload) > 0 {
		written, err := output.Write(payload)
		if err != nil {
			return err
		}
		if written <= 0 || written > len(payload) {
			return io.ErrShortWrite
		}
		payload = payload[written:]
	}
	return nil
}

// finalizeCopiedDirectories applies source permission bits after child creation
// and synchronizes deepest directories before their parents.
func finalizeCopiedDirectories(staging string, modes map[string]os.FileMode) error {
	relatives := make([]string, 0, len(modes))
	for relative := range modes {
		relatives = append(relatives, relative)
	}
	sort.Slice(relatives, func(left, right int) bool {
		leftDepth := strings.Count(filepath.Clean(relatives[left]), string(filepath.Separator))
		rightDepth := strings.Count(filepath.Clean(relatives[right]), string(filepath.Separator))
		if leftDepth != rightDepth {
			return leftDepth > rightDepth
		}
		return relatives[left] > relatives[right]
	})
	for _, relative := range relatives {
		path := staging
		if relative != "." {
			path = filepath.Join(staging, relative)
		}
		if err := os.Chmod(path, modes[relative].Perm()); err != nil {
			return errors.New("cannot apply copy destination directory mode")
		}
		if err := syncDirectory(path); err != nil {
			return safeError("copy directory synchronization", err)
		}
	}
	return nil
}

// renameNoReplace publishes a complete directory only when the requested name
// remains absent, avoiding rename's ordinary overwrite behavior.
func renameNoReplace(source, target string) error {
	if err := unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return errors.New("target already exists")
		}
		return errors.New("cannot atomically publish directory without replacement")
	}
	return nil
}
