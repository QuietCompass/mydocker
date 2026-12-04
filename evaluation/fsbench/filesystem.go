package fsbench

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

type inodeKey struct {
	device uint64
	inode  uint64
}

type treeRecord struct {
	relativePath  string
	kind          string
	mode          os.FileMode
	size          uint64
	contentDigest string
}

// MeasureUsage scans one caller-selected tree with lstat, counts hard-linked
// objects once, never follows symlinks, and returns no host pathname.
func MeasureUsage(root string) (Usage, error) {
	canonical, err := requireExistingDirectory(root, false)
	if err != nil {
		return Usage{}, err
	}
	usage := Usage{SchemaVersion: UsageSchemaVersion, Method: UsageMethod}
	seen := make(map[inodeKey]struct{})
	err = filepath.Walk(canonical, func(_ string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return errors.New("cannot inspect filesystem usage entry")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Blocks < 0 || info.Size() < 0 {
			return errors.New("filesystem usage metadata is unavailable")
		}
		key := inodeKey{device: uint64(stat.Dev), inode: stat.Ino}
		if _, exists := seen[key]; exists {
			return nil
		}
		seen[key] = struct{}{}
		allocated := uint64(stat.Blocks)
		if allocated > math.MaxUint64/512 {
			return errors.New("filesystem allocated-byte count overflows")
		}
		allocated *= 512
		apparent := uint64(info.Size())
		if math.MaxUint64-usage.AllocatedBytes < allocated || math.MaxUint64-usage.ApparentBytes < apparent || usage.Inodes == math.MaxUint64 {
			return errors.New("filesystem usage total overflows")
		}
		usage.AllocatedBytes += allocated
		usage.ApparentBytes += apparent
		usage.Inodes++
		return nil
	})
	if err != nil {
		return Usage{}, safeError("filesystem usage scan", err)
	}
	return usage, nil
}

// TreeDigest computes the canonical content-and-mode identity for a tree made
// only of directories and regular files, without retaining its host root.
func TreeDigest(root string) (Digest, error) {
	canonical, err := requireExistingDirectory(root, false)
	if err != nil {
		return Digest{}, err
	}
	records, err := readTreeRecords(canonical)
	if err != nil {
		return Digest{}, err
	}
	return digestTreeRecords(records), nil
}

// readTreeRecords reads a bounded, sorted directory/regular-file tree and
// hashes file content exactly once for deterministic fixture verification.
func readTreeRecords(root string) ([]treeRecord, error) {
	var records []treeRecord
	var totalBytes uint64
	err := filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return errors.New("cannot inspect tree entry")
		}
		if uint64(len(records)) >= MaxCopyTreeEntries {
			return errors.New("tree contains too many entries")
		}
		relative, err := filepath.Rel(root, path)
		if err != nil || relative == "" || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return errors.New("tree entry escapes its root")
		}
		relative = filepath.ToSlash(relative)
		record := treeRecord{relativePath: relative, mode: info.Mode().Perm()}
		switch {
		case info.IsDir():
			record.kind = "directory"
		case info.Mode().IsRegular():
			if info.Size() < 0 {
				return errors.New("tree file has a negative size")
			}
			record.kind = "regular"
			record.size = uint64(info.Size())
			if math.MaxUint64-totalBytes < record.size || totalBytes+record.size > MaxCopyTreeBytes {
				return errors.New("tree content exceeds the supported bound")
			}
			totalBytes += record.size
			digest, err := digestRegularFile(path, record.size)
			if err != nil {
				return err
			}
			record.contentDigest = digest
		default:
			return errors.New("tree contains a symlink or special file")
		}
		records = append(records, record)
		return nil
	})
	if err != nil {
		return nil, safeError("tree digest", err)
	}
	sort.Slice(records, func(left, right int) bool {
		return records[left].relativePath < records[right].relativePath
	})
	return records, nil
}

// digestRegularFile hashes exactly the expected number of bytes and rejects a
// concurrent size change before returning a tree identity component.
func digestRegularFile(path string, expectedSize uint64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot open tree file")
	}
	hash := sha256.New()
	written, copyErr := io.Copy(hash, io.LimitReader(file, int64(expectedSize)+1))
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil || written < 0 || uint64(written) != expectedSize {
		return "", errors.New("tree file changed while hashing")
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

// digestTreeRecords serializes an unambiguous mtree-sha256-v1 stream and binds
// type, slash-normalized relative path, permission bits, size, and file digest.
func digestTreeRecords(records []treeRecord) Digest {
	hash := sha256.New()
	writer := bufio.NewWriter(hash)
	_, _ = writer.WriteString(TreeDigestMethod)
	_ = writer.WriteByte(0)
	for _, record := range records {
		_, _ = writer.WriteString(record.kind)
		_ = writer.WriteByte(0)
		_, _ = writer.WriteString(record.relativePath)
		_ = writer.WriteByte(0)
		_, _ = writer.WriteString(fmt.Sprintf("%04o", record.mode.Perm()))
		_ = writer.WriteByte(0)
		_, _ = writer.WriteString(strconv.FormatUint(record.size, 10))
		_ = writer.WriteByte(0)
		_, _ = writer.WriteString(record.contentDigest)
		_ = writer.WriteByte(0)
	}
	_ = writer.Flush()
	return Digest{Method: TreeDigestMethod, SHA256: "sha256:" + hex.EncodeToString(hash.Sum(nil))}
}

// requireExistingDirectory canonicalizes an absolute clean path, rejects every
// symlink component, and optionally requires the directory to be empty.
func requireExistingDirectory(path string, requireEmpty bool) (string, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("directory must be an absolute clean path")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return "", errors.New("directory must exist without symlink components")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("directory must be a real directory")
	}
	if requireEmpty {
		directory, err := os.Open(path)
		if err != nil {
			return "", errors.New("cannot inspect workload directory")
		}
		_, readErr := directory.Readdirnames(1)
		closeErr := directory.Close()
		if readErr == nil || (!errors.Is(readErr, io.EOF)) || closeErr != nil {
			return "", errors.New("workload directory must be empty and readable")
		}
	}
	return path, nil
}

// validateNewTarget checks the target and its real parent without creating or
// deleting any path, leaving no overwrite window to callers.
func validateNewTarget(target string) (string, string, error) {
	if target == "" || !filepath.IsAbs(target) || filepath.Clean(target) != target || target == string(filepath.Separator) {
		return "", "", errors.New("target must be a non-root absolute clean path")
	}
	parent := filepath.Dir(target)
	canonicalParent, err := requireExistingDirectory(parent, false)
	if err != nil {
		return "", "", errors.New("target parent must be a real directory")
	}
	if _, err := os.Lstat(target); err == nil {
		return "", "", errors.New("target already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", "", errors.New("target availability cannot be verified")
	}
	return canonicalParent, filepath.Base(target), nil
}

// syncDirectory durably records directory entries without exposing its path in errors.
func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return errors.New("cannot open directory for synchronization")
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		return errors.New("cannot synchronize directory")
	}
	return nil
}
