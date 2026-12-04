package unpack

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// DeriveChainID hashes the ordered parent-chain and uncompressed layer identity
// used by unpackers and their callers to verify every returned chain step.
func DeriveChainID(parentID, diffID string) (string, error) {
	if parentID != "" && !validSHA256Digest(parentID) {
		return "", fmt.Errorf("parent chain ID %q must be a sha256 digest", parentID)
	}
	if !validSHA256Digest(diffID) {
		return "", fmt.Errorf("diff ID %q must be a sha256 digest", diffID)
	}
	if parentID == "" {
		return diffID, nil
	}
	digest := sha256.Sum256([]byte(parentID + " " + diffID))
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

// copyTree clones a managed rootfs without following symlinks and retains hard-link relationships.
func copyTree(source, destination string) error {
	linked := make(map[[2]uint64]string)
	return filepath.WalkDir(source, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, current)
		if err != nil || relative == "." {
			return err
		}
		if err := validateRelativePath(filepath.ToSlash(relative)); err != nil {
			return err
		}
		target, err := secureDestination(destination, filepath.ToSlash(relative), false)
		if err != nil {
			return err
		}
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		switch mode := info.Mode(); {
		case mode.IsDir():
			if err := os.Mkdir(target, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
			return applyOwnershipAndMode(target, info, false)
		case mode.IsRegular():
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return errors.New("regular file lacks unix identity")
			}
			key := [2]uint64{uint64(stat.Dev), uint64(stat.Ino)}
			if first, found := linked[key]; found {
				return os.Link(first, target)
			}
			if err := copyRegularFile(current, target, info.Mode().Perm()); err != nil {
				return err
			}
			linked[key] = target
			return applyOwnershipAndMode(target, info, false)
		case mode&os.ModeSymlink != 0:
			link, linkErr := os.Readlink(current)
			if linkErr != nil {
				return linkErr
			}
			if err := validateSymlinkTarget(filepath.ToSlash(relative), link); err != nil {
				return err
			}
			if err := os.Symlink(link, target); err != nil {
				return err
			}
			return applyOwnershipAndMode(target, info, true)
		default:
			return fmt.Errorf("parent rootfs contains unsupported file type %s", mode.String())
		}
	})
}

// copyRegularFile copies one regular source using exclusive destination creation.
func copyRegularFile(source, destination string, mode fs.FileMode) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(output, input); err != nil {
		_ = output.Close()
		return err
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		return err
	}
	return output.Close()
}

// applyOwnershipAndMode preserves a tar or parent entry's Unix owner and permission bits.
func applyOwnershipAndMode(name string, info fs.FileInfo, symlink bool) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("file lacks unix ownership identity")
	}
	if err := os.Lchown(name, int(stat.Uid), int(stat.Gid)); err != nil {
		return fmt.Errorf("preserve uid/gid for %q: %w", name, err)
	}
	if symlink {
		return nil
	}
	if err := os.Chmod(name, modeBits(info.Mode())); err != nil {
		return fmt.Errorf("preserve mode for %q: %w", name, err)
	}
	return nil
}

// modeBits returns the permission and special mode bits that Unix filesystems persist for an inode.
func modeBits(mode fs.FileMode) fs.FileMode {
	return mode & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
}

// validateRelativePath rejects tar and internal paths that could traverse out of a managed root.
func validateRelativePath(name string) error {
	if name == "" || strings.ContainsRune(name, '\x00') || path.IsAbs(name) {
		return fmt.Errorf("%w: unsafe relative path %q", ErrInvalidLayer, name)
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != name {
		return fmt.Errorf("%w: unsafe relative path %q", ErrInvalidLayer, name)
	}
	return nil
}

// validateSymlinkTarget rejects links that would resolve outside the rootfs when evaluated from their entry.
func validateSymlinkTarget(entryName, target string) error {
	if target == "" || strings.ContainsRune(target, '\x00') || path.IsAbs(target) {
		return fmt.Errorf("%w: unsafe symlink target %q", ErrInvalidLayer, target)
	}
	resolved := path.Clean(path.Join(path.Dir(entryName), target))
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return fmt.Errorf("%w: symlink target %q escapes rootfs", ErrInvalidLayer, target)
	}
	return nil
}

// secureDestination resolves a relative target while rejecting any symlink ancestor already present in the rootfs.
func secureDestination(root, relative string, createParents bool) (string, error) {
	if err := validateRelativePath(relative); err != nil {
		return "", err
	}
	components := strings.Split(filepath.FromSlash(relative), string(filepath.Separator))
	current := root
	for index, component := range components[:len(components)-1] {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) && createParents {
			if err := os.Mkdir(current, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return "", err
			}
			continue
		}
		if err != nil {
			return "", err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: path ancestor %q is not a real directory", ErrInvalidLayer, strings.Join(components[:index+1], "/"))
		}
	}
	return filepath.Join(root, filepath.FromSlash(relative)), nil
}

// removeTree removes an owned filesystem entry without following a symlink.
func removeTree(name string) error {
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return os.Remove(name)
	}
	entries, err := os.ReadDir(name)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := removeTree(filepath.Join(name, entry.Name())); err != nil {
			return err
		}
	}
	return os.Remove(name)
}

// applyOpaque removes every child of a real directory before layer entries are applied.
func applyOpaque(root, directory string) error {
	target := root
	if directory != "." {
		var err error
		target, err = secureDestination(root, directory, true)
		if err != nil {
			return err
		}
	}
	info, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return os.Mkdir(target, 0o700)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: opaque whiteout parent %q is not a real directory", ErrInvalidLayer, directory)
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := removeTree(filepath.Join(target, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

// applyWhiteout removes the lower-layer target selected by one ordinary OCI whiteout entry.
func applyWhiteout(root, entryName string) error {
	directory, base := path.Split(entryName)
	if !strings.HasPrefix(base, ".wh.") || base == ".wh..wh..opq" {
		return fmt.Errorf("%w: invalid whiteout entry %q", ErrInvalidLayer, entryName)
	}
	whiteoutTarget := strings.TrimPrefix(base, ".wh.")
	if whiteoutTarget == "" || whiteoutTarget == "." || whiteoutTarget == ".." {
		return fmt.Errorf("%w: invalid whiteout target in %q", ErrInvalidLayer, entryName)
	}
	targetName := path.Join(directory, whiteoutTarget)
	if err := validateRelativePath(targetName); err != nil {
		return err
	}
	target, err := secureDestination(root, targetName, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return removeTree(target)
}

// layerWhiteoutSet records deletions that must occur before any ordinary tar entry is materialized.
type layerWhiteoutSet struct {
	opaque  []string
	entries []string
}

// layerWhiteouts scans a decoded tar stream and validates OCI whiteout markers before filesystem mutation.
func layerWhiteouts(source string) (layerWhiteoutSet, error) {
	input, err := os.Open(source)
	if err != nil {
		return layerWhiteoutSet{}, err
	}
	defer input.Close()
	reader := tar.NewReader(input)
	opaque := make(map[string]struct{})
	entries := make(map[string]struct{})
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return layerWhiteoutSet{}, fmt.Errorf("%w: read layer tar: %v", ErrInvalidLayer, err)
		}
		if err := validateTarHeader(header); err != nil {
			return layerWhiteoutSet{}, err
		}
		name := strings.TrimSuffix(header.Name, "/")
		base := path.Base(name)
		if !strings.HasPrefix(base, ".wh.") {
			continue
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA || header.Size != 0 {
			return layerWhiteoutSet{}, fmt.Errorf("%w: whiteout entry %q must be an empty regular file", ErrInvalidLayer, header.Name)
		}
		if base == ".wh..wh..opq" {
			opaque[path.Dir(name)] = struct{}{}
			continue
		}
		whiteoutTarget := strings.TrimPrefix(base, ".wh.")
		if whiteoutTarget == "" || whiteoutTarget == "." || whiteoutTarget == ".." {
			return layerWhiteoutSet{}, fmt.Errorf("%w: whiteout entry %q has an empty target", ErrInvalidLayer, header.Name)
		}
		entries[name] = struct{}{}
	}
	result := layerWhiteoutSet{opaque: make([]string, 0, len(opaque)), entries: make([]string, 0, len(entries))}
	for directory := range opaque {
		result.opaque = append(result.opaque, directory)
	}
	for name := range entries {
		result.entries = append(result.entries, name)
	}
	sort.Strings(result.opaque)
	sort.Strings(result.entries)
	return result, nil
}

// validateTarHeader rejects unsupported tar encodings, device objects, xattrs, and unsafe entry names before mutation.
func validateTarHeader(header *tar.Header) error {
	name := strings.TrimSuffix(header.Name, "/")
	if err := validateRelativePath(name); err != nil {
		return err
	}
	if header.Uid < 0 || header.Gid < 0 {
		return fmt.Errorf("%w: tar entry %q has negative uid or gid", ErrInvalidLayer, header.Name)
	}
	if header.Mode < 0 || header.Mode&^0o7777 != 0 {
		return fmt.Errorf("%w: tar entry %q has unsupported mode %o", ErrInvalidLayer, header.Name, header.Mode)
	}
	if len(header.Xattrs) != 0 {
		return fmt.Errorf("%w: tar entry %q contains unsupported xattrs", ErrInvalidLayer, header.Name)
	}
	for key := range header.PAXRecords {
		switch key {
		case "path", "linkpath", "size", "uid", "gid":
		default:
			return fmt.Errorf("%w: tar entry %q contains unsupported PAX attribute %q", ErrInvalidLayer, header.Name, key)
		}
	}
	switch header.Typeflag {
	case tar.TypeReg, tar.TypeRegA, tar.TypeDir, tar.TypeSymlink, tar.TypeLink:
		return nil
	default:
		return fmt.Errorf("%w: tar entry %q has unsupported type %d", ErrInvalidLayer, header.Name, header.Typeflag)
	}
}
