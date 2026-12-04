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
)

// decodeLayer copies an uncompressed tar stream into a staging file while calculating its OCI diffID.
func decodeLayer(input io.Reader, stagingTar string) (string, error) {
	output, err := os.OpenFile(stagingTar, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	digest := sha256.New()
	if _, err := io.Copy(io.MultiWriter(output, digest), input); err != nil {
		_ = output.Close()
		return "", err
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		return "", err
	}
	if err := output.Close(); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(digest.Sum(nil)), nil
}

// applyLayer handles every whiteout before normal entries so a marker cannot remove a later same-layer entry.
func applyLayer(rootfs, decodedTar string) error {
	whiteouts, err := layerWhiteouts(decodedTar)
	if err != nil {
		return err
	}
	for _, directory := range whiteouts.opaque {
		if err := applyOpaque(rootfs, directory); err != nil {
			return err
		}
	}
	for _, name := range whiteouts.entries {
		if err := applyWhiteout(rootfs, name); err != nil {
			return err
		}
	}
	input, err := os.Open(decodedTar)
	if err != nil {
		return err
	}
	defer input.Close()
	reader := tar.NewReader(input)
	directories := make(map[string]*tar.Header)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return applyDirectoryHeaders(rootfs, directories)
		}
		if err != nil {
			return fmt.Errorf("%w: read layer tar: %v", ErrInvalidLayer, err)
		}
		if err := validateTarHeader(header); err != nil {
			return err
		}
		name := strings.TrimSuffix(header.Name, "/")
		base := path.Base(name)
		if base == ".wh..wh..opq" {
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			continue
		}
		if header.Typeflag == tar.TypeDir {
			directories[name] = header
		}
		if err := materializeEntry(rootfs, name, header, reader); err != nil {
			return err
		}
	}
}

// materializeEntry applies one validated non-whiteout tar entry without following existing symlinks.
func materializeEntry(rootfs, name string, header *tar.Header, reader io.Reader) error {
	target, err := secureDestination(rootfs, name, true)
	if err != nil {
		return err
	}
	switch header.Typeflag {
	case tar.TypeDir:
		if info, err := os.Lstat(target); err == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				if err := removeTree(target); err != nil {
					return err
				}
				if err := os.Mkdir(target, 0o700); err != nil {
					return err
				}
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(target, 0o700); err != nil {
				return err
			}
		} else {
			return err
		}
		return nil
	case tar.TypeReg, tar.TypeRegA:
		if err := removeTree(target); err != nil {
			return err
		}
		output, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(output, reader); err != nil {
			_ = output.Close()
			return err
		}
		if err := output.Sync(); err != nil {
			_ = output.Close()
			return err
		}
		if err := output.Close(); err != nil {
			return err
		}
		return applyTarOwnershipAndMode(target, header, false)
	case tar.TypeSymlink:
		if err := validateSymlinkTarget(name, header.Linkname); err != nil {
			return err
		}
		if err := removeTree(target); err != nil {
			return err
		}
		if err := os.Symlink(header.Linkname, target); err != nil {
			return err
		}
		return applyTarOwnershipAndMode(target, header, true)
	case tar.TypeLink:
		if err := validateRelativePath(header.Linkname); err != nil {
			return fmt.Errorf("hardlink %q: %w", name, err)
		}
		source, err := secureDestination(rootfs, header.Linkname, false)
		if err != nil {
			return err
		}
		info, err := os.Lstat(source)
		if err != nil {
			return fmt.Errorf("%w: hardlink %q source is unavailable: %v", ErrInvalidLayer, name, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: hardlink %q source is not a regular file", ErrInvalidLayer, name)
		}
		if err := removeTree(target); err != nil {
			return err
		}
		if err := os.Link(source, target); err != nil {
			return err
		}
		return applyTarOwnershipAndMode(target, header, false)
	default:
		return fmt.Errorf("%w: tar entry %q has unsupported type %d", ErrInvalidLayer, header.Name, header.Typeflag)
	}
}

// applyTarOwnershipAndMode preserves tar uid, gid, and permission bits, failing instead of silently dropping ownership.
func applyTarOwnershipAndMode(name string, header *tar.Header, symlink bool) error {
	if err := os.Lchown(name, header.Uid, header.Gid); err != nil {
		return fmt.Errorf("preserve uid/gid for tar entry %q: %w", header.Name, err)
	}
	if symlink {
		return nil
	}
	if err := os.Chmod(name, tarFileMode(header.Mode)); err != nil {
		return fmt.Errorf("preserve mode for tar entry %q: %w", header.Name, err)
	}
	return nil
}

// tarFileMode converts POSIX tar mode bits to the FileMode representation expected by os.Chmod.
func tarFileMode(mode int64) fs.FileMode {
	result := fs.FileMode(mode & 0o777)
	if mode&0o4000 != 0 {
		result |= fs.ModeSetuid
	}
	if mode&0o2000 != 0 {
		result |= fs.ModeSetgid
	}
	if mode&0o1000 != 0 {
		result |= fs.ModeSticky
	}
	return result
}

// applyDirectoryHeaders restores final directory ownership and modes only after all descendants exist.
func applyDirectoryHeaders(rootfs string, directories map[string]*tar.Header) error {
	names := make([]string, 0, len(directories))
	for name := range directories {
		names = append(names, name)
	}
	sort.Slice(names, func(left, right int) bool {
		return strings.Count(names[left], "/") > strings.Count(names[right], "/")
	})
	for _, name := range names {
		target, err := secureDestination(rootfs, name, false)
		if err != nil {
			return err
		}
		info, err := os.Lstat(target)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := applyTarOwnershipAndMode(target, directories[name], false); err != nil {
			return err
		}
	}
	return nil
}

// syncTree synchronizes every regular file and directory below a staging root before publication.
func syncTree(root string) error {
	var directories []string
	err := filepath.WalkDir(root, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			file, err := os.Open(current)
			if err != nil {
				return err
			}
			err = file.Sync()
			closeErr := file.Close()
			if err != nil {
				return err
			}
			return closeErr
		}
		if info.IsDir() {
			directories = append(directories, current)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for index := len(directories) - 1; index >= 0; index-- {
		directory, err := os.Open(directories[index])
		if err != nil {
			return err
		}
		err = directory.Sync()
		closeErr := directory.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
