package unpack

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// chainMetadata is the versioned durable proof that a published chain was fully materialized and verified.
type chainMetadata struct {
	SchemaVersion  uint32 `json:"schema_version"`
	ID             string `json:"id"`
	ParentID       string `json:"parent_id,omitempty"`
	DiffID         string `json:"diff_id"`
	DescriptorID   string `json:"descriptor_id"`
	DescriptorSize int64  `json:"descriptor_size"`
	MediaType      string `json:"media_type"`
	RootFSHash     string `json:"rootfs_sha256"`
	Checksum       string `json:"checksum"`
}

// metadataChecksum calculates the canonical metadata digest without incorporating its own checksum field.
func metadataChecksum(metadata chainMetadata) (string, error) {
	metadata.Checksum = ""
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// writeMetadata atomically writes and synchronizes one staging metadata record before chain publication.
func writeMetadata(staging string, metadata chainMetadata) error {
	checksum, err := metadataChecksum(metadata)
	if err != nil {
		return err
	}
	metadata.Checksum = checksum
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(staging, "metadata.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// readMetadata loads one strictly bounded published metadata file and verifies its self-checksum.
func readMetadata(chainPath string) (chainMetadata, error) {
	name := filepath.Join(chainPath, "metadata.json")
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return chainMetadata{}, ErrNotFound
	}
	if err != nil {
		return chainMetadata{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || info.Size() > 64<<10 {
		return chainMetadata{}, fmt.Errorf("%w: metadata is not a private bounded regular file", ErrCorrupt)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || stat.Nlink != 1 {
		return chainMetadata{}, fmt.Errorf("%w: metadata has an unsafe identity", ErrCorrupt)
	}
	file, err := os.Open(name)
	if err != nil {
		return chainMetadata{}, err
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return chainMetadata{}, err
	}
	if !os.SameFile(info, openedInfo) {
		return chainMetadata{}, fmt.Errorf("%w: metadata is not a bounded regular file", ErrCorrupt)
	}
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	var metadata chainMetadata
	if err := decoder.Decode(&metadata); err != nil {
		return chainMetadata{}, fmt.Errorf("%w: decode metadata: %v", ErrCorrupt, err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return chainMetadata{}, fmt.Errorf("%w: metadata contains additional values", ErrCorrupt)
	}
	expected, err := metadataChecksum(metadata)
	if err != nil || metadata.Checksum != expected || !validMetadata(metadata) {
		return chainMetadata{}, fmt.Errorf("%w: metadata checksum or identity is invalid", ErrCorrupt)
	}
	return metadata, nil
}

// validMetadata checks every persisted identity before it is used to authorize a managed chain path.
func validMetadata(metadata chainMetadata) bool {
	if metadata.SchemaVersion != metadataSchemaVersion || !validSHA256Digest(metadata.ID) ||
		(metadata.ParentID != "" && !validSHA256Digest(metadata.ParentID)) || !validSHA256Digest(metadata.DiffID) ||
		!validSHA256Digest(metadata.DescriptorID) || metadata.DescriptorSize < 0 || !validSHA256Digest(metadata.RootFSHash) ||
		metadata.MediaType == "" || len(metadata.MediaType) > 256 {
		return false
	}
	derived, err := DeriveChainID(metadata.ParentID, metadata.DiffID)
	return err == nil && derived == metadata.ID
}

// rootfsHash builds a deterministic filesystem manifest that detects changed names, ownership, modes, links, and regular-file bytes.
func rootfsHash(root string) (string, error) {
	digest := sha256.New()
	hardlinks := make(map[[2]uint64]string)
	err := filepath.WalkDir(root, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		if relative == "." {
			return nil
		}
		if err := validateRelativePath(filepath.ToSlash(relative)); err != nil {
			return err
		}
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("managed rootfs entry lacks unix identity")
		}
		kind := ""
		switch {
		case info.IsDir():
			kind = "d"
		case info.Mode().IsRegular():
			kind = "f"
		case info.Mode()&os.ModeSymlink != 0:
			kind = "l"
		default:
			return fmt.Errorf("managed rootfs contains unsupported type %s", info.Mode())
		}
		if _, err := fmt.Fprintf(digest, "%s\x00%s\x00%o\x00%d\x00%d\x00%d\x00", kind, filepath.ToSlash(relative), modeBits(info.Mode()), stat.Uid, stat.Gid, info.Size()); err != nil {
			return err
		}
		if kind == "l" {
			link, err := os.Readlink(current)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(digest, "%s\x00", link); err != nil {
				return err
			}
		}
		if kind == "f" {
			key := [2]uint64{uint64(stat.Dev), uint64(stat.Ino)}
			if first, found := hardlinks[key]; found {
				_, err := fmt.Fprintf(digest, "hardlink\x00%s\x00", first)
				return err
			}
			hardlinks[key] = filepath.ToSlash(relative)
			file, err := os.Open(current)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(digest, file)
			closeErr := file.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(digest.Sum(nil)), nil
}

// rootfsUsage walks one verified rootfs without following symlinks and counts
// each Unix inode once so hard links do not inflate apparent or allocated bytes.
func rootfsUsage(ctx context.Context, root string) (Usage, error) {
	usage := Usage{}
	seen := make(map[[2]uint64]struct{})
	err := filepath.WalkDir(root, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := contextError(ctx); err != nil {
			return err
		}
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Size < 0 || stat.Blocks < 0 {
			return fmt.Errorf("%w: rootfs entry has invalid Unix usage metadata", ErrCorrupt)
		}
		key := [2]uint64{uint64(stat.Dev), uint64(stat.Ino)}
		if _, duplicate := seen[key]; duplicate {
			return nil
		}
		seen[key] = struct{}{}
		apparent := uint64(stat.Size)
		blocks := uint64(stat.Blocks)
		if blocks > math.MaxUint64/512 {
			return fmt.Errorf("%w: allocated-byte accounting overflow", ErrCorrupt)
		}
		allocated := blocks * 512
		if usage.ApparentBytes > math.MaxUint64-apparent || usage.AllocatedBytes > math.MaxUint64-allocated || usage.Inodes == math.MaxUint64 {
			return fmt.Errorf("%w: rootfs usage accounting overflow", ErrCorrupt)
		}
		usage.ApparentBytes += apparent
		usage.AllocatedBytes += allocated
		usage.Inodes++
		return nil
	})
	if err != nil {
		return Usage{}, err
	}
	if usage.Inodes == 0 {
		return Usage{}, fmt.Errorf("%w: rootfs usage omitted its managed root", ErrCorrupt)
	}
	return usage, nil
}

// chainFromMetadata exposes a caller-safe published-chain description without leaking staging paths.
func chainFromMetadata(chainPath string, metadata chainMetadata) Chain {
	return Chain{ID: metadata.ID, ParentID: metadata.ParentID, DiffID: metadata.DiffID,
		DescriptorID: metadata.DescriptorID, DescriptorSize: metadata.DescriptorSize,
		MediaType: metadata.MediaType, RootFS: filepath.Join(chainPath, "rootfs")}
}

// publishedChildren finds only fully verified children and never treats a directory name as authority.
func (unpacker *FileUnpacker) publishedChildren(ctx context.Context, parentID string) ([]string, error) {
	entries, err := os.ReadDir(unpacker.chainsRoot)
	if err != nil {
		return nil, err
	}
	var children []string
	for _, entry := range entries {
		if !entry.IsDir() || len(entry.Name()) != 64 || !validSHA256Digest("sha256:"+entry.Name()) || strings.ContainsAny(entry.Name(), `/\\`) {
			continue
		}
		chain, err := unpacker.get(ctx, "sha256:"+entry.Name(), make(map[string]struct{}))
		if err != nil {
			continue
		}
		if chain.ParentID == parentID {
			children = append(children, chain.ID)
		}
	}
	sort.Strings(children)
	return children, nil
}
