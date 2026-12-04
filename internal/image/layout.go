package image

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode"

	"golang.org/x/sys/unix"
)

const maximumLayoutIDBytes = 128

// LayoutID is the opaque API identity of one daemon-configured OCI Image Layout.
type LayoutID string

// Validate rejects IDs that cannot safely participate in request fingerprints or catalog keys.
func (id LayoutID) Validate() error {
	value := string(id)
	if value == "" || strings.TrimSpace(value) != value || len(value) > maximumLayoutIDBytes {
		return errors.New("layout ID must be non-empty without surrounding whitespace and no longer than 128 bytes")
	}
	for _, character := range value {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return errors.New("layout ID must not contain whitespace or control characters")
		}
	}
	if strings.ContainsAny(value, "/:") {
		return errors.New("layout ID must not contain a reserved path or action separator")
	}
	return nil
}

// LayoutSource is an owner-verified configured root from which only fd-relative OCI files are opened.
type LayoutSource struct {
	root string
	uid  uint32
	dev  uint64
	ino  uint64
}

// Root returns the configured path for startup diagnostics; API projections must not expose it.
func (source LayoutSource) Root() string {
	return source.root
}

// Catalog resolves opaque layout IDs without accepting caller-supplied host paths.
type Catalog interface {
	Resolve(LayoutID) (LayoutSource, error)
}

// StaticCatalog is the immutable daemon-startup mapping of opaque IDs to trusted layout roots.
type StaticCatalog struct {
	sources map[LayoutID]LayoutSource
}

// NewStaticCatalog validates every configured root before returning an immutable catalog.
// An empty catalog keeps already imported images queryable while rejecting every new source ID.
func NewStaticCatalog(configured map[LayoutID]string) (*StaticCatalog, error) {
	sources := make(map[LayoutID]LayoutSource, len(configured))
	for id, root := range configured {
		if err := id.Validate(); err != nil {
			return nil, fmt.Errorf("layout ID %q: %w", id, err)
		}
		if _, duplicate := sources[id]; duplicate {
			return nil, fmt.Errorf("layout ID %q is duplicated", id)
		}
		source, err := inspectLayoutRoot(root)
		if err != nil {
			return nil, fmt.Errorf("layout ID %q: %w", id, err)
		}
		sources[id] = source
	}
	return &StaticCatalog{sources: sources}, nil
}

// Resolve returns a value copy of one configured source or ErrImageUnavailable for an unknown opaque ID.
func (catalog *StaticCatalog) Resolve(id LayoutID) (LayoutSource, error) {
	if catalog == nil {
		return LayoutSource{}, errors.New("layout catalog is nil")
	}
	if err := id.Validate(); err != nil {
		return LayoutSource{}, err
	}
	source, found := catalog.sources[id]
	if !found {
		return LayoutSource{}, fmt.Errorf("layout ID %q: %w", id, ErrImageUnavailable)
	}
	return source, nil
}

// inspectLayoutRoot requires an existing clean absolute non-root directory
// reached without any symlink component, owned by this daemon, and not writable by peers.
func inspectLayoutRoot(root string) (LayoutSource, error) {
	if root == "" || strings.ContainsRune(root, '\x00') || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == string(filepath.Separator) {
		return LayoutSource{}, fmt.Errorf("%w: layout root must be a clean absolute non-root path", ErrUnsafeLayoutPath)
	}
	rootFD, stat, err := openLayoutRoot(root)
	if err != nil {
		return LayoutSource{}, err
	}
	if closeErr := unix.Close(rootFD); closeErr != nil {
		return LayoutSource{}, fmt.Errorf("%w: close layout root descriptor: %v", ErrUnsafeLayoutPath, closeErr)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || os.FileMode(stat.Mode).Perm()&0o022 != 0 || stat.Uid != uint32(os.Geteuid()) {
		return LayoutSource{}, fmt.Errorf("%w: layout root must be an owner-controlled non-symlink directory", ErrUnsafeLayoutPath)
	}
	return LayoutSource{root: root, uid: stat.Uid, dev: uint64(stat.Dev), ino: stat.Ino}, nil
}

// openLayoutRoot walks from the filesystem root with O_NOFOLLOW so a symlink
// in any configured parent component can never redirect later fd-relative reads.
func openLayoutRoot(root string) (int, unix.Stat_t, error) {
	if root == "" || strings.ContainsRune(root, '\x00') || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == string(filepath.Separator) {
		return -1, unix.Stat_t{}, fmt.Errorf("%w: layout root must be a clean absolute non-root path", ErrUnsafeLayoutPath)
	}
	currentFD, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, unix.Stat_t{}, fmt.Errorf("%w: open layout path root: %v", ErrUnsafeLayoutPath, err)
	}
	for _, component := range strings.Split(strings.TrimPrefix(root, string(filepath.Separator)), string(filepath.Separator)) {
		if component == "" || component == "." || component == ".." {
			_ = unix.Close(currentFD)
			return -1, unix.Stat_t{}, fmt.Errorf("%w: invalid layout root component", ErrUnsafeLayoutPath)
		}
		nextFD, openErr := unix.Openat(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		closeErr := unix.Close(currentFD)
		if openErr != nil {
			return -1, unix.Stat_t{}, fmt.Errorf("%w: layout root contains a symlink or unavailable directory", ErrUnsafeLayoutPath)
		}
		if closeErr != nil {
			_ = unix.Close(nextFD)
			return -1, unix.Stat_t{}, fmt.Errorf("%w: close layout root component: %v", ErrUnsafeLayoutPath, closeErr)
		}
		currentFD = nextFD
	}
	var stat unix.Stat_t
	if err := unix.Fstat(currentFD, &stat); err != nil {
		_ = unix.Close(currentFD)
		return -1, unix.Stat_t{}, fmt.Errorf("%w: inspect opened layout root: %v", ErrUnsafeLayoutPath, err)
	}
	return currentFD, stat, nil
}

// Validate reopens the configured root and proves that its current inode still satisfies the catalog ownership policy.
func (source LayoutSource) Validate() error {
	inspected, err := inspectLayoutRoot(source.root)
	if err != nil {
		return err
	}
	if source.uid != inspected.uid || source.dev != inspected.dev || source.ino != inspected.ino {
		return fmt.Errorf("%w: layout root identity changed", ErrUnsafeLayoutPath)
	}
	return nil
}

// ReadIndex validates the OCI layout marker and returns one extension-tolerant index document.
func (source LayoutSource) ReadIndex(ctx context.Context) (Index, error) {
	marker, err := source.readRegularFile(ctx, []string{"oci-layout"}, 64<<10)
	if err != nil {
		return Index{}, err
	}
	var layout struct {
		ImageLayoutVersion string `json:"imageLayoutVersion"`
	}
	if err := decodeOCIMetadata(marker, &layout); err != nil {
		return Index{}, fmt.Errorf("decode oci-layout: %w", err)
	}
	if layout.ImageLayoutVersion != "1.0.0" {
		return Index{}, fmt.Errorf("%w: unsupported imageLayoutVersion %q", ErrInvalidLayout, layout.ImageLayoutVersion)
	}
	payload, err := source.readRegularFile(ctx, []string{"index.json"}, maximumOCIMetadataBytes)
	if err != nil {
		return Index{}, err
	}
	return ParseIndex(payload)
}

// OpenBlob opens exactly one descriptor-addressed regular file beneath blobs/sha256 without following symlinks.
func (source LayoutSource) OpenBlob(ctx context.Context, descriptor Descriptor) (io.ReadCloser, error) {
	if err := descriptor.validateContent("descriptor"); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	hexDigest := strings.TrimPrefix(descriptor.Digest, "sha256:")
	handle, info, err := source.openRegular([]string{"blobs", "sha256", hexDigest})
	if err != nil {
		return nil, err
	}
	if info.Size() != descriptor.Size {
		return nil, errors.Join(fmt.Errorf("%w: descriptor size %d does not match layout blob size %d", ErrInvalidLayout, descriptor.Size, info.Size()), handle.Close())
	}
	return handle, nil
}

// ReadBlob reads a bounded descriptor after the fd-relative path and descriptor size have been validated.
func (source LayoutSource) ReadBlob(ctx context.Context, descriptor Descriptor, maximum int64) ([]byte, error) {
	if descriptor.Size > maximum {
		return nil, fmt.Errorf("%w: metadata blob size %d exceeds limit %d", ErrInvalidLayout, descriptor.Size, maximum)
	}
	handle, err := source.OpenBlob(ctx, descriptor)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	payload, err := io.ReadAll(io.LimitReader(handle, maximum+1))
	if err != nil {
		return nil, fmt.Errorf("read OCI blob: %w", err)
	}
	if int64(len(payload)) != descriptor.Size {
		return nil, fmt.Errorf("%w: metadata blob changed while reading", ErrInvalidLayout)
	}
	return payload, nil
}

// readRegularFile reads one bounded fixed layout metadata path after owner and no-symlink verification.
func (source LayoutSource) readRegularFile(ctx context.Context, components []string, maximum int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	handle, info, err := source.openRegular(components)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	if info.Size() < 0 || info.Size() > maximum {
		return nil, fmt.Errorf("%w: layout metadata exceeds %d bytes", ErrInvalidLayout, maximum)
	}
	payload, err := io.ReadAll(io.LimitReader(handle, maximum+1))
	if err != nil {
		return nil, fmt.Errorf("read layout metadata: %w", err)
	}
	if int64(len(payload)) != info.Size() {
		return nil, fmt.Errorf("%w: layout metadata changed while reading", ErrInvalidLayout)
	}
	return payload, nil
}

// openRegular walks trusted literal components with openat/O_NOFOLLOW and returns an owner-controlled regular file.
func (source LayoutSource) openRegular(components []string) (*os.File, os.FileInfo, error) {
	if err := source.Validate(); err != nil {
		return nil, nil, err
	}
	rootFD, rootStat, err := openLayoutRoot(source.root)
	if err != nil {
		return nil, nil, err
	}
	if uint64(rootStat.Dev) != source.dev || rootStat.Ino != source.ino || rootStat.Uid != source.uid || rootStat.Mode&unix.S_IFMT != unix.S_IFDIR || rootStat.Mode&0o022 != 0 {
		unix.Close(rootFD)
		return nil, nil, fmt.Errorf("%w: opened layout root identity or ownership changed", ErrUnsafeLayoutPath)
	}
	currentFD := rootFD
	for index, component := range components {
		if component == "" || component == "." || component == ".." || strings.ContainsAny(component, "/\x00") {
			unix.Close(currentFD)
			return nil, nil, fmt.Errorf("%w: invalid managed path component", ErrUnsafeLayoutPath)
		}
		flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW
		if index < len(components)-1 {
			flags |= unix.O_DIRECTORY
		}
		nextFD, openErr := unix.Openat(currentFD, component, flags, 0)
		closeErr := unix.Close(currentFD)
		if openErr != nil {
			return nil, nil, fmt.Errorf("%w: open managed layout component: %v", ErrUnsafeLayoutPath, openErr)
		}
		if closeErr != nil {
			unix.Close(nextFD)
			return nil, nil, fmt.Errorf("%w: close traversed layout directory: %v", ErrUnsafeLayoutPath, closeErr)
		}
		currentFD = nextFD
	}
	if len(components) == 0 {
		unix.Close(currentFD)
		return nil, nil, fmt.Errorf("%w: empty managed layout path", ErrUnsafeLayoutPath)
	}
	handle := os.NewFile(uintptr(currentFD), filepath.Join(append([]string{source.root}, components...)...))
	info, err := handle.Stat()
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("inspect layout file: %w", err), handle.Close())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || stat.Uid != source.uid {
		return nil, nil, errors.Join(fmt.Errorf("%w: layout file must be an owner-controlled regular file", ErrUnsafeLayoutPath), handle.Close())
	}
	return handle, info, nil
}

// MarshalCatalogSummary returns only opaque IDs for diagnostics and deliberately omits configured host paths.
func (catalog *StaticCatalog) MarshalCatalogSummary() ([]byte, error) {
	if catalog == nil {
		return nil, errors.New("layout catalog is nil")
	}
	ids := make([]string, 0, len(catalog.sources))
	for id := range catalog.sources {
		ids = append(ids, string(id))
	}
	sort.Strings(ids)
	return json.Marshal(struct {
		LayoutIDs []string `json:"layout_ids"`
	}{LayoutIDs: ids})
}
