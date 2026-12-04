package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"mydocker/internal/state"
)

// storageLayoutDirectory retains one original configured or fixed directory;
// only stable identity fields are compared, since workloads may change data.
type storageLayoutDirectory struct {
	file    *os.File
	stat    unix.Stat_t
	mountID uint64
}

// storageStartupLayout owns the original directory descriptors across existing
// storage construction and recovery discovery. It never authorizes data cleanup.
// Fresh initialization remains an explicit compatibility branch of the opener.
type storageStartupLayout struct {
	mu            sync.Mutex
	directories   []storageLayoutDirectory
	existing      bool
	closed        bool
	confirmed     bool
	syncDirectory func(*os.File) error
	inventories   []storageStartupInventory
}

// storageStartupInventory binds a validated component inventory to its first
// digest. Reading it again may reject drift but cannot replace the original.
type storageStartupInventory struct {
	name     string
	original string
	read     func(context.Context) (string, error)
}

// storageLayoutPaths enumerates the fixed image-to-process layout in parent-
// before-child order, preserving separate image and transient runtime roots.
func storageLayoutPaths(config daemonConfig) []string {
	paths := []string{config.imageRoot}
	for _, child := range []string{"content", "content/blobs", "content/blobs/sha256", "content/staging", "unpacked", "unpacked/chains", "unpacked/.staging", "snapshots", ".staging", ".intents"} {
		paths = append(paths, filepath.Join(config.imageRoot, child))
	}
	paths = append(paths, config.runtimeRoot)
	for _, child := range []string{"mounts", "mounts/targets", "mounts/intents", "bundles", "bundles/published", "bundles/staging"} {
		paths = append(paths, filepath.Join(config.runtimeRoot, child))
	}
	return paths
}

// discoverStorageStartupLayout classifies the whole configured storage layout
// before any component initializer. A partial existing layout is never repaired.
// Empty roots plus absent state references permit the historical fresh branch;
// these facts cannot distinguish a fresh root from an entirely erased history.
func discoverStorageStartupLayout(ctx context.Context, store state.Store, config daemonConfig) (result *storageStartupLayout, resultErr error) {
	if config.imageRoot == "" {
		return nil, nil
	}
	if ctx == nil || store == nil {
		return nil, errors.New("storage startup requires context and durable state")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	layout := &storageStartupLayout{syncDirectory: (*os.File).Sync}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, layout.Close())
		}
	}()
	var missing []string
	for _, path := range storageLayoutPaths(config) {
		entry, err := openStorageLayoutDirectory(path)
		if err != nil {
			if (path != config.imageRoot && path != config.runtimeRoot) && errors.Is(err, os.ErrNotExist) {
				missing = append(missing, path)
				continue
			}
			return nil, fmt.Errorf("open image-root/runtime-root storage layout %s: %w", path, err)
		}
		layout.directories = append(layout.directories, entry)
		if path != config.imageRoot && path != config.runtimeRoot {
			layout.existing = true
		}
	}
	if layout.existing {
		if len(missing) != 0 {
			return nil, fmt.Errorf("existing storage layout is incomplete; refusing initialization of %s", missing[0])
		}
	} else {
		if err := layout.requireFreshEmpty(ctx); err != nil {
			return nil, err
		}
		if err := requireUnreferencedFreshStorage(ctx, store); err != nil {
			return nil, err
		}
		if err := layout.requireFreshEmpty(ctx); err != nil {
			return nil, err
		}
	}
	if err := layout.verify(ctx); err != nil {
		return nil, err
	}
	return layout, nil
}

// requireFreshEmpty reopens comparison readers to avoid consumed directory
// offsets, and refuses late names before the first initializer may run.
func (layout *storageStartupLayout) requireFreshEmpty(ctx context.Context) error {
	if layout.existing {
		return errors.New("existing storage cannot be initialized as fresh")
	}
	if err := layout.verify(ctx); err != nil {
		return err
	}
	for _, original := range layout.directories {
		current, err := openStorageLayoutDirectory(original.file.Name())
		if err != nil {
			return err
		}
		names, readErr := current.file.Readdirnames(1)
		closeErr := current.file.Close()
		if len(names) != 0 {
			return errors.Join(fmt.Errorf("storage initialization requires an empty root: %s", original.file.Name()), closeErr)
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return errors.Join(readErr, closeErr)
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return layout.verify(ctx)
}

// bindInventory captures one production component before host discovery. The
// later synchronization gate consumes only this same first inventory digest.
func (layout *storageStartupLayout) bindInventory(ctx context.Context, name string, read func(context.Context) (string, error)) error {
	if layout == nil || !layout.existing || layout.closed || name == "" || read == nil {
		return errors.New("invalid existing storage inventory binding")
	}
	digest, err := read(ctx)
	if err != nil {
		return fmt.Errorf("discover original %s inventory: %w", name, err)
	}
	if len(digest) != 64 {
		return errors.New("storage recovery inventory lacks a SHA256 digest")
	}
	layout.inventories = append(layout.inventories, storageStartupInventory{name: name, original: digest, read: read})
	return layout.verify(ctx)
}

// requireUnreferencedFreshStorage refuses to initialize absent storage while
// persistent images, image-backed Attempts, workspaces or active image intent
// still require the original graph. Terminal historical responses alone do not.
func requireUnreferencedFreshStorage(ctx context.Context, store state.Store) error {
	if err := requireImageStartupConfiguration(ctx, store, false); err != nil {
		return fmt.Errorf("cannot initialize fresh storage with retained image state: %w", err)
	}
	return store.View(ctx, func(reader state.Reader) error {
		workspaces, err := reader.ListWorkspaces("")
		if err != nil {
			return err
		}
		attachments, err := reader.ListWorkspaceAttachments()
		if err != nil {
			return err
		}
		if len(workspaces) != 0 || len(attachments) != 0 {
			return errors.New("cannot initialize fresh storage with retained Workspace state")
		}
		sandboxes, err := reader.ListSandboxes()
		if err != nil {
			return err
		}
		for _, sandbox := range sandboxes {
			attempts, err := reader.ListContainerAttempts(sandbox.Sandbox.ID)
			if err != nil {
				return err
			}
			for _, attempt := range attempts {
				if attempt.ContainerAttempt.Container.Spec.ImageDigest != "" {
					return errors.New("cannot initialize fresh storage with an image-backed Attempt")
				}
			}
		}
		return nil
	})
}

// openStorageLayoutDirectory walks absolute names without symlinks and retains
// an exact owner-only directory plus its native mount identity; it never writes.
func openStorageLayoutDirectory(path string) (result storageLayoutDirectory, resultErr error) {
	if path == "/" || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, '\x00') {
		return result, errors.New("storage directory requires a clean absolute non-root path")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return result, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		closeErr := unix.Close(fd)
		if openErr != nil || closeErr != nil {
			if openErr == nil {
				closeErr = errors.Join(closeErr, unix.Close(next))
			}
			return result, errors.Join(openErr, closeErr)
		}
		fd = next
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, file.Close())
		}
	}()
	if err := unix.Fstat(fd, &result.stat); err != nil {
		return result, err
	}
	if result.stat.Mode != unix.S_IFDIR|0o700 || result.stat.Uid != uint32(os.Geteuid()) {
		return result, errors.New("storage directory must be exact 0700 and daemon-owned")
	}
	var extended unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_INO|unix.STATX_MNT_ID, &extended); err != nil {
		return result, err
	}
	if extended.Mask&uint32(unix.STATX_INO|unix.STATX_MNT_ID) != uint32(unix.STATX_INO|unix.STATX_MNT_ID) || extended.Ino != result.stat.Ino || extended.Mnt_id == 0 {
		return result, errors.New("storage directory mount identity is unavailable")
	}
	result.file, result.mountID = file, extended.Mnt_id
	return result, nil
}

// verify compares every retained directory with the same named inode and
// mount. Reopened readers are comparison witnesses, never a refreshed baseline.
// Callers serialize it through startup sequencing or the layout mutex.
func (layout *storageStartupLayout) verify(ctx context.Context) error {
	if ctx == nil || layout.closed {
		return errors.New("storage startup layout is unavailable")
	}
	if err := layout.verifyDirectories(ctx); err != nil {
		return err
	}
	for pass := 0; pass < 2; pass++ {
		for index := range layout.inventories {
			if pass == 1 {
				index = len(layout.inventories) - 1 - index
			}
			original := layout.inventories[index]
			current, err := original.read(ctx)
			if err != nil {
				return fmt.Errorf("verify original %s inventory: %w", original.name, err)
			}
			if current != original.original {
				return fmt.Errorf("original %s storage inventory changed", original.name)
			}
		}
	}
	return layout.verifyDirectories(ctx)
}

// verifyDirectories finishes composite checks with native identity reads over
// the retained fixed roots, with no component callbacks or synchronization.
func (layout *storageStartupLayout) verifyDirectories(ctx context.Context) error {
	for _, original := range layout.directories {
		if err := ctx.Err(); err != nil {
			return err
		}
		var held unix.Stat_t
		if err := unix.Fstat(int(original.file.Fd()), &held); err != nil {
			return err
		}
		current, err := openStorageLayoutDirectory(original.file.Name())
		if err != nil {
			return err
		}
		closeErr := current.file.Close()
		for _, observed := range []unix.Stat_t{held, current.stat} {
			if observed.Dev != original.stat.Dev || observed.Ino != original.stat.Ino || observed.Mode != original.stat.Mode || observed.Uid != original.stat.Uid || observed.Gid != original.stat.Gid || current.mountID != original.mountID {
				return errors.Join(errors.New("original storage startup directory changed"), closeErr)
			}
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return ctx.Err()
}

// ConfirmDurability performs the existing constructor's deferred directory
// synchronization only after the caller's complete recovery discovery. Each Sync
// uses an original FD and is bracketed by original identity checks. Partial Sync
// effects remain on error; successful repeats do not issue another Sync.
func (layout *storageStartupLayout) ConfirmDurability(ctx context.Context) error {
	if layout == nil {
		return nil
	}
	layout.mu.Lock()
	defer layout.mu.Unlock()
	if err := layout.verify(ctx); err != nil {
		return err
	}
	if layout.confirmed || !layout.existing {
		return nil
	}
	if layout.syncDirectory == nil {
		return errors.New("storage directory synchronizer is unavailable")
	}
	for index := len(layout.directories) - 1; index >= 0; index-- {
		if err := layout.verify(ctx); err != nil {
			return err
		}
		if err := layout.syncDirectory(layout.directories[index].file); err != nil {
			return err
		}
		if err := layout.verify(ctx); err != nil {
			return err
		}
	}
	layout.confirmed = true
	return nil
}

// Close releases all owned directory descriptors in reverse order. It is safe
// after failed opening or successful confirmation and never removes resources.
func (layout *storageStartupLayout) Close() error {
	if layout == nil {
		return nil
	}
	layout.mu.Lock()
	defer layout.mu.Unlock()
	if layout.closed {
		return nil
	}
	layout.closed = true
	var result error
	for index := len(layout.directories) - 1; index >= 0; index-- {
		result = errors.Join(result, layout.directories[index].file.Close())
	}
	return result
}
