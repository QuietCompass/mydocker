//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/sys/unix"
	"mydocker/internal/storagequota"
)

// storageActorFreshManager exposes only the fresh initializer's original
// readback and Close, never allocation or runtime authority.
type storageActorFreshManager interface {
	ObserveOriginal(context.Context) (storagequota.ManagerOriginal, error)
	List(context.Context) ([]storagequota.Allocation, error)
	Close() error
}

// storageActorInitializeOps isolates native identities and initialization from
// ordinary tests. Production callers cannot supply these private adapters.
type storageActorInitializeOps struct {
	root       func() bool
	load       func(string, string) (StorageActorConfig, error)
	open       func(string) (*os.File, error)
	identity   func(*os.File) (quotaPinIdentity, error)
	lock       func(*os.File) error
	close      func(*os.File) error
	static     func(string, string) (*os.File, error)
	self       func(*os.File, string, string) error
	initialize func(context.Context, string, *os.File, storagequota.ManagerConfig) (storageActorFreshManager, error)
}

// InitializeStorageActorNode explicitly creates allocator metadata on an empty
// operator-selected filesystem. It never runs from daemon/Attempt creation,
// never activates an actor and never resumes or removes prior state. SnapshotRoot
// must still be absent; the operator creates that private child only afterward.
func InitializeStorageActorNode(ctx context.Context, configPath, configSHA256 string) error {
	return initializeStorageActorNodeWith(ctx, configPath, configSHA256, storageActorInitializeOps{
		root: func() bool { return os.Geteuid() == 0 && os.Getegid() == 0 }, load: LoadStorageActorConfig,
		open: openQuotaPinRoot, identity: readQuotaPinIdentity,
		lock:  func(file *os.File) error { return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB) },
		close: func(file *os.File) error { return file.Close() }, static: openStorageActorStatic,
		self: verifyStorageActorInitializerSelf,
		initialize: func(ctx context.Context, path string, original *os.File, config storagequota.ManagerConfig) (storageActorFreshManager, error) {
			manager, err := storagequota.InitializeFreshManager(ctx, path, original, config)
			if err != nil {
				return nil, err
			}
			return manager, nil
		},
	})
}

// verifyStorageActorInitializerSelf binds the role to the configured original
// static shim executable; this fixed proc magic link is not operator input.
func verifyStorageActorInitializerSelf(original *os.File, path, digest string) (resultErr error) {
	named, err := openStorageActorStatic(path, digest)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, named.Close()) }()
	current, err := readStorageActorFile(named)
	if err != nil {
		return err
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, self.Close()) }()
	expected, err := readStorageActorFile(original)
	if err != nil {
		return err
	}
	observed, err := readStorageActorFile(self)
	if err != nil || observed != expected || current != expected {
		return errors.Join(errors.New("initializer must execute original static shim"), err)
	}
	return nil
}

// storageActorInitializeDirectory holds a path together with the exact opened
// inode, filesystem and both mount IDs until all initialization readback ends.
type storageActorInitializeDirectory struct {
	path     string
	file     *os.File
	original quotaPinIdentity
}

// initializeStorageActorNodeWith performs every external freshness check before
// the only mutator, and repeats original checks afterward. It consumes all FDs
// once and keeps every Close error; failure never attempts rollback or retry.
func initializeStorageActorNodeWith(ctx context.Context, configPath, configSHA256 string, ops storageActorInitializeOps) (resultErr error) {
	if ctx == nil || ctx.Err() != nil || ops.root == nil || !ops.root() || ops.load == nil || ops.open == nil || ops.identity == nil || ops.lock == nil || ops.close == nil || ops.static == nil || ops.self == nil || ops.initialize == nil {
		return errors.New("fresh actor initialization requires root, live context and complete operations")
	}
	config, err := ops.load(configPath, configSHA256)
	if err != nil {
		return err
	}
	if err := config.Validate(); err != nil {
		return err
	}
	var held []storageActorInitializeDirectory
	var static *os.File
	var manager storageActorFreshManager
	defer func() {
		if manager != nil {
			resultErr = errors.Join(resultErr, manager.Close())
			manager = nil
		}
		if static != nil {
			resultErr = errors.Join(resultErr, ops.close(static))
			static = nil
		}
		for index := len(held) - 1; index >= 0; index-- {
			resultErr = errors.Join(resultErr, ops.close(held[index].file))
			held[index].file = nil
		}
	}()
	for _, path := range []string{config.ControllerRoot, filepath.Join(config.ControllerRoot, "journal"), filepath.Join(config.ControllerRoot, "pins"), config.BundleRoot, config.RuntimeRoot, config.QuotaRoot} {
		file, err := ops.open(path)
		if err != nil {
			return err
		}
		held = append(held, storageActorInitializeDirectory{path: path, file: file})
		id, err := ops.identity(file)
		if err != nil || !storageActorArtifactDirectory(id) {
			return errors.Join(errors.New("initializer root is not a private original directory"), err)
		}
		held[len(held)-1].original = id
		if len(held) == 1 {
			if id.Magic != unix.EXT4_SUPER_MAGIC {
				return errors.New("initializer controller requires plain ext4")
			}
			if err := ops.lock(file); err != nil {
				return err
			}
		}
	}
	controller, quota := held[0], held[len(held)-1]
	for i, directory := range held {
		for j := 0; j < i; j++ {
			if directory.original.Device == held[j].original.Device && directory.original.Inode == held[j].original.Inode {
				return errors.New("initializer roots alias the same original inode")
			}
		}
	}
	for _, child := range held[1:3] {
		if child.original.Device != controller.original.Device || child.original.MountID != controller.original.MountID || child.original.UniqueMountID != controller.original.UniqueMountID {
			return errors.New("initializer controller child crosses original mount")
		}
	}
	if quota.original.Magic != unix.EXT4_SUPER_MAGIC || quota.original.Inode != 2 || quota.original.Device == controller.original.Device {
		return errors.New("initializer requires a separate dedicated ext4 filesystem root")
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		reread, err := ops.load(configPath, configSHA256)
		if err != nil || reread != config {
			return errors.Join(errors.New("initializer operator configuration changed"), err)
		}
		for _, directory := range held {
			if err := verifyStorageActorInitializeDirectory(directory, ops); err != nil {
				return err
			}
		}
		if err := requireStorageActorInitializeNames(controller.file, []string{"journal", "pins"}); err != nil {
			return err
		}
		for _, directory := range held[1 : len(held)-1] {
			if err := requireStorageActorInitializeNames(directory.file, nil); err != nil {
				return err
			}
		}
		var stat unix.Stat_t
		err = unix.Fstatat(int(quota.file.Fd()), filepath.Base(config.SnapshotRoot), &stat, unix.AT_SYMLINK_NOFOLLOW)
		if !errors.Is(err, unix.ENOENT) {
			return errors.Join(errors.New("initializer SnapshotRoot must be absent, never preexisting"), err)
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	static, err = ops.static(config.StaticShimPath, config.StaticShimSHA256)
	if err != nil {
		return err
	}
	if err := ops.self(static, config.StaticShimPath, config.StaticShimSHA256); err != nil {
		return err
	}
	// The manager locks an independent description of the retained quota root
	// and checks its configured name and freshness before writing any journal.
	manager, err = ops.initialize(ctx, config.QuotaRoot, quota.file, config.QuotaManager)
	if err != nil {
		return err
	}
	if manager == nil {
		return errors.New("initializer returned no original manager")
	}
	original, err := manager.ObserveOriginal(ctx)
	if err != nil {
		return err
	}
	if original.Validate() != nil || original.Config != config.QuotaManager || original.Root.Inode != quota.original.Inode || original.Root.Generation != quota.original.Generation || original.Epoch.Device != quota.original.Device || original.Epoch.MountID != quota.original.MountID || original.Epoch.UniqueMountID != quota.original.UniqueMountID {
		return errors.New("fresh manager differs from original filesystem preflight")
	}
	allocations, err := manager.List(ctx)
	if err != nil || len(allocations) != 0 {
		return errors.Join(errors.New("fresh manager contains prior allocation history"), err)
	}
	if err := ops.self(static, config.StaticShimPath, config.StaticShimSHA256); err != nil {
		return err
	}
	return check()
}

// verifyStorageActorInitializeDirectory checks both retained and named original
// descriptors, including a temporary Close failure even after matching identity.
func verifyStorageActorInitializeDirectory(directory storageActorInitializeDirectory, ops storageActorInitializeOps) (resultErr error) {
	observed, err := ops.identity(directory.file)
	if err != nil || observed != directory.original {
		return errors.Join(errors.New("initializer retained directory changed"), err)
	}
	named, err := ops.open(directory.path)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, ops.close(named)) }()
	observed, err = ops.identity(named)
	if err != nil || observed != directory.original {
		return errors.Join(errors.New("initializer named directory changed"), err)
	}
	return nil
}

// requireStorageActorInitializeNames performs a bounded inventory through a new
// directory description, leaving the held root's cursor untouched across checks.
func requireStorageActorInitializeNames(root *os.File, expected []string) (resultErr error) {
	fd, err := unix.Openat(int(root.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "initializer-directory-inventory")
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	actual, err := file.Readdirnames(len(expected) + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(actual) != len(expected) {
		return errors.New("initializer directory contains missing or prior state")
	}
	sort.Strings(actual)
	for i := range expected {
		if actual[i] != expected[i] {
			return errors.New("initializer directory contains foreign entry")
		}
	}
	return nil
}
