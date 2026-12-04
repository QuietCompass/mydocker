//go:build linux

package filesystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mydocker/internal/content"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

const quotaAcquisitionMaximum = 1024

// quotaAcquisitionRoot binds one private control directory and mount incarnation.
type quotaAcquisitionRoot struct {
	Device, Inode, Mount, UniqueMount uint64
	NamespaceDevice, NamespaceInode   uint64
	UID, GID                          uint32
	Boot                              string
}

// quotaAcquisitionRecord is a private schema, independent of Snapshot and Store.
// Entered and cancellation records can never return to the reservable stage.
type quotaAcquisitionRecord struct {
	Version     uint32                             `json:"schema_version"`
	Index       int                                `json:"index"`
	Stage       string                             `json:"stage"`
	Root        quotaAcquisitionRoot               `json:"root"`
	Previous    string                             `json:"previous"`
	Request     providerapi.SnapshotRequest        `json:"request"`
	Chain       string                             `json:"chain"`
	Policy      storagequota.Policy                `json:"policy"`
	Allocator   storagequota.ManagerOriginal       `json:"allocator"`
	Reservation storagequota.Reservation           `json:"reservation"`
	Rollback    *providerapi.SnapshotRollbackState `json:"rollback,omitempty"`
	Proof       storagequota.RetirementProof       `json:"proof"`
	Retirement  storagequota.RetirementAuthority   `json:"retirement"`
	Checksum    string                             `json:"checksum"`
}

// quotaAcquisitionIO exposes ordinary durability faults without quota effects.
type quotaAcquisitionIO struct {
	identity func(*os.File) (quotaAcquisitionRoot, error)
	write    func(*os.File, []byte) (int, error)
	sync     func(*os.File) error
	close    func(*os.File) error
}

// quotaAcquisitionHeld keeps the original inode alive until explicit store Close.
type quotaAcquisitionHeld struct {
	record quotaAcquisitionRecord
	file   *os.File
	stat   unix.Stat_t
}

// QuotaAcquisitions owns a separate bounded append-only caller journal. Only a
// fresh initializer can mutate; reopening is read-only and cannot reactivate a
// reservation. The caller must retain this store through Provider use and Close
// it afterwards. Close never retires an allocation or removes a record.
type QuotaAcquisitions struct {
	mu       sync.Mutex
	path     string
	root     *os.File
	identity quotaAcquisitionRoot
	ops      quotaAcquisitionIO
	held     []quotaAcquisitionHeld
	fresh    bool
	bound    bool
	tainted  bool
	closeErr error
}

// InitializeQuotaAcquisitions requires an existing empty private directory;
// it durably records that exact root before any Provider reservation is possible.
// Existing or partly initialized directories are never repaired or adopted.
func InitializeQuotaAcquisitions(path string) (*QuotaAcquisitions, error) {
	return openQuotaAcquisitions(path, true, nativeQuotaAcquisitionIO())
}

// OpenQuotaAcquisitions only observes an existing exact same-boot journal. Its
// returned store cannot be attached to an active quota Provider or mutated.
func OpenQuotaAcquisitions(path string) (*QuotaAcquisitions, error) {
	return openQuotaAcquisitions(path, false, nativeQuotaAcquisitionIO())
}

// nativeQuotaAcquisitionIO uses real file durability and mount observations.
func nativeQuotaAcquisitionIO() quotaAcquisitionIO {
	return quotaAcquisitionIO{identity: readQuotaAcquisitionRoot, write: func(f *os.File, p []byte) (int, error) { return f.Write(p) }, sync: func(f *os.File) error { return f.Sync() }, close: func(f *os.File) error { return f.Close() }}
}

// readQuotaAcquisitionRoot rejects incomplete native mount identity and requires
// a private directory owned by the current rootful service principal.
func readQuotaAcquisitionRoot(file *os.File) (quotaAcquisitionRoot, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return quotaAcquisitionRoot{}, err
	}
	if stat.Mode != unix.S_IFDIR|0700 || stat.Uid != uint32(os.Geteuid()) || stat.Gid != uint32(os.Getegid()) {
		return quotaAcquisitionRoot{}, errors.New("acquisition root is not private to the service principal")
	}
	var ordinary, unique unix.Statx_t
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &ordinary); err != nil {
		return quotaAcquisitionRoot{}, err
	}
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID_UNIQUE, &unique); err != nil {
		return quotaAcquisitionRoot{}, err
	}
	if ordinary.Mask&unix.STATX_MNT_ID == 0 || unique.Mask&unix.STATX_MNT_ID_UNIQUE == 0 || ordinary.Mnt_id == 0 || unique.Mnt_id == 0 {
		return quotaAcquisitionRoot{}, errors.New("acquisition root lacks original mount identities")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(boot) != 37 || !quotaAcquisitionBootID(strings.TrimSuffix(string(boot), "\n")) {
		return quotaAcquisitionRoot{}, errors.Join(errors.New("acquisition boot identity unavailable"), err)
	}
	namespace, err := os.Open("/proc/thread-self/ns/mnt")
	if err != nil {
		return quotaAcquisitionRoot{}, err
	}
	var ns unix.Stat_t
	var filesystem unix.Statfs_t
	readErr := errors.Join(unix.Fstat(int(namespace.Fd()), &ns), unix.Fstatfs(int(namespace.Fd()), &filesystem))
	if err := errors.Join(readErr, namespace.Close()); err != nil {
		return quotaAcquisitionRoot{}, err
	}
	if ns.Ino == 0 || ns.Dev == 0 || filesystem.Type != unix.NSFS_MAGIC {
		return quotaAcquisitionRoot{}, errors.New("acquisition root lacks actual mount namespace")
	}
	return quotaAcquisitionRoot{Device: uint64(stat.Dev), Inode: stat.Ino, Mount: ordinary.Mnt_id, UniqueMount: unique.Mnt_id, NamespaceDevice: uint64(ns.Dev), NamespaceInode: ns.Ino, UID: stat.Uid, GID: stat.Gid, Boot: strings.TrimSpace(string(boot))}, nil
}

// quotaAcquisitionBootID accepts only canonical nonzero lower-case UUID text.
func quotaAcquisitionBootID(value string) bool {
	if len(value) != 36 || value == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for index, char := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if char != '-' {
				return false
			}
			continue
		}
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

// checkQuotaAcquisitionAncestor trusts only root or the service principal and
// excludes group/other writers; root-owned sticky directories are the exception.
func checkQuotaAcquisitionAncestor(fd int) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) || stat.Mode&0022 != 0 && !(stat.Uid == 0 && stat.Mode&unix.S_ISVTX != 0) {
		return errors.New("acquisition ancestor is not a trusted directory")
	}
	return nil
}

// openQuotaAcquisitionRoot walks trusted ancestors without following symlinks.
func openQuotaAcquisitionRoot(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("acquisition root requires a clean private absolute path")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if err := checkQuotaAcquisitionAncestor(fd); err != nil {
			return nil, errors.Join(err, unix.Close(fd))
		}
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if joined := errors.Join(openErr, unix.Close(fd)); joined != nil {
			if openErr == nil {
				joined = errors.Join(joined, unix.Close(next))
			}
			return nil, joined
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

// openQuotaAcquisitions holds one independent root flock for the entire store
// lifetime; no later error deletes incomplete files or retries initialization.
func openQuotaAcquisitions(path string, fresh bool, ops quotaAcquisitionIO) (_ *QuotaAcquisitions, resultErr error) {
	if ops.identity == nil || ops.write == nil || ops.sync == nil || ops.close == nil {
		return nil, errors.New("incomplete acquisition I/O")
	}
	root, err := openQuotaAcquisitionRoot(path)
	if err != nil {
		return nil, err
	}
	store := &QuotaAcquisitions{path: path, root: root, ops: ops, fresh: fresh}
	ok := false
	defer func() {
		if !ok {
			resultErr = errors.Join(resultErr, store.Close())
		}
	}()
	if err := unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	store.identity, err = ops.identity(root)
	if err != nil {
		return nil, err
	}
	names, err := store.names()
	if err != nil {
		return nil, err
	}
	if fresh {
		if len(names) != 0 {
			return nil, errors.New("acquisition initialization requires an empty original root")
		}
		if err := store.append(quotaAcquisitionRecord{Version: 1, Stage: "store", Root: store.identity}); err != nil {
			return nil, err
		}
	} else {
		if len(names) == 0 {
			return nil, errors.New("acquisition journal missing; no automatic initialization")
		}
		for index, name := range names {
			if name != quotaAcquisitionName(index) {
				return nil, errors.New("acquisition journal is partial or contains unknown files")
			}
			held, err := store.read(name)
			if err != nil {
				return nil, err
			}
			store.held = append(store.held, held)
		}
		if err := store.verify(); err != nil {
			return nil, err
		}
	}
	ok = true
	return store, nil
}

// quotaAcquisitionName uses one fixed contiguous append-only control vocabulary.
func quotaAcquisitionName(index int) string { return fmt.Sprintf("acquisition-%04d.json", index) }

// names obtains a fresh directory cursor and checks its close before returning.
func (store *QuotaAcquisitions) names() (names []string, resultErr error) {
	fd, err := unix.Openat(int(store.root.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "acquisition-inventory")
	defer func() { resultErr = errors.Join(resultErr, store.ops.close(file)) }()
	names, err = file.Readdirnames(quotaAcquisitionMaximum + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > quotaAcquisitionMaximum {
		return nil, errors.New("acquisition journal capacity exceeded")
	}
	// Directory entry order has no authority; canonical names must be contiguous.
	sort.Strings(names)
	return names, nil
}

// read holds the original regular inode after bounded canonical validation.
// NONBLOCK and pre-read type checks reject FIFOs without blocking the flock.
func (store *QuotaAcquisitions) read(name string) (held quotaAcquisitionHeld, resultErr error) {
	fd, err := unix.Openat2(int(store.root.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return held, err
	}
	held.file = os.NewFile(uintptr(fd), name)
	ok := false
	defer func() {
		if !ok {
			resultErr = errors.Join(resultErr, store.ops.close(held.file))
			held = quotaAcquisitionHeld{}
		}
	}()
	if err := unix.Fstat(fd, &held.stat); err != nil {
		return held, err
	}
	s := held.stat
	if s.Mode != unix.S_IFREG|0600 || s.Uid != store.identity.UID || s.Gid != store.identity.GID || s.Nlink != 1 || uint64(s.Dev) != store.identity.Device || s.Ino == 0 || s.Size <= 0 || s.Size > 128<<10 {
		return held, errors.New("acquisition control is not a bounded private regular original")
	}
	raw, err := io.ReadAll(io.LimitReader(held.file, (128<<10)+1))
	if err != nil || int64(len(raw)) != s.Size {
		return held, errors.Join(errors.New("acquisition read changed size"), err)
	}
	if err := strictjson.Decode(raw, &held.record); err != nil {
		return held, err
	}
	canonical, err := json.Marshal(held.record)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return held, errors.Join(errors.New("noncanonical acquisition control"), err)
	}
	if err := store.verifyHeld(held, name); err != nil {
		return held, err
	}
	ok = true
	return held, nil
}

// verifyHeld compares the retained descriptor with its unchanged live pathname.
func (store *QuotaAcquisitions) verifyHeld(held quotaAcquisitionHeld, name string) (resultErr error) {
	fd, err := unix.Openat2(int(store.root.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "verify-"+name)
	defer func() { resultErr = errors.Join(resultErr, store.ops.close(file)) }()
	var actual, named unix.Stat_t
	if err := unix.Fstat(int(held.file.Fd()), &actual); err != nil {
		return err
	}
	if err := unix.Fstat(fd, &named); err != nil {
		return err
	}
	for _, stat := range []unix.Stat_t{actual, named} {
		if stat.Dev != held.stat.Dev || stat.Ino != held.stat.Ino || stat.Mode != held.stat.Mode || stat.Uid != held.stat.Uid || stat.Gid != held.stat.Gid || stat.Nlink != 1 || stat.Size != held.stat.Size || stat.Mtim != held.stat.Mtim || stat.Ctim != held.stat.Ctim {
			return errors.New("acquisition original inode or contents changed")
		}
	}
	return nil
}

// verify requires all original records, root path and epoch before any effect.
func (store *QuotaAcquisitions) verify() (resultErr error) {
	defer func() {
		if resultErr != nil {
			store.tainted = true
		}
	}()
	if store.root == nil || store.tainted {
		return errors.New("acquisition store is closed or uncertain")
	}
	held, err := store.ops.identity(store.root)
	if err != nil || held != store.identity {
		return errors.Join(errors.New("acquisition root incarnation changed"), err)
	}
	named, err := openQuotaAcquisitionRoot(store.path)
	if err != nil {
		return err
	}
	observed, readErr := store.ops.identity(named)
	if err := errors.Join(readErr, store.ops.close(named)); err != nil {
		return err
	}
	if observed != held {
		return errors.New("acquisition root path was replaced")
	}
	names, err := store.names()
	if err != nil || len(names) != len(store.held) {
		return errors.Join(errors.New("acquisition original inventory changed"), err)
	}
	for index, entry := range store.held {
		if names[index] != quotaAcquisitionName(index) {
			return errors.New("unknown acquisition control")
		}
		if err := store.verifyHeld(entry, names[index]); err != nil {
			return err
		}
		if err := store.validateRecord(entry.record, index); err != nil {
			return err
		}
	}
	return nil
}

// latest returns only an already-held record for the exact owner key.
func (store *QuotaAcquisitions) latest(key string) (quotaAcquisitionRecord, bool) {
	for i := len(store.held) - 1; i > 0; i-- {
		if store.held[i].record.Request.Owner.Token == key {
			return store.held[i].record, true
		}
	}
	return quotaAcquisitionRecord{}, false
}

// validateRecord rejects unknown versions, missing predecessors and all backward
// transitions; checksums alone never supply missing lifecycle provenance.
func (store *QuotaAcquisitions) validateRecord(record quotaAcquisitionRecord, index int) error {
	copy := record
	copy.Checksum = ""
	digest, err := ownership.EvidenceDigest(copy)
	if err != nil || record.Version != 1 || record.Index != index || record.Root != store.identity || record.Checksum != digest {
		return errors.Join(errors.New("invalid acquisition record binding"), err)
	}
	if index == 0 {
		want := quotaAcquisitionRecord{Version: 1, Stage: "store", Root: store.identity, Checksum: digest}
		if !reflect.DeepEqual(record, want) {
			return errors.New("invalid acquisition root birth")
		}
		return nil
	}
	if record.Previous != store.held[index-1].record.Checksum || record.Request.Validate() != nil || record.Policy.Validate() != nil || record.Policy.Scope != storagequota.AttemptUpperWork || record.Allocator.Validate() != nil || record.Allocator.Epoch.Device == store.identity.Device || record.Allocator.Epoch.BootID != store.identity.Boot {
		return errors.New("acquisition lost original request or predecessor")
	}
	if _, err := content.ParseDigest(record.Chain); err != nil {
		return err
	}
	var before quotaAcquisitionRecord
	for i := index - 1; i > 0; i-- {
		if store.held[i].record.Request.Owner.Token == record.Request.Owner.Token {
			before = store.held[i].record
			break
		}
	}
	if record.Stage == "birth" {
		if before.Stage != "" || record.Reservation != (storagequota.Reservation{}) || record.Rollback != nil || record.Proof != (storagequota.RetirementProof{}) || record.Retirement != (storagequota.RetirementAuthority{}) {
			return errors.New("acquisition birth is not fresh")
		}
		return nil
	}
	if before.Stage == "" || !reflect.DeepEqual(before.Request, record.Request) || before.Chain != record.Chain || before.Policy != record.Policy || before.Allocator != record.Allocator || !record.Allocator.Matches(record.Reservation) || record.Reservation.Intent != quotaAcquisitionIntent(record.Request, record.Policy) || record.Reservation.Epoch.BootID != store.identity.Boot {
		return errors.New("acquisition reservation differs from birth")
	}
	if before.Stage != "birth" && before.Reservation != record.Reservation {
		return errors.New("acquisition reservation changed")
	}
	switch record.Stage {
	case "reserved":
		if before.Stage != "birth" {
			return errors.New("reservation did not follow original birth")
		}
	case "entered":
		if before.Stage != "reserved" {
			return errors.New("Snapshot entry did not follow reservation")
		}
	case "cancel-prepared", "retired":
		if record.Rollback == nil || record.Rollback.Validate() != nil || record.Rollback.Snapshot != nil || !reflect.DeepEqual(record.Rollback.Request, record.Request) || record.Proof.ValidateFor(record.Reservation) != nil || record.Proof.Directories != (storagequota.DirectoryBinding{}) {
			return errors.New("cancellation lacks exact pre-Snapshot rollback originals")
		}
		if record.Stage == "cancel-prepared" {
			if before.Stage != "reserved" || record.Retirement != (storagequota.RetirementAuthority{}) {
				return errors.New("cancellation cannot recapture consumed authority")
			}
		} else if before.Stage != "cancel-prepared" || !reflect.DeepEqual(before.Rollback, record.Rollback) || before.Proof != record.Proof || record.Retirement.Validate() != nil || record.Retirement.Reservation != record.Reservation || record.Retirement.Retirement.FromState != storagequota.AllocationReserved || record.Retirement.Retirement.Proof != record.Proof {
			return errors.New("retirement differs from original cancellation")
		}
	default:
		return errors.New("unknown acquisition transition")
	}
	if (record.Stage == "reserved" || record.Stage == "entered") && (record.Rollback != nil || record.Proof != (storagequota.RetirementProof{}) || record.Retirement != (storagequota.RetirementAuthority{})) {
		return errors.New("premature acquisition cleanup evidence")
	}
	return nil
}

// append publishes one exclusive new file and checks all temporary closes before
// granting the next effect. Any persistence ambiguity permanently taints this
// instance, preserving its exact prefix for read-only examination.
func (store *QuotaAcquisitions) append(record quotaAcquisitionRecord) (resultErr error) {
	defer func() {
		if resultErr != nil {
			store.tainted = true
		}
	}()
	if !store.fresh || len(store.held) >= quotaAcquisitionMaximum {
		return errors.New("acquisition store cannot append")
	}
	if err := store.verify(); err != nil {
		return err
	}
	record.Index = len(store.held)
	if record.Index > 0 {
		record.Previous = store.held[record.Index-1].record.Checksum
	}
	record.Checksum = ""
	digest, err := ownership.EvidenceDigest(record)
	if err != nil {
		return err
	}
	record.Checksum = digest
	if err := store.validateRecord(record, record.Index); err != nil {
		return err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	name := quotaAcquisitionName(record.Index)
	fd, err := unix.Openat(int(store.root.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	written, writeErr := store.ops.write(file, raw)
	if written != len(raw) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, store.ops.sync(file), store.ops.close(file)); err != nil {
		return err
	}
	if err := store.ops.sync(store.root); err != nil {
		return err
	}
	held, err := store.read(name)
	if err != nil {
		return err
	}
	store.held = append(store.held, held)
	if !reflect.DeepEqual(held.record, record) {
		return errors.New("acquisition write readback differs")
	}
	return store.verify()
}

// Inspect verifies originals without activation and returns a stable digest and
// record count for read-only diagnostics. Incomplete controls remain errors.
func (store *QuotaAcquisitions) Inspect() (int, string, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.verify(); err != nil {
		return 0, "", err
	}
	return len(store.held), store.held[len(store.held)-1].record.Checksum, nil
}

// Close consumes each original descriptor once and remembers close errors;
// repeated Close never retries a possibly reused descriptor number.
func (store *QuotaAcquisitions) Close() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.root == nil {
		return store.closeErr
	}
	for i := len(store.held) - 1; i >= 0; i-- {
		f := store.held[i].file
		store.held[i].file = nil
		store.closeErr = errors.Join(store.closeErr, store.ops.close(f))
	}
	root := store.root
	store.root = nil
	store.closeErr = errors.Join(store.closeErr, store.ops.close(root))
	return store.closeErr
}

// quotaAcquisitionIntent derives allocator input only from original engine data.
func quotaAcquisitionIntent(request providerapi.SnapshotRequest, policy storagequota.Policy) storagequota.AllocationIntent {
	return storagequota.AllocationIntent{OperationID: request.Owner.OperationID, Target: request.Owner.Target, Generation: uint64(request.Owner.Generation), OwnerToken: request.Owner.Token, RequestFingerprint: request.CreateBinding.RequestFingerprint, SandboxID: string(request.SandboxID), AttemptID: string(request.AttemptID), Policy: policy}
}

// acquisitionCheck validates the caller context and the fresh held store under
// its mutex; neither reopen nor a previously uncertain response can reactivate it.
func (store *QuotaAcquisitions) acquisitionCheck(ctx context.Context) error {
	if ctx == nil {
		return errors.New("missing acquisition context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !store.fresh {
		return errors.New("reopened acquisitions are read-only")
	}
	return store.verify()
}
