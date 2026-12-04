//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"sort"
	"sync"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

const storageActorApplicationSpoolLeaf = "application-spool"

// storageActorApplicationSpoolRecord binds a separate source to the immutable
// Streams receipt and complete approved application budget. It is diagnostic
// journal data, never a substitute for this process's original directory FDs.
type storageActorApplicationSpoolRecord struct {
	SchemaVersion uint32                                `json:"schema_version"`
	Reference     providerapi.ExecutorActorReference    `json:"reference"`
	Streams       ownership.Receipt                     `json:"streams"`
	Policy        domain.ExecutorApplicationSpoolPolicy `json:"policy"`
	Parent        quotaPinIdentity                      `json:"parent"`
	Leaf          quotaPinIdentity                      `json:"leaf"`
	UID           uint32                                `json:"uid"`
	GID           uint32                                `json:"gid"`
}

// storageActorApplicationSpool owns only its fixed leaf and retained parent
// duplicate. Borrowing is irreversible: no pre-birth cleanup is permitted once
// a descriptor may have reached PID1, even if the sending caller reports failure.
type storageActorApplicationSpool struct {
	mu                       sync.Mutex
	parent, leaf             *os.File
	child                    *storageActorChild
	record                   storageActorApplicationSpoolRecord
	ops                      storageActorSpoolOps
	appendRecord             func(context.Context, string, any) error
	verifyArtifacts          func() error
	ready, borrowed, removed bool
	unknown                  error
}

// storageActorSpoolOps exposes real descriptor-relative filesystem operations;
// tests inject only explicit host effects and cannot turn a fake into authority.
type storageActorSpoolOps struct {
	duplicate func(*os.File) (*os.File, error)
	identity  func(*os.File) (quotaPinIdentity, error)
	child     func(*os.File, string, bool) (*os.File, error)
	names     func(*os.File, int) ([]string, error)
	mkdir     func(*os.File, string) error
	chown     func(*os.File, uint32, uint32) error
	chmod     func(*os.File, uint32) error
	sync      func(*os.File) error
	close     func(*os.File) error
	unlink    func(*os.File, string, bool) error
	stat      func(*os.File) (unix.Stat_t, error)
}

// systemStorageActorSpoolOps never opens a caller pathname or follows a link.
// Each directory listing has its own OFD so inherited original offsets stay put.
func systemStorageActorSpoolOps() storageActorSpoolOps {
	return storageActorSpoolOps{
		duplicate: duplicateStorageActorSpoolFile,
		identity:  readQuotaPinIdentity,
		child:     openStorageActorSpoolChild,
		names:     storageActorSpoolNames,
		mkdir:     func(parent *os.File, name string) error { return unix.Mkdirat(int(parent.Fd()), name, 0700) },
		chown:     func(file *os.File, uid, gid uint32) error { return unix.Fchown(int(file.Fd()), int(uid), int(gid)) },
		chmod:     func(file *os.File, mode uint32) error { return unix.Fchmod(int(file.Fd()), mode) },
		sync:      func(file *os.File) error { return file.Sync() },
		close:     func(file *os.File) error { return file.Close() },
		unlink: func(parent *os.File, name string, directory bool) error {
			flags := 0
			if directory {
				flags = unix.AT_REMOVEDIR
			}
			return unix.Unlinkat(int(parent.Fd()), name, flags)
		},
		stat: func(file *os.File) (unix.Stat_t, error) {
			var value unix.Stat_t
			err := unix.Fstat(int(file.Fd()), &value)
			return value, err
		},
	}
}

// duplicateStorageActorSpoolFile creates one caller-owned CLOEXEC reference;
// the original remains owned and no descriptor number is retried after Close.
func duplicateStorageActorSpoolFile(file *os.File) (*os.File, error) {
	if file == nil {
		return nil, errors.New("application spool original FD missing")
	}
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "actor-application-spool-original"), nil
}

// openStorageActorSpoolChild accepts one literal component or dot for a fresh
// directory cursor. Cross-mount, magic-link and symbolic-link traversal fail.
func openStorageActorSpoolChild(parent *os.File, name string, directory bool) (*os.File, error) {
	if parent == nil || !storageActorSpoolComponent(name, directory) {
		return nil, errors.New("application spool component invalid")
	}
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if directory {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: uint64(flags), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "actor-application-spool-child"), nil
}

// storageActorSpoolComponent bounds fixed and application-owned names without
// admitting path separators, parent traversal or filesystem control characters.
func storageActorSpoolComponent(name string, dot bool) bool {
	if dot && name == "." {
		return true
	}
	if name == "" || len(name) > 128 || name == "." || name == ".." {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// storageActorSpoolNames rejects an oversized graph before unbounded allocation
// and preserves a late directory Close failure instead of returning a partial list.
func storageActorSpoolNames(parent *os.File, maximum int) (names []string, resultErr error) {
	if maximum < 0 || maximum > 256 {
		return nil, errors.New("application directory bound invalid")
	}
	file, err := openStorageActorSpoolChild(parent, ".", true)
	if err != nil {
		return nil, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			names = nil
		}
	}()
	names, err = file.Readdirnames(maximum + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > maximum {
		return nil, errors.New("application spool directory exceeds approved bound")
	}
	sort.Strings(names)
	for i, name := range names {
		if !storageActorSpoolComponent(name, false) || i > 0 && name == names[i-1] {
			return nil, errors.New("application spool directory has invalid names")
		}
	}
	return names, nil
}

// newStorageActorApplicationSpool consumes the actual retained artifact owner;
// it records intent before mkdir and retains every partial original on failure.
func newStorageActorApplicationSpool(ctx context.Context, journal *storageActorJournal, reference providerapi.ExecutorActorReference, birth providerapi.ExecutorNewbornRequest, artifacts *storageActorArtifacts) (*storageActorApplicationSpool, error) {
	if journal == nil || artifacts == nil || reference.ValidateFor(journal.origin.Incarnation, birth) != nil {
		return nil, errors.New("application spool actor originals incomplete")
	}
	streams := artifacts.records[1]
	if streams.Owner != birth.Owner || streams.Kind != ownership.KindStreams || streams.State != artifactStateReady || streams.ReceiptEvidence != birth.Streams.EvidenceSHA256 {
		return nil, errors.New("application source cannot borrow another Streams owner")
	}
	appendRecord := func(ctx context.Context, phase string, value any) error {
		return journal.append(ctx, &reference, phase, value)
	}
	return newStorageActorApplicationSpoolWith(ctx, reference, birth, artifacts.owner, artifacts.ownerID, artifacts.verify, appendRecord, systemStorageActorSpoolOps())
}

// newStorageActorApplicationSpoolWith keeps constructor failure seams explicit.
// A partial returned owner is never discarded or used to retry the same mkdir.
func newStorageActorApplicationSpoolWith(ctx context.Context, reference providerapi.ExecutorActorReference, birth providerapi.ExecutorNewbornRequest, parent *os.File, parentID quotaPinIdentity, verify func() error, appendRecord func(context.Context, string, any) error, ops storageActorSpoolOps) (owned *storageActorApplicationSpool, resultErr error) {
	if ctx == nil || ctx.Err() != nil || parent == nil || verify == nil || appendRecord == nil || birth.Executor.ApplicationSpool == nil || birth.Validate() != nil || reference.ValidateFor(reference.Incarnation, birth) != nil || !storageActorArtifactDirectory(parentID) || parentID.Magic != unix.EXT4_SUPER_MAGIC || ops.duplicate == nil || ops.identity == nil || ops.child == nil || ops.names == nil || ops.mkdir == nil || ops.chown == nil || ops.chmod == nil || ops.sync == nil || ops.close == nil || ops.unlink == nil || ops.stat == nil {
		return nil, errors.New("application spool preparation lacks complete original authority")
	}
	owned = &storageActorApplicationSpool{ops: ops, appendRecord: appendRecord, verifyArtifacts: verify, record: storageActorApplicationSpoolRecord{SchemaVersion: 1, Reference: reference, Streams: birth.Streams.Clone(), Policy: *birth.Executor.ApplicationSpool.Clone(), Parent: parentID, UID: birth.Executor.UID, GID: birth.Executor.GID}}
	defer func() { owned.unknown = errors.Join(owned.unknown, resultErr) }()
	if err := verify(); err != nil {
		return owned, err
	}
	var err error
	owned.parent, err = ops.duplicate(parent)
	if err != nil {
		return owned, err
	}
	actual, err := ops.identity(owned.parent)
	if err != nil || actual != parentID {
		return owned, errors.Join(errors.New("application spool original parent differs"), err)
	}
	if err := appendRecord(ctx, "application-spool-before", owned.record); err != nil {
		return owned, err
	}
	if err := ops.mkdir(owned.parent, storageActorApplicationSpoolLeaf); err != nil {
		return owned, err
	}
	owned.leaf, err = ops.child(owned.parent, storageActorApplicationSpoolLeaf, true)
	if err != nil {
		return owned, err
	}
	owned.record.Leaf, err = ops.identity(owned.leaf)
	if err != nil || !storageActorSpoolSameFilesystem(owned.record.Leaf, parentID) || !storageActorArtifactDirectory(owned.record.Leaf) {
		return owned, errors.Join(errors.New("fresh application source is not original root0700"), err)
	}
	if err := appendRecord(ctx, "application-spool-created", owned.record); err != nil {
		return owned, err
	}
	if err := ops.chown(owned.leaf, owned.record.UID, owned.record.GID); err != nil {
		return owned, err
	}
	if err := ops.chmod(owned.leaf, 0700); err != nil {
		return owned, err
	}
	before := owned.record.Leaf
	owned.record.Leaf, err = ops.identity(owned.leaf)
	expected := before
	expected.UID = owned.record.UID
	expected.GID = owned.record.GID
	if err != nil || owned.record.Leaf != expected {
		return owned, errors.Join(errors.New("application source ownership transition differs"), err)
	}
	if names, err := ops.names(owned.leaf, 0); err != nil || len(names) != 0 {
		return owned, errors.Join(errors.New("application source is not fresh empty"), err)
	}
	if err := errors.Join(ops.sync(owned.leaf), ops.sync(owned.parent)); err != nil {
		return owned, err
	}
	if err := owned.verifyLocked(); err != nil {
		return owned, err
	}
	if err := appendRecord(ctx, "application-spool-ready", owned.record); err != nil {
		return owned, err
	}
	owned.ready = true
	return owned, nil
}

// storageActorSpoolSameFilesystem compares both same-boot mount identities and
// filesystem magic; equal inode/device alone cannot authorize a mounted alias.
func storageActorSpoolSameFilesystem(a, b quotaPinIdentity) bool {
	return a.Device != 0 && a.MountID != 0 && a.UniqueMountID != 0 && a.Device == b.Device && a.MountID == b.MountID && a.UniqueMountID == b.UniqueMountID && a.Magic == b.Magic
}

// verifyLocked joins retained and named originals without refreshing authority;
// a temporary lookup Close failure permanently fences this same owner.
func (owned *storageActorApplicationSpool) verifyLocked() (resultErr error) {
	if owned == nil || owned.unknown != nil || owned.removed || owned.parent == nil || owned.leaf == nil {
		return errors.New("application source original unavailable")
	}
	defer func() { owned.unknown = errors.Join(owned.unknown, resultErr) }()
	if err := owned.verifyArtifacts(); err != nil {
		return err
	}
	for _, entry := range []struct {
		file *os.File
		id   quotaPinIdentity
	}{{owned.parent, owned.record.Parent}, {owned.leaf, owned.record.Leaf}} {
		actual, err := owned.ops.identity(entry.file)
		if err != nil || actual != entry.id {
			return errors.Join(errors.New("application source held identity changed"), err)
		}
	}
	named, err := owned.ops.child(owned.parent, storageActorApplicationSpoolLeaf, true)
	if err != nil {
		return err
	}
	id, readErr := owned.ops.identity(named)
	closeErr := owned.ops.close(named)
	if readErr != nil || closeErr != nil || id != owned.record.Leaf {
		return errors.Join(errors.New("application source named identity changed"), readErr, closeErr)
	}
	return nil
}

// BirthFile returns the sole offered source duplicate and its complete binding.
// Even a duplicate/Close ambiguity permanently disables pre-birth deletion.
func (owned *storageActorApplicationSpool) BirthFile() (*os.File, storageActorApplicationSpoolRecord, error) {
	if owned == nil {
		return nil, storageActorApplicationSpoolRecord{}, errors.New("application source owner missing")
	}
	owned.mu.Lock()
	defer owned.mu.Unlock()
	if !owned.ready || owned.borrowed {
		return nil, storageActorApplicationSpoolRecord{}, errors.New("application source birth already offered or not ready")
	}
	if err := owned.verifyLocked(); err != nil {
		return nil, storageActorApplicationSpoolRecord{}, err
	}
	if _, err := owned.ops.names(owned.leaf, 0); err != nil {
		owned.unknown = errors.Join(owned.unknown, err)
		return nil, storageActorApplicationSpoolRecord{}, err
	}
	owned.borrowed = true
	file, err := owned.ops.duplicate(owned.leaf)
	if err != nil {
		owned.unknown = errors.Join(owned.unknown, err)
		return file, storageActorApplicationSpoolRecord{}, err
	}
	id, err := owned.ops.identity(file)
	if err != nil || id != owned.record.Leaf {
		err = errors.Join(errors.New("application source birth duplicate differs"), err, owned.ops.close(file))
		owned.unknown = errors.Join(owned.unknown, err)
		return nil, storageActorApplicationSpoolRecord{}, err
	}
	record := owned.record
	record.Streams = record.Streams.Clone()
	return file, record, nil
}

// Taint fences a retained source after an uncertain external handoff or Close.
// This never deletes a leaf, retries an FD or substitutes a new birth original.
func (owned *storageActorApplicationSpool) Taint(err error) {
	if owned == nil || err == nil {
		return
	}
	owned.mu.Lock()
	defer owned.mu.Unlock()
	owned.unknown = errors.Join(owned.unknown, err)
}

// CloseBeforeBirth removes only a known empty source that was never offered to
// PID1. Effects and all Close results are one-shot; uncertainty remains retained.
func (owned *storageActorApplicationSpool) CloseBeforeBirth(ctx context.Context) (resultErr error) {
	if owned == nil {
		return nil
	}
	owned.mu.Lock()
	defer owned.mu.Unlock()
	if owned.removed {
		return owned.unknown
	}
	if ctx == nil || ctx.Err() != nil || owned.borrowed || !owned.ready || owned.unknown != nil {
		return errors.New("application source cannot prove pre-birth closure")
	}
	return owned.removeEmptyLocked(ctx)
}

// bindNewborn connects the two live owners after the validated newborn ACK
// and successful closure of the sender's duplicate. The birth is one-shot.
func (owned *storageActorApplicationSpool) bindNewborn(child *storageActorChild) error {
	if child == nil {
		return errors.New("application spool newborn absent")
	}
	child.mu.Lock()
	defer child.mu.Unlock()
	owned.mu.Lock()
	defer owned.mu.Unlock()
	if owned.unknown != nil || !owned.borrowed || !owned.ready || owned.child != nil || child.applicationSpool != nil ||
		child.uncertain != nil || child.finalized || child.closed || child.sequence != 1 || child.ready.Action != "newborn" ||
		child.birth.ApplicationSpool == nil || !reflect.DeepEqual(*child.birth.ApplicationSpool, owned.record) {
		return errors.New("application source differs from the acknowledged newborn")
	}
	owned.child = child
	child.applicationSpool = owned
	return nil
}

// removeAfterNewbornCancel is called under the original child's mutex after
// the successful cancel ACK, EOF, sole wait and descriptor release. This
// gated child could never have started an application or written spool files.
func (owned *storageActorApplicationSpool) removeAfterNewbornCancel(ctx context.Context, child *storageActorChild) error {
	owned.mu.Lock()
	defer owned.mu.Unlock()
	if owned.child != child || child == nil || child.applicationSpool != owned || owned.unknown != nil || !owned.borrowed || !owned.ready ||
		!child.closed || child.uncertain != nil || child.finalized || !child.cancelAttempted || child.sequence != 2 ||
		!child.outputEOF || !child.diagnosticEOF || child.diagnosticError != "" || len(child.diagnosticPrefix) != 0 ||
		child.pidfd != -1 || child.process != nil || child.input != nil || child.output != nil || child.diagnostic != nil ||
		child.anchor == nil || !child.anchor.Released() {
		return errors.New("application source requires closure of its original gated newborn")
	}
	if err := child.verifyGatedCancellation(); err != nil {
		return err
	}
	return owned.removeEmptyLocked(ctx)
}

// removeEmptyLocked publishes removal only for the held original after the
// caller proves closure. Any uncertain filesystem or journal effect is sticky.
func (owned *storageActorApplicationSpool) removeEmptyLocked(ctx context.Context) (resultErr error) {
	defer func() { owned.unknown = errors.Join(owned.unknown, resultErr) }()
	if err := owned.verifyLocked(); err != nil {
		return err
	}
	if _, err := owned.ops.names(owned.leaf, 0); err != nil {
		return err
	}
	if err := owned.appendRecord(ctx, "application-spool-remove-before", owned.record); err != nil {
		return err
	}
	if err := owned.ops.unlink(owned.parent, storageActorApplicationSpoolLeaf, true); err != nil {
		return err
	}
	st, err := owned.ops.stat(owned.leaf)
	if err != nil || st.Nlink != 0 {
		return errors.Join(errors.New("removed application spool original still linked or unreadable"), err)
	}
	named, err := owned.ops.child(owned.parent, storageActorApplicationSpoolLeaf, true)
	if named != nil {
		return errors.Join(errors.New("application spool name still present"), err, owned.ops.close(named))
	}
	if !errors.Is(err, unix.ENOENT) {
		return errors.Join(errors.New("application spool absence unconfirmed"), err)
	}
	file := owned.leaf
	owned.leaf = nil
	if err := errors.Join(owned.ops.close(file), owned.ops.sync(owned.parent)); err != nil {
		return err
	}
	file = owned.parent
	owned.parent = nil
	if err := owned.ops.close(file); err != nil {
		return err
	}
	if err := owned.appendRecord(ctx, "application-spool-removed", owned.record); err != nil {
		return err
	}
	owned.removed = true
	return nil
}
