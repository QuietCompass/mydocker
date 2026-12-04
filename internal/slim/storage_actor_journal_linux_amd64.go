//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

const storageActorJournalMaximum = 4096

// storageActorOrigin binds this one process incarnation to the actual allocator
// observed under its global lock before admitting any Attempt. Existing origins
// remain diagnostic on actor death; neither a boot match nor empty cgroup can
// reconstruct the live pidfd, Snapshot creator or namespace-borrow capabilities.
type storageActorOrigin struct {
	SchemaVersion    uint32                       `json:"schema_version"`
	Incarnation      string                       `json:"incarnation"`
	BootID           string                       `json:"boot_id"`
	PID              int                          `json:"pid"`
	StartTicks       uint64                       `json:"start_ticks"`
	PIDNamespace     uint64                       `json:"pid_namespace_inode"`
	StaticShim       storageActorFileOriginal     `json:"static_shim"`
	StaticShimSHA256 string                       `json:"static_shim_sha256"`
	Manager          storagequota.ManagerOriginal `json:"manager"`
}

// validate requires complete original actor and allocator facts. These facts
// route authentication only; reopening the journal never reconstructs authority.
func (origin storageActorOrigin) validate() error {
	file := origin.StaticShim
	if origin.SchemaVersion != 1 || !validDigest(origin.Incarnation) || !canonicalStorageActorBoot(origin.BootID) || origin.PID <= 1 || origin.StartTicks == 0 || origin.PIDNamespace == 0 || !validDigest(origin.StaticShimSHA256) || origin.Manager.Validate() != nil || origin.Manager.Epoch.BootID != origin.BootID || file.Device == 0 || file.Inode == 0 || file.Mode&unix.S_IFMT != unix.S_IFREG || file.Mode&0022 != 0 || file.Mode&0111 == 0 || file.Mode&07000 != 0 || file.UID != 0 || file.GID != 0 || file.Size <= 0 || file.Size > 64<<20 || file.Magic == 0 {
		return errors.New("storage actor origin is incomplete or unsafe")
	}
	return nil
}

// storageActorRecord is the independent append-only actor journal protocol.
// Scope preserves the original create identity; later operations appear only in
// their separate payload and cannot overwrite the newborn request fingerprint.
type storageActorRecord struct {
	SchemaVersion uint32                              `json:"schema_version"`
	Origin        storageActorOrigin                  `json:"origin"`
	Index         uint32                              `json:"index"`
	Scope         *providerapi.ExecutorActorReference `json:"scope,omitempty"`
	Phase         string                              `json:"phase"`
	Root          quotaPinIdentity                    `json:"root"`
	File          quotaPinIdentity                    `json:"file"`
	Previous      string                              `json:"previous"`
	Payload       json.RawMessage                     `json:"payload"`
	Checksum      string                              `json:"checksum"`
}

// storageActorJournal keeps one original plain ext4 root and ordered records.
// Its own mutex serializes records from independent live Attempt continuations.
// Any read/Close/persistence ambiguity permanently stops this instance's writes.
type storageActorJournal struct {
	mu        sync.Mutex
	path      string
	root      *os.File
	identity  quotaPinIdentity
	origin    storageActorOrigin
	records   []storageActorRecord
	ops       quotaPinOps
	uncertain error
}

// createStorageActorJournal requires a caller-prepared empty private control
// directory on a different filesystem from quota data. It cannot activate or
// reinitialize an earlier incarnation, including a partial first publication.
func createStorageActorJournal(ctx context.Context, path string, origin storageActorOrigin, ops quotaPinOps) (_ *storageActorJournal, resultErr error) {
	if ops.openRoot == nil || ops.identity == nil || ops.close == nil || ops.temporary == nil || ops.sync == nil || ops.link == nil {
		return nil, errors.New("storage actor journal operations incomplete")
	}
	if ctx == nil || ctx.Err() != nil || origin.validate() != nil {
		return nil, errors.New("storage actor original allocator binding incomplete")
	}
	root, err := ops.openRoot(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, ops.close(root))
		}
	}()
	identity, err := ops.identity(root)
	if err != nil {
		return nil, err
	}
	if identity.Mode != unix.S_IFDIR|0700 || identity.UID != 0 || identity.GID != 0 || identity.Magic != unix.EXT4_SUPER_MAGIC || identity.Device == origin.Manager.Epoch.Device {
		return nil, errors.New("storage actor control root must be private separate ext4")
	}
	if err := unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	journal := &storageActorJournal{path: path, root: root, identity: identity, origin: origin, ops: ops}
	if err := journal.verify(ctx); err != nil {
		return nil, errors.Join(errors.New("old or partial actor journal cannot be activated"), err)
	}
	if err := journal.append(ctx, nil, "actor-born", origin); err != nil {
		return nil, err
	}
	return journal, nil
}

// storageActorRecordName fixes a bounded namespace with no caller-provided path.
func storageActorRecordName(index int) string { return fmt.Sprintf("record-%04d.json", index) }

// storageActorChecksum includes original inode identities and canonical payload.
func storageActorChecksum(record storageActorRecord) (string, error) {
	record.Checksum = ""
	return ownership.EvidenceDigest(record)
}

// read checks a nonblocking regular original before reading so a substituted
// FIFO cannot block while the actor holds its whole-effect serialization lock.
func (journal *storageActorJournal) read(index int) (record storageActorRecord, resultErr error) {
	fd, err := unix.Openat(int(journal.root.Fd()), storageActorRecordName(index), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return record, err
	}
	file := os.NewFile(uintptr(fd), "storage-actor-record")
	defer func() {
		resultErr = errors.Join(resultErr, journal.ops.close(file))
		if resultErr != nil {
			record = storageActorRecord{}
			journal.uncertain = errors.Join(journal.uncertain, resultErr)
		}
	}()
	identity, err := journal.ops.identity(file)
	if err != nil {
		return record, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return record, err
	}
	if identity.Device != journal.identity.Device || identity.MountID != journal.identity.MountID || identity.UniqueMountID != journal.identity.UniqueMountID || identity.Magic != unix.EXT4_SUPER_MAGIC || identity.Mode != unix.S_IFREG|0600 || identity.UID != 0 || identity.GID != 0 || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Size <= 0 || st.Size > storageActorFrameLimit {
		return record, errors.New("unsafe storage actor journal record")
	}
	raw, err := io.ReadAll(io.LimitReader(file, storageActorFrameLimit+1))
	if err != nil || int64(len(raw)) != st.Size {
		return record, errors.Join(io.ErrUnexpectedEOF, err)
	}
	if err := strictjson.Decode(raw, &record); err != nil {
		return record, err
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, raw) {
		return record, errors.Join(errors.New("noncanonical storage actor record"), err)
	}
	digest, err := storageActorChecksum(record)
	if err != nil || digest != record.Checksum || record.SchemaVersion != 1 || record.Index != uint32(index) || record.Origin != journal.origin || record.Root != journal.identity || record.File != identity {
		return record, errors.Join(errors.New("storage actor original journal changed"), err)
	}
	after, err := journal.ops.identity(file)
	if err != nil || after != identity {
		return record, errors.Join(errors.New("storage actor record changed during read"), err)
	}
	return record, nil
}

// verify requires the complete held/named directory and exact original records.
// A Close failure on any temporary original also permanently taints the owner.
func (journal *storageActorJournal) verify(ctx context.Context) error {
	if journal == nil {
		return errors.New("missing storage actor journal")
	}
	journal.mu.Lock()
	defer journal.mu.Unlock()
	return journal.verifyLocked(ctx)
}

// verifyLocked checks the complete original prefix while the journal owns its
// serialization lock; callers may not race publication with this inventory.
func (journal *storageActorJournal) verifyLocked(ctx context.Context) (resultErr error) {
	if journal == nil {
		return errors.New("missing storage actor journal")
	}
	defer func() {
		if resultErr != nil {
			journal.uncertain = errors.Join(journal.uncertain, resultErr)
		}
	}()
	if ctx == nil || ctx.Err() != nil || journal.root == nil || journal.uncertain != nil {
		return errors.New("storage actor journal unavailable or unknown")
	}
	held, err := journal.ops.identity(journal.root)
	if err != nil || held != journal.identity {
		return errors.Join(errors.New("storage actor journal root changed"), err)
	}
	named, err := journal.ops.openRoot(journal.path)
	if err != nil {
		return err
	}
	current, readErr := journal.ops.identity(named)
	closeErr := journal.ops.close(named)
	if readErr != nil || closeErr != nil || current != held {
		return errors.Join(errors.New("storage actor journal name differs"), readErr, closeErr)
	}
	fd, err := unix.Openat(int(journal.root.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	inventory := os.NewFile(uintptr(fd), "storage-actor-inventory")
	names, readErr := inventory.Readdirnames(storageActorJournalMaximum + 1)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return errors.Join(readErr, journal.ops.close(inventory))
	}
	tail, endErr := inventory.Readdirnames(1)
	closeErr = journal.ops.close(inventory)
	if len(names) != len(journal.records) || len(names) > storageActorJournalMaximum || len(tail) != 0 || !errors.Is(endErr, io.EOF) || closeErr != nil {
		return errors.Join(errors.New("storage actor journal inventory differs"), endErr, closeErr)
	}
	sort.Strings(names)
	for i, name := range names {
		if name != storageActorRecordName(i) {
			return errors.New("foreign storage actor journal name")
		}
		record, err := journal.read(i)
		if err != nil {
			return err
		}
		want, _ := json.Marshal(journal.records[i])
		actual, _ := json.Marshal(record)
		if !bytes.Equal(want, actual) {
			return errors.New("storage actor journal record replaced")
		}
	}
	return ctx.Err()
}

// append durably precedes the next effect. A failed write/link/sync/read/Close
// leaves its actual disk frontier and prohibits a second publication or cleanup.
func (journal *storageActorJournal) append(ctx context.Context, scope *providerapi.ExecutorActorReference, phase string, payload any) error {
	if journal == nil {
		return errors.New("missing storage actor journal")
	}
	journal.mu.Lock()
	defer journal.mu.Unlock()
	return journal.appendLocked(ctx, scope, phase, payload)
}

// appendLocked keeps the before-effect write, publication and all temporary
// Close results atomic with respect to other actor journal observations.
func (journal *storageActorJournal) appendLocked(ctx context.Context, scope *providerapi.ExecutorActorReference, phase string, payload any) (resultErr error) {
	if journal == nil {
		return errors.New("missing storage actor journal")
	}
	defer func() {
		if resultErr != nil {
			journal.uncertain = errors.Join(journal.uncertain, resultErr)
		}
	}()
	if err := journal.verifyLocked(ctx); err != nil {
		return err
	}
	if !validStorageActorJournalPhase(len(journal.records), scope, phase) {
		return errors.New("storage actor phase or capacity invalid")
	}
	if scope != nil {
		if scope.SchemaVersion != 1 || scope.Incarnation != journal.origin.Incarnation || !validDigest(scope.BirthSHA256) || scope.Owner.Validate() != nil || scope.SandboxID.Validate() != nil || scope.AttemptID.Validate() != nil {
			return errors.New("storage actor journal scope differs from original incarnation")
		}
		original := *scope
		scope = &original
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	file, err := journal.ops.temporary(journal.root)
	if err != nil {
		return err
	}
	owned := true
	defer func() {
		if owned {
			resultErr = errors.Join(resultErr, journal.ops.close(file))
		}
	}()
	identity, err := journal.ops.identity(file)
	if err != nil {
		return err
	}
	if identity.Device != journal.identity.Device || identity.MountID != journal.identity.MountID || identity.UniqueMountID != journal.identity.UniqueMountID || identity.Mode != unix.S_IFREG|0600 || identity.UID != 0 || identity.GID != 0 {
		return errors.New("storage actor temporary original differs")
	}
	record := storageActorRecord{SchemaVersion: 1, Origin: journal.origin, Index: uint32(len(journal.records)), Scope: scope, Phase: phase, Root: journal.identity, File: identity, Payload: raw}
	if len(journal.records) > 0 {
		record.Previous = journal.records[len(journal.records)-1].Checksum
	}
	record.Checksum, err = storageActorChecksum(record)
	if err != nil {
		return err
	}
	wire, err := json.Marshal(record)
	if err != nil || len(wire) > storageActorFrameLimit {
		return errors.Join(errors.New("storage actor journal record exceeds bound"), err)
	}
	if n, err := file.Write(wire); err != nil || n != len(wire) {
		return errors.Join(io.ErrShortWrite, err)
	}
	if err := journal.ops.sync(file); err != nil {
		return err
	}
	if err := journal.verifyLocked(ctx); err != nil {
		return err
	}
	if err := journal.ops.link(file, journal.root, storageActorRecordName(len(journal.records))); err != nil {
		return err
	}
	if err := journal.ops.sync(journal.root); err != nil {
		return err
	}
	observed, err := journal.read(len(journal.records))
	if err != nil || observed.Checksum != record.Checksum {
		return errors.Join(errors.New("storage actor journal publication differs"), err)
	}
	owned = false
	if err := journal.ops.close(file); err != nil {
		return err
	}
	journal.records = append(journal.records, record)
	if err := journal.verifyLocked(ctx); err != nil {
		return err
	}
	if scope == nil && (phase == "actor-unknown" || phase == "actor-transport-unknown") {
		return errors.New("actor journal retains original uncertainty")
	}
	return nil
}

// validStorageActorJournalPhase separates the actual actor constructor and
// process-level diagnostics from per-Attempt records. Configuration is exactly
// the second record; an arbitrary nil scope or reserved actor phase cannot
// disguise a resource effect as a global record.
func validStorageActorJournalPhase(index int, scope *providerapi.ExecutorActorReference, phase string) bool {
	if index < 0 || index >= storageActorJournalMaximum || phase == "" || len(phase) > 64 {
		return false
	}
	if index == 0 {
		return scope == nil && phase == "actor-born"
	}
	if scope != nil {
		return !strings.HasPrefix(phase, "actor-")
	}
	switch phase {
	case "actor-configuration":
		return index == 1
	case "actor-unknown", "actor-transport-unknown":
		return true
	default:
		return false
	}
}

// close consumes the global controller root once and preserves any uncertainty;
// it neither unpins an Attempt nor releases its quota or live process references.
func (journal *storageActorJournal) close() error {
	if journal == nil {
		return nil
	}
	journal.mu.Lock()
	defer journal.mu.Unlock()
	if journal.root != nil {
		root := journal.root
		journal.root = nil
		journal.uncertain = errors.Join(journal.uncertain, journal.ops.close(root))
	}
	return journal.uncertain
}
