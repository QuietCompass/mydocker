//go:build linux && amd64

package storagequota

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// directoryFixture represents an upper-layer creator with real private files and
// durable original owner/fresh records; every ext4 identity and quota call is fake.
type directoryFixture struct {
	f                        *managerFixture
	m                        *Manager
	r                        Reservation
	binding                  DirectoryBinding
	parent                   *os.File
	leaves                   []*os.File
	attrs                    map[uint64]projectAttributes
	setAttempts, appliedSets int
	failSet                  int
	partialSet               bool
	identityAdjust           func(*directoryIdentity)
}

// newDirectoryFixture creates original directories before calling the quota
// manager, preserving the production rule that only source/snapshot owns mkdir.
func newDirectoryFixture(t *testing.T, scope Scope) *directoryFixture {
	t.Helper()
	f := newManagerFixture(t)
	m := f.initialize()
	r, err := m.Reserve(context.Background(), f.intent("directories", scope))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareLimits(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.path, "original-parent")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	h := &directoryFixture{f: f, m: m, r: r, parent: parent, attrs: map[uint64]projectAttributes{}}
	t.Cleanup(func() {
		for _, file := range append([]*os.File{h.parent}, h.leaves...) {
			if err := file.Close(); err != nil {
				t.Errorf("borrowed directory close: %v", err)
			}
		}
	})
	h.binding = DirectoryBinding{SchemaVersion: 1, Parent: DirectoryIdentity{Inode: directoryTestInode(t, parent), Generation: 123}}
	for i := 0; i < directoryCount(scope); i++ {
		name := directoryLeafName(scope, i)
		if err := os.Mkdir(filepath.Join(path, name), 0o700); err != nil {
			t.Fatal(err)
		}
		leaf, err := os.Open(filepath.Join(path, name))
		if err != nil {
			t.Fatal(err)
		}
		h.leaves = append(h.leaves, leaf)
		inode := directoryTestInode(t, leaf)
		h.binding.Leaves[i] = FreshDirectory{Identity: DirectoryIdentity{Inode: inode, Generation: 123}, InitialFlags: 0xe0}
		h.attrs[inode] = projectAttributes{Flags: 0xe0}
	}
	owner := struct {
		Reservation Reservation
		Parent      DirectoryIdentity
	}{r, h.binding.Parent}
	h.binding.ParentOwnerSHA256 = directoryTestRecord(t, path, "owner.json", owner)
	fresh := struct {
		Owner  string
		Leaves [2]FreshDirectory
	}{h.binding.ParentOwnerSHA256, h.binding.Leaves}
	h.binding.FreshJournalSHA256 = directoryTestRecord(t, path, "fresh.json", fresh)
	h.configure(m)
	return h
}

// directoryTestInode reads only ordinary temporary-directory stat for fixture
// descriptor routing; it is not an ext4 identity or generation observation.
func directoryTestInode(t *testing.T, file *os.File) uint64 {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		t.Fatal(err)
	}
	return stat.Ino
}

// directoryTestRecord durably writes creator-owned evidence and returns its
// exact canonical digest independently of the manager's allocation journal.
func directoryTestRecord(t *testing.T, path, name string, value any) string {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(filepath.Join(path, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(append(payload, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(parent.Sync(), parent.Close()); err != nil {
		t.Fatal(err)
	}
	digest, err := digestJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

// configure routes current borrowed descriptors by real inode while injecting
// all ext4 facts and all project operations, including charged directory inodes.
func (h *directoryFixture) configure(m *Manager) {
	h.m = m
	baseRead := m.readIdentity
	rootInode := directoryTestInode(h.f.t, m.root)
	m.readIdentity = func(file *os.File) (directoryIdentity, error) {
		var stat unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
			return directoryIdentity{}, err
		}
		if stat.Ino == rootInode {
			return baseRead(file)
		}
		identity := directoryIdentity{FilesystemUUID: m.identity.FilesystemUUID, Inode: stat.Ino, Generation: 123, Device: uint64(stat.Dev), MountID: m.epoch.MountID, UID: stat.Uid, GID: stat.Gid, Mode: stat.Mode}
		if h.identityAdjust != nil {
			h.identityAdjust(&identity)
		}
		return identity, nil
	}
	baseIOCTL := m.abi.ioctl
	m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			return 0, err
		}
		if stat.Ino == rootInode {
			return baseIOCTL(fd, command, payload)
		}
		if len(payload) != 28 {
			h.f.t.Fatal("project payload size differs")
		}
		attrs := h.attrs[stat.Ino]
		switch command {
		case 0x801c581f:
			if !bytes.Equal(payload, make([]byte, 28)) {
				h.f.t.Fatal("GET attribute input is not zero")
			}
			binary.LittleEndian.PutUint32(payload[:4], attrs.Flags)
			binary.LittleEndian.PutUint32(payload[12:16], attrs.ProjectID)
		case 0x401c5820:
			h.setAttempts++
			journal, err := readJournal(m.root, journalName, m.files, false)
			if err != nil || journal.Allocations[0].State != AllocationDirectoriesBound || journal.Allocations[0].Directories != h.binding {
				h.f.t.Fatalf("label before durable graph: %+v %v", journal, err)
			}
			if h.failSet == h.setAttempts {
				if h.partialSet {
					attrs.Flags = binary.LittleEndian.Uint32(payload[:4])
					h.attrs[stat.Ino] = attrs
				}
				return 0, unix.EIO
			}
			h.appliedSets++
			next := projectAttributes{Flags: binary.LittleEndian.Uint32(payload[:4]), ProjectID: binary.LittleEndian.Uint32(payload[12:16])}
			if attrs.ProjectID == 0 {
				record := h.f.records[next.ProjectID]
				binary.LittleEndian.PutUint64(record[16:24], binary.LittleEndian.Uint64(record[16:24])+4096)
				binary.LittleEndian.PutUint64(record[40:48], binary.LittleEndian.Uint64(record[40:48])+1)
				h.f.records[next.ProjectID] = record
			}
			h.attrs[stat.Ino] = next
		default:
			h.f.t.Fatalf("unexpected project ioctl %x", command)
		}
		return 0, nil
	}
	m.abi.fsync = func(fd int) error { var stat unix.Stat_t; return unix.Fstat(fd, &stat) }
}

// prepare invokes the real manager using the creator's original retained graph.
func (h *directoryFixture) prepare() (DirectoryAuthority, error) {
	return h.m.PrepareDirectories(context.Background(), h.r, h.binding, h.parent, h.leaves)
}

// reopen closes only the manager, preserving caller-owned directory references
// and the independent fake kernel state across one real journal recovery.
func (h *directoryFixture) reopen() {
	h.f.t.Helper()
	if err := h.m.Close(); err != nil {
		h.f.t.Fatal(err)
	}
	m, err := h.f.open(false)
	if err != nil {
		h.f.t.Fatal(err)
	}
	h.configure(m)
}

// TestDirectoryQuotaPreparationAndMutablePublishedData verifies both fixed
// layouts, original replay and later source-owned permission/content changes.
func TestDirectoryQuotaPreparationAndMutablePublishedData(t *testing.T) {
	for _, scope := range []Scope{WorkspaceData, AttemptUpperWork} {
		t.Run(string(scope), func(t *testing.T) {
			h := newDirectoryFixture(t, scope)
			authority, err := h.prepare()
			if err != nil {
				t.Fatal(err)
			}
			if err := authority.Validate(); err != nil {
				t.Fatal(err)
			}
			if authority.Binding != h.binding || authority.Reservation != h.r || h.appliedSets != len(h.leaves) {
				t.Fatal("prepared graph differs")
			}
			if h.f.countKernel(0x80000802) != 1 {
				t.Fatal("label path reset quota limits")
			}
			if err := os.WriteFile(filepath.Join(h.leaves[0].Name(), "retained-data"), []byte("original"), 0o600); err != nil {
				t.Fatal(err)
			}
			h.identityAdjust = func(id *directoryIdentity) {
				if id.Inode == h.binding.Leaves[0].Identity.Inode {
					id.UID = 65532
					id.GID = 65532
					id.Mode = unix.S_IFDIR | 0o755
				}
			}
			h.reopen()
			replay, err := h.prepare()
			if err != nil || replay != authority || h.appliedSets != len(h.leaves) {
				t.Fatalf("prepared replay changed directory: %+v %v", replay, err)
			}
			observation, err := h.m.InspectDirectories(context.Background(), authority, h.parent, h.leaves)
			if err != nil || observation.ChargedInodes != uint64(len(h.leaves)) {
				t.Fatalf("published inspection %+v %v", observation, err)
			}
			for _, leaf := range h.leaves {
				if _, err := leaf.Stat(); err != nil {
					t.Fatal("manager closed borrowed descriptor", err)
				}
			}
		})
	}
}

// TestDirectoryQuotaOriginalBoundRetryDoesNotRelabelFirstLeaf verifies a complete
// first label plus failed second SET resumes only the original second inode.
func TestDirectoryQuotaOriginalBoundRetryDoesNotRelabelFirstLeaf(t *testing.T) {
	h := newDirectoryFixture(t, AttemptUpperWork)
	h.failSet = 2
	if got, err := h.prepare(); !errors.Is(err, unix.EIO) || got != (DirectoryAuthority{}) {
		t.Fatalf("second SET failure %+v %v", got, err)
	}
	if h.appliedSets != 1 || h.m.journal.Allocations[0].State != AllocationDirectoriesBound {
		t.Fatal("partial labels published")
	}
	original := h.binding
	h.binding.FreshJournalSHA256 = strings.Repeat("ab", 32)
	if got, err := h.prepare(); !errors.Is(err, ErrConflict) || got != (DirectoryAuthority{}) || h.setAttempts != 2 {
		t.Fatalf("bound replay changed original fresh evidence: %+v %v", got, err)
	}
	h.binding = original
	h.reopen()
	h.failSet = 0
	if _, err := h.prepare(); err != nil {
		t.Fatal(err)
	}
	if h.setAttempts != 3 || h.appliedSets != 2 || h.f.countKernel(0x80000802) != 1 {
		t.Fatal("replay reset first label or quota limits")
	}
}

// TestDirectoryQuotaPartialFlagsStayUnknown rejects FSSETXATTR's flags-only
// partial side effect instead of guessing that an error left the inode fresh.
func TestDirectoryQuotaPartialFlagsStayUnknown(t *testing.T) {
	h := newDirectoryFixture(t, WorkspaceData)
	h.failSet = 1
	h.partialSet = true
	if _, err := h.prepare(); !errors.Is(err, unix.EIO) {
		t.Fatal(err)
	}
	h.reopen()
	h.failSet = 0
	if got, err := h.prepare(); err == nil || got != (DirectoryAuthority{}) || h.setAttempts != 1 {
		t.Fatalf("partial flags automatically repaired: %+v %v", got, err)
	}
}

// TestDirectoryQuotaRejectsForeignOrUnpublishedData verifies leaf identities and
// supplied creator-digest shapes before binding or changing project attributes;
// the synthetic creator seam does not establish production record validation.
func TestDirectoryQuotaRejectsForeignOrUnpublishedData(t *testing.T) {
	for _, kind := range []string{"nonempty", "swapped", "generation", "filesystem", "mount", "foreign-project", "foreign-flags", "inheriting-parent", "in-use-quota", "second-workspace-leaf", "incomplete-reservation", "parent-root-alias", "missing-record-digest"} {
		t.Run(kind, func(t *testing.T) {
			scope := AttemptUpperWork
			if kind == "second-workspace-leaf" {
				scope = WorkspaceData
			}
			h := newDirectoryFixture(t, scope)
			switch kind {
			case "nonempty":
				if err := os.WriteFile(filepath.Join(h.leaves[len(h.leaves)-1].Name(), "foreign"), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "swapped":
				h.leaves[0], h.leaves[1] = h.leaves[1], h.leaves[0]
			case "generation":
				h.identityAdjust = func(id *directoryIdentity) {
					if id.Inode == h.binding.Leaves[1].Identity.Inode {
						id.Generation++
					}
				}
			case "filesystem":
				h.identityAdjust = func(id *directoryIdentity) { id.FilesystemUUID = strings.Repeat("cd", 16) }
			case "mount":
				h.identityAdjust = func(id *directoryIdentity) { id.MountID++ }
			case "foreign-project":
				h.attrs[h.binding.Leaves[1].Identity.Inode] = projectAttributes{Flags: 0x2e0, ProjectID: h.r.ProjectID + 1}
			case "foreign-flags":
				h.attrs[h.binding.Leaves[1].Identity.Inode] = projectAttributes{Flags: 0x10}
			case "inheriting-parent":
				h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: 0x200}
			case "in-use-quota":
				record := h.f.records[h.r.ProjectID]
				binary.LittleEndian.PutUint64(record[40:48], 1)
				h.f.records[h.r.ProjectID] = record
			case "second-workspace-leaf":
				h.binding.Leaves[1] = h.binding.Leaves[0]
			case "incomplete-reservation":
				h.r.Epoch.UniqueMountID = 0
			case "parent-root-alias":
				h.binding.Parent.Inode = 2
			case "missing-record-digest":
				h.binding.FreshJournalSHA256 = ""
			}
			if got, err := h.prepare(); err == nil || got != (DirectoryAuthority{}) || h.setAttempts != 0 {
				t.Fatalf("unowned graph mutated: %+v %v", got, err)
			}
			if h.m.journal.Allocations[0].State != AllocationLimitsPrepared {
				t.Fatal("unverified graph bound")
			}
		})
	}
}

// TestDirectoryQuotaPreparedLabelsNeverRepair checks external project/inherit
// removal after publication, preserving data and reporting no new authority.
func TestDirectoryQuotaPreparedLabelsNeverRepair(t *testing.T) {
	h := newDirectoryFixture(t, WorkspaceData)
	authority, err := h.prepare()
	if err != nil {
		t.Fatal(err)
	}
	h.attrs[h.binding.Leaves[0].Identity.Inode] = projectAttributes{Flags: 0xe0}
	if got, err := h.m.InspectDirectories(context.Background(), authority, h.parent, h.leaves); !errors.Is(err, ErrUnknown) || got != (LimitObservation{}) {
		t.Fatalf("cleared prepared label inspected: %+v %v", got, err)
	}
	if _, err := h.prepare(); !errors.Is(err, ErrUnknown) || h.setAttempts != 1 {
		t.Fatalf("prepared label was repaired: %v", err)
	}
}

// TestDirectoryQuotaPreparedPersistenceFailureRecoversOriginalGraph checks the
// complete successor surviving a failed prepared rename without duplicate SET.
func TestDirectoryQuotaPreparedPersistenceFailureRecoversOriginalGraph(t *testing.T) {
	h := newDirectoryFixture(t, AttemptUpperWork)
	base := nativeJournalIO()
	h.m.files.rename = func(root *os.File, initial bool) error {
		next, err := readJournal(root, nextJournalName, base, false)
		if err != nil {
			return err
		}
		if len(next.Allocations) == 1 && next.Allocations[0].State == AllocationDirectoriesPrepared {
			return unix.EIO
		}
		return base.rename(root, initial)
	}
	if got, err := h.prepare(); !errors.Is(err, ErrReopenRequired) || got != (DirectoryAuthority{}) {
		t.Fatalf("prepared rename failure %+v %v", got, err)
	}
	if h.appliedSets != 2 {
		t.Fatal("did not reach complete labels")
	}
	h.reopen()
	if _, err := h.prepare(); err != nil || h.setAttempts != 2 {
		t.Fatalf("recovery repeated labels: %v", err)
	}
}

// TestDirectoryQuotaRejectsLegacyAllocatorSchema preserves the previous schema
// document and refuses to silently migrate checksums or clear retained history.
func TestDirectoryQuotaRejectsLegacyAllocatorSchema(t *testing.T) {
	h := newDirectoryFixture(t, WorkspaceData)
	retained := map[string][]byte{}
	for _, name := range []string{ownerMarkerName, journalName} {
		current, err := readJournal(h.m.root, name, h.m.files, false)
		if err != nil {
			t.Fatal(err)
		}
		legacy := directoryLegacyJournalV1(t, current)
		retained[name] = legacy
		if err := os.WriteFile(filepath.Join(h.f.path, name), legacy, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.m.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := h.f.open(true); !errors.Is(err, ErrUnknown) || got != nil {
		t.Fatalf("legacy schema silently migrated: %v %v", got, err)
	}
	for name, want := range retained {
		after, err := os.ReadFile(filepath.Join(h.f.path, name))
		if err != nil || !bytes.Equal(after, want) {
			t.Fatal("legacy refusal changed document", err)
		}
	}
}

// directoryLegacyJournalV1 reproduces the 0961a91 declaration-order wire shape
// and checksum, including the actual absence of the new directories vocabulary.
func directoryLegacyJournalV1(t *testing.T, current allocationJournal) []byte {
	t.Helper()
	type oldAllocation struct {
		ProjectID uint32           `json:"project_id"`
		Intent    AllocationIntent `json:"intent"`
		State     AllocationState  `json:"state"`
	}
	old := struct {
		SchemaVersion  uint32                 `json:"schema_version"`
		Config         ManagerConfig          `json:"config"`
		Root           FilesystemRootIdentity `json:"root"`
		Epoch          quotaMountEpoch        `json:"epoch"`
		Revision       uint64                 `json:"revision"`
		ParentChecksum string                 `json:"parent_checksum"`
		NextProjectID  uint64                 `json:"next_project_id"`
		Allocations    []oldAllocation        `json:"allocations"`
		Checksum       string                 `json:"checksum"`
	}{SchemaVersion: 1, Config: current.Config, Root: current.Root, Epoch: current.Epoch, Revision: current.Revision, ParentChecksum: current.ParentChecksum, NextProjectID: current.NextProjectID, Allocations: []oldAllocation{}}
	for _, record := range current.Allocations {
		if record.Directories != (DirectoryBinding{}) {
			t.Fatal("cannot represent directory state in historical schema")
		}
		old.Allocations = append(old.Allocations, oldAllocation{record.ProjectID, record.Intent, record.State})
	}
	digest, err := digestJSON(old)
	if err != nil {
		t.Fatal(err)
	}
	old.Checksum = digest
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"directories"`)) {
		t.Fatal("historical wire includes new vocabulary")
	}
	return append(raw, '\n')
}

// TestDirectoryQuotaActiveGraphsCannotOverlap rejects a validly encoded second
// allocation that tries to bind any inode still retained by the first project.
func TestDirectoryQuotaActiveGraphsCannotOverlap(t *testing.T) {
	h := newDirectoryFixture(t, WorkspaceData)
	if _, err := h.prepare(); err != nil {
		t.Fatal(err)
	}
	next := h.m.journal
	next.Allocations = append(append([]Allocation{}, next.Allocations...), Allocation{ProjectID: uint32(next.NextProjectID), Intent: h.f.intent("second-project", WorkspaceData), State: AllocationDirectoriesBound, Directories: h.binding})
	next.NextProjectID++
	next.Revision += 3
	next.ParentChecksum = h.m.journal.Checksum
	if _, err := sealJournal(next); !errors.Is(err, ErrUnknown) {
		t.Fatalf("overlapping active quota graphs accepted: %v", err)
	}
}

// TestDirectoryQuotaInitialBaselineMustBeAccountedAndFit refuses publication
// when synchronized native readback contradicts the empty leaves' admission.
func TestDirectoryQuotaInitialBaselineMustBeAccountedAndFit(t *testing.T) {
	for _, kind := range []string{"missing-inodes", "bytes-over-budget", "inodes-over-budget"} {
		t.Run(kind, func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			h.f.kernel.before = func(event string) {
				if h.appliedSets != 2 || event != "quota:80000702" {
					return
				}
				switch kind {
				case "missing-inodes":
					binary.LittleEndian.PutUint64(h.f.kernel.record[40:48], 0)
				case "bytes-over-budget":
					binary.LittleEndian.PutUint64(h.f.kernel.record[16:24], uint64(h.r.Intent.Policy.AllocatedBytes)+1)
				case "inodes-over-budget":
					binary.LittleEndian.PutUint64(h.f.kernel.record[40:48], uint64(h.r.Intent.Policy.Inodes)+1)
				}
			}
			if got, err := h.prepare(); !errors.Is(err, ErrUnknown) || got != (DirectoryAuthority{}) {
				t.Fatalf("invalid initial baseline published: %+v %v", got, err)
			}
			if h.m.journal.Allocations[0].State != AllocationDirectoriesBound {
				t.Fatal("invalid baseline advanced prepared")
			}
			if _, err := h.prepare(); err == nil || h.setAttempts != 2 {
				t.Fatalf("baseline retry reset labels: %v", err)
			}
		})
	}
}

// TestDirectoryQuotaRejectsInvalidBorrowedDescriptors checks nil/closed/aliased
// handles without taking ownership of or closing the caller's real original FDs.
func TestDirectoryQuotaRejectsInvalidBorrowedDescriptors(t *testing.T) {
	for _, kind := range []string{"nil-parent", "nil-leaf", "closed-parent", "closed-leaf", "duplicate-leaf", "missing-leaf"} {
		t.Run(kind, func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			parent := h.parent
			leaves := append([]*os.File{}, h.leaves...)
			switch kind {
			case "nil-parent":
				parent = nil
			case "nil-leaf":
				leaves[0] = nil
			case "closed-parent", "closed-leaf":
				name := parent.Name()
				if kind == "closed-leaf" {
					name = leaves[0].Name()
				}
				file, err := os.Open(name)
				if err != nil {
					t.Fatal(err)
				}
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
				if kind == "closed-leaf" {
					leaves[0] = file
				} else {
					parent = file
				}
			case "duplicate-leaf":
				leaves[1] = leaves[0]
			case "missing-leaf":
				leaves = leaves[:1]
			}
			if got, err := h.m.PrepareDirectories(context.Background(), h.r, h.binding, parent, leaves); err == nil || got != (DirectoryAuthority{}) || h.setAttempts != 0 {
				t.Fatalf("invalid borrowed descriptors accepted: %+v %v", got, err)
			}
		})
	}
}

// TestDirectoryQuotaSchemaAndFlagsAgree retains the fixed native flag boundary
// and proves every explicit current-schema reservation field remains meaningful.
func TestDirectoryQuotaSchemaAndFlagsAgree(t *testing.T) {
	if directoryAllowedInitialFlags != projectPreservedFlags {
		t.Fatal("durable flags differ from native profile")
	}
	h := newDirectoryFixture(t, WorkspaceData)
	for _, kind := range []string{"project", "manager", "root", "epoch", "identity"} {
		t.Run(kind, func(t *testing.T) {
			r := h.r
			switch kind {
			case "project":
				r.ProjectID = 0
			case "manager":
				r.Config.ManagerID = ""
			case "root":
				r.Root.FilesystemUUID = ""
			case "epoch":
				r.Epoch.BootID = ""
			case "identity":
				r.Intent.OwnerToken = fmt.Sprint(0)
			}
			if err := r.Validate(); err == nil {
				t.Fatal("incomplete reservation accepted")
			}
		})
	}
}
