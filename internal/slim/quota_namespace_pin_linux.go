//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
	"mydocker/internal/workspace"
)

const quotaPinLeaf = "namespace.pin"
const quotaPinMaximumBorrows = 64
const quotaRuntimePinIntentVersion uint32 = 2
const quotaActorPinIntentVersion uint32 = 3

// quotaNamespaceIntent is private pin-birth authority, not a public lifecycle
// receipt or quota publication. The complete original create intent is retained.
type quotaNamespaceIntent struct {
	Version          uint32                           `json:"schema_version"`
	Owner            ownership.OwnerKey               `json:"owner"`
	SandboxID        domain.SandboxID                 `json:"sandbox_id"`
	AttemptID        domain.AttemptID                 `json:"attempt_id"`
	Quota            storagequota.AllocationIntent    `json:"quota"`
	Init             isolation.ProcessEvidence        `json:"init"`
	Namespace        isolation.MountNamespaceIdentity `json:"namespace"`
	Cgroup           quotaPinIdentity                 `json:"cgroup"`
	Root             isolation.MountRootIdentity      `json:"namespace_root"`
	ActorIncarnation string                           `json:"actor_incarnation,omitempty"`
	ActorBirthSHA256 string                           `json:"actor_birth_sha256,omitempty"`
}

// validate binds scope and immutable originals without inventing live quota.
// Historical v1 retains its raw-ID hexadecimal fixture names; fresh v2 uses the
// exact runtime SHA-256 names. Actor v3 adds its original process incarnation;
// empty actor fields preserve exact historical v1/v2 bytes, with no migration.
func (intent quotaNamespaceIntent) validate() error {
	if (intent.Version != 1 && intent.Version != quotaRuntimePinIntentVersion && intent.Version != quotaActorPinIntentVersion) || intent.Owner.Validate() != nil || intent.SandboxID.Validate() != nil || intent.AttemptID.Validate() != nil || intent.Quota.Validate() != nil || intent.Init.Validate() != nil {
		return errors.New("invalid quota namespace birth intent")
	}
	if intent.Version == quotaActorPinIntentVersion {
		if !validDigest(intent.ActorIncarnation) || !validDigest(intent.ActorBirthSHA256) {
			return errors.New("actor pin lacks original incarnation binding")
		}
	} else if intent.ActorIncarnation != "" || intent.ActorBirthSHA256 != "" {
		return errors.New("historical pin cannot acquire actor authority")
	}
	q := intent.Quota
	if q.Policy.Scope != storagequota.AttemptUpperWork || q.OperationID != intent.Owner.OperationID || q.Target != intent.Owner.Target || q.Generation != uint64(intent.Owner.Generation) || q.OwnerToken != intent.Owner.Token || q.SandboxID != string(intent.SandboxID) || q.AttemptID != string(intent.AttemptID) {
		return errors.New("quota namespace original create scope differs")
	}
	if intent.Namespace.Device == 0 || intent.Namespace.Inode == 0 || intent.Root.Device == 0 || intent.Root.Inode == 0 || intent.Root.MountID == 0 || intent.Cgroup.Device == 0 || intent.Cgroup.Inode == 0 || intent.Cgroup.MountID == 0 || intent.Cgroup.UniqueMountID == 0 || intent.Cgroup.Magic != unix.CGROUP2_SUPER_MAGIC || intent.Cgroup.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errors.New("quota namespace live identities are incomplete")
	}
	parent := "sandbox-" + fmt.Sprintf("%x", string(intent.SandboxID))
	leaf := "attempt-" + fmt.Sprintf("%x", string(intent.AttemptID))
	if intent.Version == quotaRuntimePinIntentVersion || intent.Version == quotaActorPinIntentVersion {
		parent = fmt.Sprintf("sandbox-%x", sha256.Sum256([]byte(intent.SandboxID)))
		leaf = fmt.Sprintf("attempt-%x", sha256.Sum256([]byte(intent.AttemptID)))
	}
	if filepath.Base(intent.Init.CgroupPath) != leaf || filepath.Base(filepath.Dir(intent.Init.CgroupPath)) != parent {
		return errors.New("quota init cgroup is not its exact Attempt scope")
	}
	return nil
}

// quotaPinRecord is a separate append-only schema, leaving FileStore and receipt
// formats unchanged. Self identity detects same-byte journal replacement.
type quotaPinRecord struct {
	Version         uint32                           `json:"schema_version"`
	Phase           string                           `json:"phase"`
	Sequence        uint32                           `json:"sequence"`
	Intent          quotaNamespaceIntent             `json:"intent"`
	Boot            string                           `json:"boot_id"`
	HostNamespace   isolation.MountNamespaceIdentity `json:"host_namespace"`
	Root            quotaPinIdentity                 `json:"pin_root"`
	Leaf            quotaPinIdentity                 `json:"bare_leaf"`
	Tree            quotaPinIdentity                 `json:"pin_tree"`
	File            quotaPinIdentity                 `json:"record_file"`
	Previous        string                           `json:"previous"`
	FreezeOperation operation.OperationID            `json:"freeze_operation"`
	Checksum        string                           `json:"checksum"`
}

// quotaNamespacePin owns one original root flock and serializes the complete
// synchronous session. Close releases its controller FD, never its persistent pin.
type quotaNamespacePin struct {
	mu               sync.Mutex
	path             string
	root             *os.File
	identity         quotaPinIdentity
	host             quotaPinHost
	intent           quotaNamespaceIntent
	ops              quotaPinOps
	records          []quotaPinRecord
	frozen           bool
	reopened         bool
	tainted          bool
	closeErr         error
	childless        *quotaChildlessOwner
	childlessHistory bool
	fixed            *quotaFixedCommandOwner
	fixedHistory     bool
	actor            *storageActorPinOwner
	workspacePeer    *workspace.ExecutorPinPeer
}

// newQuotaNamespacePin creates or reopens only an explicitly selected private
// component root. It is used by the default-off fixture; engine wiring is absent.
func newQuotaNamespacePin(ctx context.Context, path string, intent quotaNamespaceIntent, create bool) (*quotaNamespacePin, error) {
	return openQuotaNamespacePin(ctx, path, intent, create, systemQuotaPinOps())
}

// openQuotaNamespacePin exposes native operations as seams for ordinary tests.
// An existing, missing, cross-boot or partly born root is never reinitialized.
func openQuotaNamespacePin(ctx context.Context, path string, intent quotaNamespaceIntent, create bool, ops quotaPinOps) (_ *quotaNamespacePin, resultErr error) {
	if ctx == nil || ctx.Err() != nil || intent.validate() != nil {
		return nil, errors.New("invalid quota pin context or intent")
	}
	if ops.openRoot == nil || ops.identity == nil || ops.namespace == nil || ops.host == nil || ops.source == nil || ops.clone == nil || ops.attributes == nil || ops.move == nil || ops.temporary == nil || ops.link == nil || ops.close == nil || ops.sync == nil || ops.session == nil {
		return nil, errors.New("incomplete quota pin backend")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	root, err := ops.openRoot(path)
	if err != nil {
		return nil, err
	}
	s := &quotaNamespacePin{path: path, root: root, intent: intent, ops: ops}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, ops.close(root))
		}
	}()
	if err = unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	s.identity, err = ops.identity(root)
	if err != nil {
		return nil, err
	}
	s.host, err = ops.host()
	if err != nil {
		return nil, err
	}
	if s.host.Boot != intent.Init.BootID || s.host.Namespace == intent.Namespace {
		return nil, errors.New("quota pin forbids host namespace or a different boot")
	}
	if _, err = s.checkRoot(ctx); err != nil {
		return nil, err
	}
	names, err := s.names()
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		if !create {
			return nil, errors.New("quota pin birth missing; explicit creation required")
		}
		if err = s.create(ctx); err != nil {
			return nil, err
		}
	} else {
		s.reopened = true
		if err = s.load(ctx); err != nil {
			return nil, err
		}
		if len(s.records) < 2 || s.records[1].Phase != "private" {
			return nil, errors.New("quota pin birth is incomplete; preserve original effects")
		}
		if err = s.observePin(ctx); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// close releases only the exclusive controller root; unpin and retirement remain
// unavailable because this component cannot prove the global reference graph.
func (s *quotaNamespacePin) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeRootLocked()
}

// closeRootLocked drops the retained controller descriptor before its owning
// actor normally unmounts the private ext4 tree. Callers hold the pin lock.
func (s *quotaNamespacePin) closeRootLocked() error {
	if s.root == nil {
		return s.closeErr
	}
	original := s.root
	s.root = nil
	s.closeErr = s.ops.close(original)
	if s.closeErr != nil {
		s.tainted = true
	}
	return s.closeErr
}

// names lists through a new root-relative FD without advancing the retained root.
func (s *quotaNamespacePin) names() (out []string, resultErr error) {
	fd, err := unix.Openat(int(s.root.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "quota-pin-inventory")
	defer func() {
		resultErr = errors.Join(resultErr, s.ops.close(f))
		if resultErr != nil {
			out = nil
			s.tainted = true
		}
	}()
	out, err = f.Readdirnames(2*quotaPinMaximumBorrows + 8)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(out) > 2*quotaPinMaximumBorrows+4 {
		return nil, errors.New("quota pin inventory exceeds bound")
	}
	sort.Strings(out)
	return out, nil
}

// checkRoot reopens the named original and checks full host mount inventory.
// It never adopts a renamed root, new inode, mount epoch or foreign child mount.
func (s *quotaNamespacePin) checkRoot(ctx context.Context) (quotaPinHost, error) {
	if ctx == nil || ctx.Err() != nil || s.root == nil || s.tainted {
		return quotaPinHost{}, errors.New("quota pin controller unavailable or uncertain")
	}
	held, err := s.ops.identity(s.root)
	if err != nil {
		return quotaPinHost{}, err
	}
	f, err := s.ops.openRoot(s.path)
	if err != nil {
		return quotaPinHost{}, err
	}
	named, err := s.ops.identity(f)
	err = errors.Join(err, s.ops.close(f))
	if err != nil {
		s.tainted = true
		return quotaPinHost{}, err
	}
	if held != s.identity || named != s.identity || held.Magic != unix.EXT4_SUPER_MAGIC || held.Mode != unix.S_IFDIR|0700 || held.UID != 0 || held.GID != 0 {
		return quotaPinHost{}, errors.New("quota pin original root differs")
	}
	host, err := s.ops.host()
	if err != nil {
		return quotaPinHost{}, err
	}
	if host.Boot != s.host.Boot || host.Namespace != s.host.Namespace || host.Namespace == s.intent.Namespace {
		return quotaPinHost{}, errors.New("quota pin host epoch differs")
	}
	rootCount := 0
	pinCount := 0
	expectedNS := fmt.Sprintf("mnt:[%d]", s.intent.Namespace.Inode)
	peer := s.workspacePeer
	if peer != nil && (s.actor == nil || s.intent.Version != quotaActorPinIntentVersion || s.actor.reference.Incarnation != s.intent.ActorIncarnation || s.actor.reference.BirthSHA256 != s.intent.ActorBirthSHA256 || s.actor.reference.Owner != s.intent.Owner || s.actor.reference.SandboxID != s.intent.SandboxID || s.actor.reference.AttemptID != s.intent.AttemptID || peer.ParentMountID != peer.Intent.PinRoot.MountID || filepath.Base(peer.Path) != peer.Intent.PinKey || s.intent.Owner != peer.Intent.Owner || s.intent.AttemptID != peer.Intent.AttemptID || strings.HasPrefix(peer.Path, s.path+"/") || s.path == peer.Path) {
		return quotaPinHost{}, errors.New("quota pin Workspace peer differs from original actor")
	}
	peerSeen, peerParentSeen := false, false
	for _, m := range host.Mounts {
		if m.Target == s.path {
			rootCount++
			if m.ID != held.MountID || m.Device != held.Device || m.Filesystem != "ext4" || len(m.Optional) != 0 || !quotaPinOption(m.Options, "rw") {
				return quotaPinHost{}, errors.New("quota pin root is not an original private ext4 mount")
			}
		}
		if strings.HasPrefix(m.Target, s.path+"/") {
			if m.Target != filepath.Join(s.path, quotaPinLeaf) || m.Filesystem != "nsfs" || len(m.Optional) != 0 {
				return quotaPinHost{}, errors.New("foreign quota pin child mount")
			}
			pinCount++
		}
		if peer != nil && m.Target == filepath.Dir(peer.Path) {
			if peerParentSeen {
				return quotaPinHost{}, errors.New("stacked Workspace pin root")
			}
			if err := peer.VerifyParent(m.ID, m.Device, m.Filesystem, m.Optional, m.Options); err != nil {
				return quotaPinHost{}, err
			}
			peerParentSeen = true
		}
		if peer != nil && m.Target == peer.Path {
			if peerSeen {
				return quotaPinHost{}, errors.New("stacked Workspace peer mount")
			}
			if err := peer.VerifyRow(host.Boot, ownership.WorkspaceNamespaceIdentity(host.Namespace), ownership.WorkspaceNamespaceIdentity(s.intent.Namespace), m.ID, m.Parent, m.Device, m.Root, m.Target, m.Filesystem, m.Options, m.Optional); err != nil {
				return quotaPinHost{}, err
			}
			peerSeen = true
		} else if m.Filesystem == "nsfs" && m.Root == expectedNS && m.Target != filepath.Join(s.path, quotaPinLeaf) {
			return quotaPinHost{}, errors.New("quota namespace has another host pin")
		}
	}
	if rootCount != 1 || pinCount > 1 || peer != nil && (!peerSeen || !peerParentSeen) {
		return quotaPinHost{}, errors.New("ambiguous quota pin mount inventory")
	}
	return host, ctx.Err()
}

// quotaPinOption tests complete option tokens, never substrings or aliases.
func quotaPinOption(options []string, want string) bool {
	for _, option := range options {
		if option == want {
			return true
		}
	}
	return false
}

// openLeaf opens only a fixed direct child under the retained original root.
func (s *quotaNamespacePin) openLeaf(name string) (*os.File, error) {
	fd, err := unix.Openat(int(s.root.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "quota-pin-"+name), nil
}

// recordName maps the bounded immutable sequence into a closed vocabulary.
func quotaPinRecordName(index int) string { return fmt.Sprintf("record-%03d.json", index) }

// recordChecksum binds every original and transition without self recursion.
func quotaPinRecordChecksum(r quotaPinRecord) (string, error) {
	r.Checksum = ""
	return ownership.EvidenceDigest(r)
}

// writeRecord persists an anonymous original before publishing its exclusive name.
// Any uncertain write/link/sync fences this instance; no record is overwritten.
func (s *quotaNamespacePin) writeRecord(ctx context.Context, r quotaPinRecord) (resultErr error) {
	defer func() {
		if resultErr != nil {
			s.tainted = true
		}
	}()
	if _, err := s.checkRoot(ctx); err != nil {
		return err
	}
	if err := s.verifyRecords(ctx); err != nil {
		return err
	}
	f, err := s.ops.temporary(s.root)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, s.ops.close(f)) }()
	r.File, err = s.ops.identity(f)
	if err != nil {
		return err
	}
	if r.File.Mode != unix.S_IFREG|0600 || r.File.UID != 0 || r.File.GID != 0 || r.File.Magic != unix.EXT4_SUPER_MAGIC || r.File.Device != s.identity.Device || r.File.MountID != s.identity.MountID || r.File.UniqueMountID != s.identity.UniqueMountID {
		return errors.New("invalid quota pin record inode")
	}
	r.Checksum, err = quotaPinRecordChecksum(r)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(raw) > 64<<10 {
		return errors.New("quota pin record oversized")
	}
	if n, e := f.Write(raw); e != nil || n != len(raw) {
		return errors.Join(errors.New("quota pin record short write"), e)
	}
	if err = s.ops.sync(f); err != nil {
		return err
	}
	if _, err = s.checkRoot(ctx); err != nil {
		return err
	}
	if err = s.ops.link(f, s.root, quotaPinRecordName(len(s.records))); err != nil {
		return err
	}
	if err = s.ops.sync(s.root); err != nil {
		return err
	}
	read, err := s.readRecord(quotaPinRecordName(len(s.records)))
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(read, r) {
		return errors.New("quota pin publication changed")
	}
	s.records = append(s.records, r)
	return s.verifyRecords(ctx)
}

// verifyRecords rechecks every retained original after callback or persistence
// hooks, so an earlier birth cannot disappear during a later record operation.
func (s *quotaNamespacePin) verifyRecords(ctx context.Context) error {
	for i, original := range s.records {
		actual, err := s.readRecord(quotaPinRecordName(i))
		if err != nil {
			return err
		}
		if actual != original {
			return errors.New("quota pin retained original changed")
		}
	}
	_, err := s.checkRoot(ctx)
	return err
}

// readRecord requires original file identity and complete canonical wire shape.
func (s *quotaNamespacePin) readRecord(name string) (out quotaPinRecord, resultErr error) {
	f, err := s.openLeaf(name)
	if err != nil {
		return out, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, s.ops.close(f))
		if resultErr != nil {
			out = quotaPinRecord{}
			s.tainted = true
		}
	}()
	identity, err := s.ops.identity(f)
	if err != nil {
		return out, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return out, err
	}
	if identity.Mode != unix.S_IFREG|0600 || identity.UID != 0 || identity.GID != 0 || identity.Magic != unix.EXT4_SUPER_MAGIC || identity.Device != s.identity.Device || identity.MountID != s.identity.MountID || identity.UniqueMountID != s.identity.UniqueMountID || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Size <= 0 || st.Size > 64<<10 {
		return out, errors.New("quota pin record is not an original private bounded regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if err != nil || len(raw) > 64<<10 {
		return out, errors.Join(errors.New("quota pin record read failed"), err)
	}
	if err = strictjson.Decode(raw, &out); err != nil {
		return out, err
	}
	canonical, err := json.Marshal(out)
	if err != nil || !bytes.Equal(raw, canonical) {
		return out, errors.Join(errors.New("quota pin record is not complete canonical JSON"), err)
	}
	want, err := quotaPinRecordChecksum(out)
	if err != nil || want != out.Checksum || out.Version != 1 || out.Intent != s.intent || out.Boot != s.host.Boot || out.HostNamespace != s.host.Namespace || out.Root != s.identity || out.File != identity {
		return out, errors.Join(errors.New("quota pin record original differs"), err)
	}
	return out, nil
}

// load verifies the entire dense graph, refusing unclosed borrows after reopen.
func (s *quotaNamespacePin) load(ctx context.Context) error {
	names, err := s.names()
	if err != nil {
		return err
	}
	var journal []quotaPinRecord
	pinFound := false
	for _, name := range names {
		if name == quotaChildlessDirectory || name == quotaFixedCommandDirectory {
			if name == quotaChildlessDirectory {
				s.childlessHistory = true
			} else {
				s.fixedHistory = true
			}
			file, err := s.openLeaf(name)
			if err != nil {
				return err
			}
			id, err := s.ops.identity(file)
			err = errors.Join(err, s.ops.close(file))
			if err != nil || id.Mode != unix.S_IFDIR|0700 || id.UID != 0 || id.GID != 0 || id.Device != s.identity.Device || id.MountID != s.identity.MountID || id.UniqueMountID != s.identity.UniqueMountID {
				return errors.Join(errors.New("invalid original quota owner journal directory"), err)
			}
			continue
		}
		if name == quotaPinLeaf {
			pinFound = true
			continue
		}
		if name != quotaPinRecordName(len(journal)) {
			return errors.New("quota pin journal has unknown entry or gap")
		}
		r, e := s.readRecord(name)
		if e != nil {
			return e
		}
		journal = append(journal, r)
	}
	if !pinFound || len(journal) == 0 {
		return errors.New("quota pin originals missing")
	}
	for index, r := range journal {
		if index == 0 {
			if r.Phase != "birth" || r.Sequence != 0 || r.Previous != "" || r.FreezeOperation != "" {
				return errors.New("invalid quota pin birth")
			}
			continue
		}
		previous := journal[index-1]
		if r.Previous != previous.Checksum || r.Leaf != journal[0].Leaf || r.Tree != journal[0].Tree {
			return errors.New("quota pin transition detached from birth")
		}
		switch r.Phase {
		case "private":
			if index != 1 || r.Sequence != 0 || r.FreezeOperation != "" {
				return errors.New("invalid quota private checkpoint")
			}
		case "borrow-open":
			if (previous.Phase != "private" && previous.Phase != "borrow-closed") || r.Sequence != previous.Sequence+1 || r.Sequence > quotaPinMaximumBorrows || r.FreezeOperation != "" {
				return errors.New("invalid quota borrow start")
			}
		case "borrow-closed":
			if previous.Phase != "borrow-open" || r.Sequence != previous.Sequence || r.FreezeOperation != "" {
				return errors.New("invalid quota borrow closure")
			}
		case "frozen":
			if index != len(journal)-1 || (previous.Phase != "private" && previous.Phase != "borrow-closed") || r.Sequence != previous.Sequence || r.FreezeOperation.Validate() != nil {
				return errors.New("invalid quota borrow freeze")
			}
		default:
			return errors.New("unsupported quota pin phase")
		}
	}
	if journal[len(journal)-1].Phase == "borrow-open" {
		return errors.New("quota pin has an unclosed durable borrow; no recovery adoption")
	}
	if len(s.records) > len(journal) {
		return errors.New("quota pin original records disappeared")
	}
	for i, r := range s.records {
		if r != journal[i] {
			return errors.New("quota pin original record replaced")
		}
	}
	s.records = journal
	s.frozen = journal[len(journal)-1].Phase == "frozen"
	_, err = s.checkRoot(ctx)
	return err
}

// nextRecord retains full birth provenance for each irreversible transition.
func (s *quotaNamespacePin) nextRecord(phase string, sequence uint32) quotaPinRecord {
	r := s.records[0]
	r.Phase = phase
	r.Sequence = sequence
	r.Previous = s.records[len(s.records)-1].Checksum
	r.File = quotaPinIdentity{}
	r.Checksum = ""
	return r
}

// create journals both detached originals before name publication or move_mount.
// Incomplete creation keeps its original effects; there is no guessed rollback.
func (s *quotaNamespacePin) create(ctx context.Context) (resultErr error) {
	err := s.ops.source(ctx, s.intent, func(source *os.File) (innerErr error) {
		ns, err := s.ops.namespace(source)
		if err != nil || ns != s.intent.Namespace {
			return errors.Join(errors.New("quota source namespace differs"), err)
		}
		leaf, err := s.ops.temporary(s.root)
		if err != nil {
			return err
		}
		defer func() { innerErr = errors.Join(innerErr, s.ops.close(leaf)) }()
		tree, err := s.ops.clone(source)
		if err != nil {
			return err
		}
		defer func() { innerErr = errors.Join(innerErr, s.ops.close(tree)) }()
		if err = s.ops.attributes(tree); err != nil {
			return err
		}
		leafID, err := s.ops.identity(leaf)
		if err != nil {
			return err
		}
		treeID, err := s.ops.identity(tree)
		if err != nil {
			return err
		}
		if leafID.Mode != unix.S_IFREG|0600 || leafID.UID != 0 || leafID.GID != 0 || leafID.Magic != unix.EXT4_SUPER_MAGIC || leafID.Device != s.identity.Device || leafID.MountID != s.identity.MountID || leafID.UniqueMountID != s.identity.UniqueMountID || treeID.Magic != unix.NSFS_MAGIC || treeID.Device != ns.Device || treeID.Inode != ns.Inode || treeID.MountID == 0 || treeID.UniqueMountID == 0 {
			return errors.New("invalid quota detached pin originals")
		}
		birth := quotaPinRecord{Version: 1, Phase: "birth", Intent: s.intent, Boot: s.host.Boot, HostNamespace: s.host.Namespace, Root: s.identity, Leaf: leafID, Tree: treeID}
		if err = s.writeRecord(ctx, birth); err != nil {
			return err
		}
		if err = s.ops.sync(leaf); err != nil {
			return err
		}
		if err = s.verifyRecords(ctx); err != nil {
			return err
		}
		if actual, e := s.ops.identity(leaf); e != nil || actual != leafID {
			return errors.Join(errors.New("quota bare leaf drift before publication"), e)
		}
		if actual, e := s.ops.identity(tree); e != nil || actual != treeID {
			return errors.Join(errors.New("quota detached tree drift before publication"), e)
		}
		if err = s.ops.link(leaf, s.root, quotaPinLeaf); err != nil {
			return err
		}
		if err = s.ops.sync(s.root); err != nil {
			return err
		}
		published, err := s.openLeaf(quotaPinLeaf)
		if err != nil {
			return err
		}
		defer func() { innerErr = errors.Join(innerErr, s.ops.close(published)) }()
		actual, err := s.ops.identity(published)
		if err != nil || actual != leafID {
			return errors.Join(errors.New("quota pin leaf changed before attach"), err)
		}
		if _, err = s.checkRoot(ctx); err != nil {
			return err
		}
		if err = s.verifyRecords(ctx); err != nil {
			return err
		}
		if actual, e := s.ops.identity(published); e != nil || actual != leafID {
			return errors.Join(errors.New("quota published leaf drift before move"), e)
		}
		if actual, e := s.ops.identity(tree); e != nil || actual != treeID {
			return errors.Join(errors.New("quota detached tree drift before move"), e)
		}
		if err = s.ops.move(tree, published); err != nil {
			return err
		}
		if err = s.observePin(ctx); err != nil {
			return err
		}
		return s.withPin(ctx, true, nil)
	})
	if err != nil {
		return err
	}
	if err = s.observePin(ctx); err != nil {
		return err
	}
	return s.writeRecord(ctx, s.nextRecord("private", 0))
}

// observePin matches the original mounted tree plus the complete host inventory.
func (s *quotaNamespacePin) observePin(ctx context.Context) (resultErr error) {
	host, err := s.checkRoot(ctx)
	if err != nil {
		return err
	}
	if len(s.records) == 0 {
		return errors.New("quota pin birth missing")
	}
	birth := s.records[0]
	f, err := s.openLeaf(quotaPinLeaf)
	if err != nil {
		return err
	}
	defer func() {
		resultErr = errors.Join(resultErr, s.ops.close(f))
		if resultErr != nil {
			s.tainted = true
		}
	}()
	id, err := s.ops.identity(f)
	if err != nil || id != birth.Tree {
		return errors.Join(errors.New("quota live pin differs from detached original"), err)
	}
	ns, err := s.ops.namespace(f)
	if err != nil || ns != s.intent.Namespace {
		return errors.Join(errors.New("quota pin namespace differs"), err)
	}
	found := 0
	for _, row := range host.Mounts {
		if row.Target == filepath.Join(s.path, quotaPinLeaf) {
			found++
			if row.ID != id.MountID || row.Device != id.Device || row.Filesystem != "nsfs" || row.Root != fmt.Sprintf("mnt:[%d]", ns.Inode) || len(row.Optional) != 0 {
				return errors.New("quota pin mount row differs")
			}
			for _, option := range []string{"rw", "nosuid", "nodev", "noexec"} {
				if !quotaPinOption(row.Options, option) {
					return errors.New("quota pin mount flags differ")
				}
			}
		}
	}
	if found != 1 {
		return errors.New("quota original pin mount absent")
	}
	return ctx.Err()
}

// withPin keeps its temporary FD until the session has restored root/cwd and
// closed every helper descriptor; a failure cannot yield a borrow-closed record.
func (s *quotaNamespacePin) withPin(ctx context.Context, prepare bool, action func(context.Context, *isolation.BorrowedMountSession) error) (resultErr error) {
	if err := s.observePin(ctx); err != nil {
		return err
	}
	f, err := s.openLeaf(quotaPinLeaf)
	if err != nil {
		return err
	}
	defer func() {
		resultErr = errors.Join(resultErr, s.ops.close(f))
		if resultErr != nil {
			s.tainted = true
		}
	}()
	id, err := s.ops.identity(f)
	if err != nil || id != s.records[0].Tree {
		return errors.Join(errors.New("borrowed quota pin replaced"), err)
	}
	actionErr := s.ops.session(ctx, f, s.intent, prepare, action)
	after, idErr := s.ops.identity(f)
	if idErr == nil && after != id {
		idErr = errors.New("quota pin descriptor changed during session")
	}
	return errors.Join(actionErr, idErr, s.observePin(ctx), ctx.Err())
}

// borrow serializes durable acquire and exact native session through all closes.
// The trusted callback cannot fork, retain, close or transfer borrowed references.
func (s *quotaNamespacePin) borrow(ctx context.Context, action func(context.Context, *isolation.BorrowedMountSession) error) error {
	return s.borrowOwned(ctx, nil, action)
}

// borrowOwned accepts only the original childless owner after its private adoption.
// Ordinary old pin callers have no owner and retain the existing borrow protocol.
func (s *quotaNamespacePin) borrowOwned(ctx context.Context, owner *quotaChildlessOwner, action func(context.Context, *isolation.BorrowedMountSession) error) (resultErr error) {
	return s.borrowPrincipal(ctx, owner, nil, nil, action)
}

// borrowFixedOwned admits only the original fixed-session controller; the raw
// pin and childless owner cannot borrow after this distinct adoption.
func (s *quotaNamespacePin) borrowFixedOwned(ctx context.Context, owner *quotaFixedCommandOwner, action func(context.Context, *isolation.BorrowedMountSession) error) error {
	return s.borrowPrincipal(ctx, nil, owner, nil, action)
}

// borrowPrincipal keeps all concrete owner kinds disjoint while retaining the
// existing durable synchronous borrow and all descriptor/restore checks.
func (s *quotaNamespacePin) borrowPrincipal(ctx context.Context, owner *quotaChildlessOwner, fixed *quotaFixedCommandOwner, actor *storageActorPinOwner, action func(context.Context, *isolation.BorrowedMountSession) error) (resultErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if s.childless != owner || s.fixed != fixed || s.actor != actor || owner != nil && fixed != nil || actor != nil && (owner != nil || fixed != nil) || s.intent.Version == quotaActorPinIntentVersion && actor == nil {
		return errors.New("quota pin belongs to its original lifecycle owner")
	}
	if action == nil {
		return errors.New("quota pin callback required")
	}
	if _, err := s.checkRoot(ctx); err != nil {
		return err
	}
	if err := s.load(ctx); err != nil {
		return err
	}
	if s.frozen || s.reopened {
		return errors.New("quota namespace borrowing is frozen or requires owner recovery")
	}
	last := s.records[len(s.records)-1]
	if last.Sequence >= quotaPinMaximumBorrows {
		return errors.New("quota namespace borrow journal exhausted")
	}
	if err := s.writeRecord(ctx, s.nextRecord("borrow-open", last.Sequence+1)); err != nil {
		return err
	}
	if err := s.withPin(ctx, false, action); err != nil {
		return err
	}
	if err := s.writeRecord(ctx, s.nextRecord("borrow-closed", last.Sequence+1)); err != nil {
		return err
	}
	return errors.Join(s.observePin(ctx), s.verifyRecords(ctx))
}

// freeze waits for this controller's synchronous borrow, then durably denies
// every future borrow. It provides no proof about init, queued SCM_RIGHTS, external
// data FDs, cgroup emptiness, namespace destruction, unpin or quota retirement.
func (s *quotaNamespacePin) freeze(ctx context.Context, cleanup operation.OperationID) error {
	return s.freezeOwned(ctx, nil, cleanup)
}

// freezeOwned serializes the exact adopted owner through irreversible freeze.
func (s *quotaNamespacePin) freezeOwned(ctx context.Context, owner *quotaChildlessOwner, cleanup operation.OperationID) error {
	return s.freezePrincipal(ctx, owner, nil, nil, cleanup)
}

// freezeFixedOwned closes only the original fixed-session pin admission. It
// supplies no process/domain closure proof and never grants teardown by itself.
func (s *quotaNamespacePin) freezeFixedOwned(ctx context.Context, owner *quotaFixedCommandOwner, cleanup operation.OperationID) error {
	return s.freezePrincipal(ctx, nil, owner, nil, cleanup)
}

// freezePrincipal irreversibly records the exact adopted owner cleanup identity
// while preserving old unowned pin behavior and rejecting both reopened owners.
func (s *quotaNamespacePin) freezePrincipal(ctx context.Context, owner *quotaChildlessOwner, fixed *quotaFixedCommandOwner, actor *storageActorPinOwner, cleanup operation.OperationID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if s.reopened && (s.childlessHistory || s.fixedHistory || s.intent.Version == quotaActorPinIntentVersion) {
		return errors.New("reopened lifecycle owner history is read-only")
	}
	if s.childless != owner || s.fixed != fixed || s.actor != actor || owner != nil && fixed != nil || actor != nil && (owner != nil || fixed != nil) || s.intent.Version == quotaActorPinIntentVersion && actor == nil {
		return errors.New("quota freeze lacks original lifecycle owner")
	}
	if err := cleanup.Validate(); err != nil {
		return err
	}
	if _, err := s.checkRoot(ctx); err != nil {
		return err
	}
	if err := s.load(ctx); err != nil {
		return err
	}
	if s.frozen {
		if s.records[len(s.records)-1].FreezeOperation != cleanup {
			return errors.New("quota freeze operation conflicts")
		}
		return s.observePin(ctx)
	}
	s.frozen = true
	if err := s.observePin(ctx); err != nil {
		s.tainted = true
		return err
	}
	r := s.nextRecord("frozen", s.records[len(s.records)-1].Sequence)
	r.FreezeOperation = cleanup
	return s.writeRecord(ctx, r)
}
