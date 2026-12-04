//go:build linux

package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

// AttachmentStoreConfig requires two separately prepared roots and real strong-namespace/quiescence boundaries; empty configuration never enables mounting.
type AttachmentStoreConfig struct {
	PinRoot    string
	Sources    *FileStore
	Namespaces provider.WorkspaceNamespaceAccess
	Quiescence provider.WorkspaceQuiescenceVerifier
}

// AttachmentStore owns only an exclusive pin-root descriptor; shutdown never silently removes persistent pins or releases leases.
type AttachmentStore struct {
	mu         sync.Mutex
	tainted    bool
	actorQuota bool
	config     AttachmentStoreConfig
	root       *os.File
	identity   attachmentIdentity
	host       attachmentHost
	ops        attachmentOps
	source     func(context.Context, ownership.WorkspaceAttachmentBinding) (*os.File, error)
}

// NewAttachmentStore validates an operator-created ext4 private mountpoint and locks it without creating directories, journal files or mounts.
func NewAttachmentStore(ctx context.Context, c AttachmentStoreConfig) (*AttachmentStore, error) {
	if c.Sources == nil || c.Namespaces == nil || c.Quiescence == nil {
		return nil, errors.New("workspace attachment requires sources, namespace access and quiescence verifier")
	}
	if attachmentUnder(c.PinRoot, c.Sources.path) || attachmentUnder(c.Sources.path, c.PinRoot) {
		return nil, errors.New("workspace source and pin roots overlap")
	}
	return newAttachmentStore(ctx, c, systemAttachmentOps(), func(ctx context.Context, b ownership.WorkspaceAttachmentBinding) (*os.File, error) {
		request, err := attachmentSourceRequest(b)
		if err != nil {
			return nil, err
		}
		return c.Sources.OpenSource(ctx, request, b.Source)
	})
}

// NewQuotaAttachmentStore opens the separately prepared pin root for the
// externally owned quota source. Each operation supplies a scoped duplicate
// of the data FD already verified by the same source owner.
func NewQuotaAttachmentStore(ctx context.Context, c AttachmentStoreConfig, duplicate func(context.Context, ownership.WorkspaceAttachmentBinding) (*os.File, error)) (*AttachmentStore, error) {
	if c.Sources == nil || c.Namespaces == nil || c.Quiescence == nil || duplicate == nil || attachmentUnder(c.PinRoot, c.Sources.path) || attachmentUnder(c.Sources.path, c.PinRoot) {
		return nil, errors.New("quota Workspace attachment requires distinct original source and pin roots")
	}
	store, err := newAttachmentStore(ctx, c, systemAttachmentOps(), duplicate)
	if err == nil {
		store.actorQuota = true
	}
	return store, err
}

// newAttachmentStore exposes only deterministic internal seams for unprivileged temporary-directory fixtures.
func newAttachmentStore(ctx context.Context, c AttachmentStoreConfig, ops attachmentOps, source func(context.Context, ownership.WorkspaceAttachmentBinding) (*os.File, error)) (*AttachmentStore, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	if c.Sources == nil || c.Namespaces == nil || c.Quiescence == nil || source == nil || ops.identity == nil || ops.namespace == nil || ops.host == nil || ops.clone == nil || ops.attributes == nil || ops.move == nil || ops.unmount == nil || ops.temporary == nil || ops.link == nil || ops.sync == nil || ops.close == nil || ops.session == nil {
		return nil, ErrUnknown
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	root, err := openAbsoluteDirectory(c.PinRoot)
	if err != nil {
		return nil, err
	}
	identity, err := ops.identity(root)
	if err == nil && (identity.Mode != unix.S_IFDIR|0o700 || identity.UID != 0 || identity.GID != 0 || identity.UUID == "" || identity.Magic != unix.EXT4_SUPER_MAGIC) {
		err = errors.New("workspace pin root must be root-owned 0700 ext4")
	}
	var host attachmentHost
	if err == nil {
		host, err = ops.host()
	}
	if err == nil {
		err = unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	}
	store := &AttachmentStore{config: c, root: root, identity: identity, host: host, ops: ops, source: source}
	closeFile := ops.close
	store.ops.close = func(f *os.File) error {
		err := closeFile(f)
		if err != nil {
			store.tainted = true
		}
		return err
	}
	session := ops.session
	store.ops.session = func(ctx context.Context, f *os.File, ns ownership.WorkspaceNamespaceIdentity, root ownership.WorkspacePathIdentity, action func(int, func() ([]attachmentMount, error)) error) error {
		err := session(ctx, f, ns, root, action)
		if err != nil {
			store.tainted = true
		}
		return err
	}
	if err == nil {
		_, err = store.verifyRoot(ctx)
	}
	if err != nil {
		return nil, errors.Join(err, ops.close(root))
	}
	return store, nil
}

// Close releases the root lock only after serialized operations finish; retained namespace mounts require explicit cleanup.
func (s *AttachmentStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root == nil {
		return nil
	}
	f := s.root
	s.root = nil
	return s.ops.close(f)
}

// operate binds every host effect to the constructor's namespace and verifies root identity and cancellation before returning evidence.
func (s *AttachmentStore) operate(ctx context.Context, action func(attachmentHost) error) (resultErr error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	s.mu.Lock()
	defer s.mu.Unlock()
	host, err := s.verifyRoot(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_, after := s.verifyRoot(context.Background())
		resultErr = errors.Join(resultErr, after, checkContext(ctx))
	}()
	return action(host)
}

// verifyRoot requires the exact live private mountpoint and checks every submount; no propagation changes or unknown target adoption occur.
func (s *AttachmentStore) verifyRoot(ctx context.Context) (attachmentHost, error) {
	if err := checkContext(ctx); err != nil {
		return attachmentHost{}, err
	}
	if s.root == nil {
		return attachmentHost{}, errors.New("workspace attachment store closed")
	}
	if s.tainted {
		return attachmentHost{}, errors.New("workspace attachment has uncertain closed references; restart and recover required")
	}
	held, err := s.ops.identity(s.root)
	if err != nil {
		return attachmentHost{}, err
	}
	f, err := openAbsoluteDirectory(s.config.PinRoot)
	if err != nil {
		return attachmentHost{}, err
	}
	named, err := s.ops.identity(f)
	err = errors.Join(err, s.ops.close(f))
	if err != nil {
		return attachmentHost{}, err
	}
	if held != s.identity || named != s.identity {
		return attachmentHost{}, ErrUnknown
	}
	host, err := s.ops.host()
	if err != nil {
		return attachmentHost{}, err
	}
	if host.Boot != s.host.Boot || host.Namespace != s.host.Namespace {
		return attachmentHost{}, ErrUnknown
	}
	root, found, err := attachmentMountAt(host.Mounts, s.config.PinRoot)
	if err != nil {
		return attachmentHost{}, err
	}
	if !found || root.ID != held.MountID || root.Device != held.Device || root.Filesystem != "ext4" || !attachmentPrivate(root) || !attachmentHas(root.Options, "rw") || attachmentHas(root.Options, "ro") || attachmentHas(root.Super, "ro") {
		return attachmentHost{}, errors.New("workspace pin root is not its exact private writable ext4 mountpoint")
	}
	for _, m := range host.Mounts {
		if m.Target == s.config.PinRoot || !attachmentUnder(m.Target, s.config.PinRoot) {
			continue
		}
		name := strings.TrimPrefix(m.Target, s.config.PinRoot+"/")
		if !validAttachmentKey(name) || m.Filesystem != "nsfs" || !attachmentPrivate(m) {
			return attachmentHost{}, ErrUnknown
		}
	}
	return host, nil
}

// validAttachmentKey accepts only the deterministic kernel intent leaf spelling, never a caller host path.
func validAttachmentKey(name string) bool {
	if len(name) != len("workspace-pin-")+64 || !strings.HasPrefix(name, "workspace-pin-") {
		return false
	}
	for _, c := range strings.TrimPrefix(name, "workspace-pin-") {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// attachmentRecord is one immutable backend phase; complete typed authority is retained instead of a hash-only claim.
type attachmentRecord struct {
	Schema      uint32                                `json:"schema_version"`
	Phase       string                                `json:"phase"`
	Pin         provider.WorkspacePinRequest          `json:"pin"`
	Root        attachmentIdentity                    `json:"root"`
	Previous    string                                `json:"previous"`
	Cgroup      *provider.WorkspaceCgroupIdentity     `json:"cgroup,omitempty"`
	Leaf        *attachmentIdentity                   `json:"leaf,omitempty"`
	Tree        *attachmentIdentity                   `json:"tree,omitempty"`
	Mount       *provider.WorkspaceMountRequest       `json:"mount,omitempty"`
	Receipt     *ownership.Receipt                    `json:"receipt,omitempty"`
	Cleanup     *provider.WorkspaceCleanupRequest     `json:"cleanup,omitempty"`
	MountAbsent *ownership.WorkspaceMountAbsenceProof `json:"mount_absent,omitempty"`
	PinAbsent   *ownership.WorkspacePinAbsenceProof   `json:"pin_absent,omitempty"`
	Checksum    string                                `json:"checksum"`
}

// phaseName maps only a fixed internal phase vocabulary into the protected root.
func phaseName(pin provider.WorkspacePinRequest, phase string) string {
	return pin.Intent.PinKey + "." + phase + ".json"
}

// sameStableAttachmentRoot permits only live device/mount changes across a verified reboot, retaining filesystem and inode-generation authority.
func sameStableAttachmentRoot(a, b attachmentIdentity) bool {
	return a.UUID == b.UUID && a.Inode == b.Inode && a.Generation == b.Generation && a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID && a.Magic == b.Magic
}

// attachmentPhaseReader keeps one observation policy across the pin and mount chain.
type attachmentPhaseReader func(provider.WorkspacePinRequest, string) (attachmentRecord, bool, error)

// observePhase checks the retained journal and every prerequisite without repair or synchronization.
func (s *AttachmentStore) observePhase(pin provider.WorkspacePinRequest, phase string) (attachmentRecord, bool, error) {
	return s.readPhaseWithSync(pin, phase, nil)
}

// readPhase requires exact raw vocabulary, checksum and original authority; missing is distinct from a corrupt or foreign record.
func (s *AttachmentStore) readPhase(pin provider.WorkspacePinRequest, phase string) (attachmentRecord, bool, error) {
	return s.readPhaseWithSync(pin, phase, s.ops.sync)
}

// readPhaseWithSync follows the entire chain using the same durability policy.
// Recovery reads already published originals without synchronizing any inodes.
func (s *AttachmentStore) readPhaseWithSync(pin provider.WorkspacePinRequest, phase string, synchronize func(*os.File) error) (attachmentRecord, bool, error) {
	var raw json.RawMessage
	if err := readRecordWithSync(s.root, phaseName(pin, phase), &raw, synchronize); errors.Is(err, unix.ENOENT) {
		return attachmentRecord{}, false, nil
	} else if err != nil {
		s.tainted = true
		return attachmentRecord{}, false, err
	}
	var r attachmentRecord
	if err := strictjson.Decode(raw, &r); err != nil {
		return r, false, err
	}
	canonical, err := json.Marshal(r)
	if err != nil {
		return r, false, err
	}
	var a, b any
	for _, v := range []struct {
		raw []byte
		dst *any
	}{{raw, &a}, {canonical, &b}} {
		d := json.NewDecoder(bytes.NewReader(v.raw))
		d.UseNumber()
		if err = d.Decode(v.dst); err != nil {
			return r, false, err
		}
	}
	if !reflect.DeepEqual(a, b) || r.Schema != 1 || r.Phase != phase || !reflect.DeepEqual(r.Pin, pin) || !sameStableAttachmentRoot(r.Root, s.identity) || (pin.Intent.BootID == s.host.Boot && r.Root != s.identity) {
		return r, false, ErrConflict
	}
	hash := r.Checksum
	r.Checksum = ""
	want, err := recordChecksum(r)
	r.Checksum = hash
	if err != nil || hash != want {
		return r, false, ErrUnknown
	}
	if err = s.validatePhase(r, synchronize); err != nil {
		return r, false, err
	}
	return r, true, nil
}

// validatePhase checks the complete immutable phase graph, rejecting re-signed omissions and invented receipts as well as malformed checksums.
func (s *AttachmentStore) validatePhase(r attachmentRecord, synchronize func(*os.File) error) error {
	if err := r.Pin.Validate(); err != nil {
		return err
	}
	shape := []bool{r.Leaf != nil, r.Tree != nil, r.Cgroup != nil, r.Mount != nil, r.Receipt != nil, r.Cleanup != nil, r.MountAbsent != nil, r.PinAbsent != nil}
	want := make([]bool, len(shape))
	prior := ""
	switch r.Phase {
	case "pin-prepared":
		want[0], want[1], want[2] = true, true, true
	case "pin":
		want[4] = true
		prior = "pin-prepared"
	case "mount-prepared":
		want[1], want[3] = true, true
		prior = "pin-prepared"
	case "mount":
		want[4] = true
		prior = "mount-prepared"
	case "cleanup":
		want[5] = true
	case "mount-absent":
		want[6] = true
		prior = "cleanup"
	case "pin-absent":
		want[7] = true
		prior = "mount-absent"
	default:
		return ErrUnknown
	}
	if !reflect.DeepEqual(shape, want) {
		return ErrUnknown
	}
	var previous attachmentRecord
	if prior != "" {
		var found bool
		var err error
		previous, found, err = s.readPhaseWithSync(r.Pin, prior, synchronize)
		if err != nil {
			return err
		}
		if !found || previous.Checksum != r.Previous {
			return ErrConflict
		}
	} else if r.Previous != "" {
		return ErrConflict
	}
	switch r.Phase {
	case "pin-prepared":
		if err := r.Cgroup.Validate(); err != nil {
			return err
		}
		l, t := *r.Leaf, *r.Tree
		if r.Root.pathIdentity() != r.Pin.Intent.PinRoot || l.UUID != r.Root.UUID || l.Device != r.Root.Device || l.MountID != r.Root.MountID || l.UniqueMountID != r.Root.UniqueMountID || l.Inode == 0 || l.Mode != unix.S_IFREG|0o600 || l.UID != 0 || l.GID != 0 || l.Magic != unix.EXT4_SUPER_MAGIC || t.Device != r.Pin.Intent.TargetMountNamespace.Device || t.Inode != r.Pin.Intent.TargetMountNamespace.Inode || t.Mode&unix.S_IFMT != unix.S_IFREG || t.Magic != unix.NSFS_MAGIC || t.MountID == 0 || t.UniqueMountID == 0 {
			return ErrConflict
		}
	case "pin", "mount":
		kind := ownership.KindWorkspaceNamespacePin
		mountSHA := ""
		if r.Phase == "mount" {
			kind = ownership.KindWorkspaceMount
			mountSHA, _ = previous.Mount.Intent.EvidenceDigest()
		}
		expected, err := kernelReceipt(r.Pin, kind, previous, mountSHA)
		if err != nil {
			return err
		}
		if !provider.SameWorkspaceKernelReceipt(*r.Receipt, expected) {
			return ErrConflict
		}
	case "mount-prepared":
		if err := r.Mount.Validate(); err != nil {
			return err
		}
		if !reflect.DeepEqual(r.Mount.Pin, r.Pin) {
			return ErrConflict
		}
		expected, err := kernelReceipt(r.Pin, ownership.KindWorkspaceNamespacePin, previous, "")
		if err != nil {
			return err
		}
		if !provider.SameWorkspaceKernelReceipt(r.Mount.PinReceipt, expected) {
			return ErrConflict
		}
		if r.Tree.Magic != unix.EXT4_SUPER_MAGIC || r.Tree.Inode != r.Pin.Plan.Binding.Source.Data.Inode || r.Tree.MountID == 0 || r.Tree.UniqueMountID == 0 || r.Tree.UID != r.Pin.Plan.Binding.Source.UID || r.Tree.GID != r.Pin.Plan.Binding.Source.GID || r.Tree.Mode&unix.S_IFMT != unix.S_IFDIR {
			return ErrConflict
		}
	case "cleanup":
		if err := r.Cleanup.Validate(); err != nil {
			return err
		}
		if !reflect.DeepEqual(r.Cleanup.Pin, r.Pin) {
			return ErrConflict
		}
	case "mount-absent":
		if err := (provider.WorkspaceUnpinRequest{Cleanup: *previous.Cleanup, MountAbsent: *r.MountAbsent}).Validate(); err != nil {
			return err
		}
		p := r.MountAbsent
		if p.Method == ownership.WorkspaceMountNeverAuthorized && previous.Cleanup.MountIntent != nil {
			return ErrConflict
		}
		if p.Method == ownership.WorkspaceKernelBootChanged {
			if p.ObservationBootID == r.Pin.Intent.BootID {
				return ErrConflict
			}
		} else if p.ObservationBootID != r.Pin.Intent.BootID || p.HostMountNamespace != r.Pin.Intent.HostMountNamespace {
			return ErrConflict
		}
	case "pin-absent":
		p := r.PinAbsent
		if err := p.Validate(); err != nil {
			return err
		}
		m, _ := previous.MountAbsent.EvidenceDigest()
		source, _ := r.Pin.Plan.Binding.Source.EvidenceDigest()
		if p.MountAbsenceSHA256 != m || p.CleanupIntentSHA256 != previous.MountAbsent.CleanupIntentSHA256 || p.SourceSHA256 != source || p.PinKey != r.Pin.Intent.PinKey {
			return ErrConflict
		}
		if p.Method == ownership.WorkspaceKernelBootChanged {
			if p.ObservationBootID == r.Pin.Intent.BootID || p.ObservationBootID == previous.MountAbsent.ObservationBootID {
				return ErrConflict
			}
		} else if p.ObservationBootID != previous.MountAbsent.ObservationBootID || p.HostMountNamespace != previous.MountAbsent.HostMountNamespace {
			return ErrConflict
		}
	}
	return nil
}

// publishPhase initializes and syncs an unnamed regular file before publishing it without overwrite; existing phases must be byte-equivalent.
func (s *AttachmentStore) publishPhase(r attachmentRecord) (result attachmentRecord, resultErr error) {
	r.Schema = 1
	r.Checksum = ""
	hash, err := recordChecksum(r)
	if err != nil {
		return result, err
	}
	r.Checksum = hash
	if err = s.validatePhase(r, s.ops.sync); err != nil {
		return result, err
	}
	if old, found, err := s.readPhase(r.Pin, r.Phase); err != nil {
		return result, err
	} else if found {
		if !reflect.DeepEqual(old, r) {
			return result, ErrConflict
		}
		return old, nil
	}
	data, err := json.Marshal(r)
	if err != nil {
		return result, err
	}
	if len(data)+1 > metadataLimit {
		return result, ErrUnknown
	}
	f, err := s.ops.temporary(s.root)
	if err != nil {
		return result, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, s.ops.close(f))
		if resultErr != nil {
			result = attachmentRecord{}
		}
	}()
	if _, err = f.Write(append(data, '\n')); err != nil {
		return result, err
	}
	if err = s.ops.sync(f); err != nil {
		return result, err
	}
	if err = s.ops.link(f, s.root, phaseName(r.Pin, r.Phase)); err != nil {
		return result, err
	}
	if err = s.ops.sync(s.root); err != nil {
		return result, err
	}
	got, found, err := s.readPhase(r.Pin, r.Phase)
	if err != nil {
		return result, err
	}
	if !found || !reflect.DeepEqual(got, r) {
		return result, ErrUnknown
	}
	return got, nil
}

// openLeaf opens only the deterministic leaf; mounted nsfs and bare ext4 files are subsequently distinguished by exact identity.
func (s *AttachmentStore) openLeaf(pin provider.WorkspacePinRequest) (*os.File, error) {
	fd, err := unix.Openat(int(s.root.Fd()), pin.Intent.PinKey, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), pin.Intent.PinKey), nil
}

// sourceIdentity checks a fresh source descriptor and closes it before returning any proof.
func (s *AttachmentStore) sourceIdentity(ctx context.Context, b ownership.WorkspaceAttachmentBinding) (identity attachmentIdentity, resultErr error) {
	f, err := s.source(ctx, b)
	if err != nil {
		return identity, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, s.ops.close(f))
		if resultErr != nil {
			identity = attachmentIdentity{}
		}
	}()
	identity, err = s.ops.identity(f)
	if err != nil {
		return identity, err
	}
	if err = attachmentSourceMatches(identity, b.Source); err != nil {
		return attachmentIdentity{}, err
	}
	return identity, nil
}

// attachmentSourceMatches verifies immutable ext4 and numeric ownership while intentionally allowing legitimate data contents and permission changes.
func attachmentSourceMatches(i attachmentIdentity, source ownership.WorkspaceSourceAuthority) error {
	if i.Magic != unix.EXT4_SUPER_MAGIC || i.UUID != source.FilesystemUUID || i.Inode != source.Data.Inode || i.Generation != source.Data.Generation || i.UID != source.UID || i.GID != source.GID || i.Mode&unix.S_IFMT != unix.S_IFDIR {
		return ErrConflict
	}
	return nil
}

// kernelReceipt binds complete realization evidence to every attribute required by the independent state lease journal.
func kernelReceipt(pin provider.WorkspacePinRequest, kind ownership.Kind, evidence any, mountSHA string) (ownership.Receipt, error) {
	b := pin.Plan.Binding
	digest, err := ownership.EvidenceDigest(evidence)
	if err != nil {
		return ownership.Receipt{}, err
	}
	p, _ := pin.Intent.EvidenceDigest()
	binding, _ := b.EvidenceDigest()
	attrs := map[string]string{"workspace_binding_sha256": binding, "pin_intent_sha256": p, "attempt_id": string(b.AttemptID), "workspace_id": string(b.WorkspaceID), "workspace_generation": strconv.FormatUint(uint64(b.WorkspaceGeneration), 10), "target": b.Target, "mode": string(b.Mode)}
	if mountSHA != "" {
		attrs["mount_intent_sha256"] = mountSHA
	}
	r := ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderLinux, Kind: kind, LocalID: pin.Intent.PinKey, Owner: b.Owner, EvidenceSHA256: digest, Attributes: attrs}
	return r, r.Validate()
}

// rejectCleanup prevents Ensure and ordinary Inspect acquisition paths from creating evidence after a durable backend cleanup fence.
func (s *AttachmentStore) rejectCleanup(pin provider.WorkspacePinRequest) error {
	_, found, err := s.readPhase(pin, "cleanup")
	if err != nil {
		return err
	}
	if found {
		return errors.New("workspace attachment cleanup has closed acquisition")
	}
	return nil
}

// checkPinIntent compares actual original host and fixed root with state permission before any pin mutation.
func (s *AttachmentStore) checkPinIntent(pin provider.WorkspacePinRequest, host attachmentHost) error {
	if err := pin.Validate(); err != nil {
		return err
	}
	if pin.Intent.BootID != host.Boot || pin.Intent.HostMountNamespace != host.Namespace || pin.Intent.PinRoot != s.identity.pathIdentity() {
		return ErrConflict
	}
	return nil
}

// observePinAuthority rejects another configured root even when empty; reboot recovery needs a prior durable stable-root witness.
func (s *AttachmentStore) observePinAuthority(pin provider.WorkspacePinRequest, host attachmentHost, read attachmentPhaseReader) error {
	if err := pin.Validate(); err != nil {
		return err
	}
	if host.Boot == pin.Intent.BootID {
		return s.checkPinIntent(pin, host)
	}
	for _, phase := range []string{"pin-prepared", "cleanup"} {
		record, found, err := read(pin, phase)
		if err != nil {
			return err
		}
		if found && record.Root.pathIdentity() == pin.Intent.PinRoot {
			return nil
		}
	}
	return errors.New("workspace reboot recovery lacks original stable pin-root authority")
}

// leafInventory requires one unstacked target and rejects all aliases except the
// original Executor quota pin verified for this exact Workspace operation.
func (s *AttachmentStore) leafInventory(ctx context.Context, pin provider.WorkspacePinRequest, host attachmentHost) (attachmentMount, bool, error) {
	target := filepath.Join(s.config.PinRoot, pin.Intent.PinKey)
	at, found, err := attachmentMountAt(host.Mounts, target)
	if err != nil {
		return at, false, err
	}
	expected := "mnt:[" + strconv.FormatUint(pin.Intent.TargetMountNamespace.Inode, 10) + "]"
	peer, paired := ctx.Value(executorQuotaPinKey{}).(ExecutorPinPeer)
	if paired && (!s.actorQuota || peer.Intent != pin.Intent || target == peer.Path || pin.Plan.Binding.Source.SchemaVersion != 2) {
		return at, false, ErrConflict
	}
	seen, parentSeen := false, false
	for _, m := range host.Mounts {
		if paired && m.Target == filepath.Dir(peer.Path) {
			if parentSeen {
				return at, false, ErrConflict
			}
			if err := peer.VerifyParent(m.ID, m.Device, m.Filesystem, m.Optional, m.Options); err != nil {
				return at, false, err
			}
			parentSeen = true
		}
		if paired && m.Target == peer.Path {
			if seen {
				return at, false, ErrConflict
			}
			if err := peer.VerifyRow(host.Boot, host.Namespace, pin.Intent.TargetMountNamespace, m.ID, m.Parent, m.Device, m.Root, m.Target, m.Filesystem, m.Options, m.Optional); err != nil {
				return at, false, err
			}
			seen = true
		} else if m.Filesystem == "nsfs" && m.Root == expected && m.Target != target {
			return at, false, errors.New("workspace namespace has another host pin")
		}
	}
	if paired && (!seen || !parentSeen) {
		return at, false, errors.New("workspace original Executor quota pin missing")
	}
	return at, found, nil
}

// PlanPin performs only strong namespace borrowing and root/source readback; the returned intent must be committed before EnsurePin.
func (s *AttachmentStore) PlanPin(ctx context.Context, r provider.WorkspacePinPlanRequest) (result ownership.WorkspacePinIntent, resultErr error) {
	r = r.Clone()
	resultErr = s.operate(ctx, func(host attachmentHost) error {
		if err := r.Validate(); err != nil {
			return err
		}
		if _, err := s.sourceIdentity(ctx, r.Binding); err != nil {
			return err
		}
		return s.borrow(ctx, r, func(ctx context.Context, fd int, n provider.WorkspaceNamespaceReadback) error {
			if err := checkContext(ctx); err != nil {
				return err
			}
			if err := n.Cgroup.Validate(); err != nil {
				return err
			}
			actual, err := s.ops.namespace(fd)
			if err != nil {
				return err
			}
			if actual != n.Namespace || n.BootID != host.Boot || n.Namespace == host.Namespace {
				return ErrConflict
			}
			b, _ := r.Binding.EvidenceDigest()
			i, _ := ownership.EvidenceDigest(r.Init)
			m, _ := ownership.EvidenceDigest(r.MountNamespace)
			result = ownership.WorkspacePinIntent{SchemaVersion: 1, BindingSHA256: b, Owner: r.Binding.Owner, AttemptID: r.Binding.AttemptID, BootID: host.Boot, HostMountNamespace: host.Namespace, TargetMountNamespace: n.Namespace, InitReceiptSHA256: i, MountNamespaceReceiptSHA256: m, PinRoot: s.identity.pathIdentity(), PinKey: "workspace-pin-" + b}
			return result.Validate()
		})
	})
	if resultErr != nil {
		result = ownership.WorkspacePinIntent{}
	}
	return
}

// pinObservation validates actual presence against the pre-move immutable identity; a missing or replaced realization is never adopted.
func (s *AttachmentStore) pinObservation(ctx context.Context, pin provider.WorkspacePinRequest, host attachmentHost, read attachmentPhaseReader) (provider.WorkspaceKernelObservation, error) {
	prepared, has, err := read(pin, "pin-prepared")
	if err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	m, mounted, err := s.leafInventory(ctx, pin, host)
	if err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	f, err := s.openLeaf(pin)
	if errors.Is(err, unix.ENOENT) {
		if mounted {
			return provider.WorkspaceKernelObservation{}, ErrUnknown
		}
		return provider.WorkspaceKernelObservation{Presence: provider.PresenceAbsent}, nil
	}
	if err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	id, err := s.ops.identity(f)
	err = errors.Join(err, s.ops.close(f))
	if err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	if !has || prepared.Leaf == nil || prepared.Tree == nil {
		return provider.WorkspaceKernelObservation{}, ErrUnknown
	}
	if !mounted {
		if (pin.Intent.BootID == host.Boot && id != *prepared.Leaf) || (pin.Intent.BootID != host.Boot && (!sameStableAttachmentRoot(id, *prepared.Leaf) || id.Device != s.identity.Device || id.MountID != s.identity.MountID || id.UniqueMountID != s.identity.UniqueMountID)) {
			return provider.WorkspaceKernelObservation{}, ErrConflict
		}
		return provider.WorkspaceKernelObservation{Presence: provider.PresenceAbsent}, nil
	}
	if pin.Intent.BootID != host.Boot || id != *prepared.Tree || m.ID != id.MountID || m.Device != id.Device || m.Filesystem != "nsfs" || !attachmentPrivate(m) || m.Root != "mnt:["+strconv.FormatUint(pin.Intent.TargetMountNamespace.Inode, 10)+"]" || !attachmentHas(m.Options, "nosuid") || !attachmentHas(m.Options, "nodev") || !attachmentHas(m.Options, "noexec") || !attachmentHas(m.Options, "rw") || attachmentHas(m.Options, "ro") {
		return provider.WorkspaceKernelObservation{}, ErrConflict
	}
	r, err := kernelReceipt(pin, ownership.KindWorkspaceNamespacePin, prepared, "")
	if err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	return provider.WorkspaceKernelObservation{Presence: provider.PresencePresent, Receipt: &r}, nil
}

// InspectPin is read-only rediscovery: even after cleanup starts it never creates a leaf, mount or receipt file.
func (s *AttachmentStore) InspectPin(ctx context.Context, pin provider.WorkspacePinRequest) (out provider.WorkspaceKernelObservation, err error) {
	pin = pin.Clone()
	err = s.operate(ctx, func(h attachmentHost) error {
		if e := s.observePinAuthority(pin, h, s.readPhase); e != nil {
			return e
		}
		var e error
		out, e = s.pinObservation(ctx, pin, h, s.readPhase)
		return e
	})
	if err != nil {
		out = provider.WorkspaceKernelObservation{}
	}
	return
}

// EnsurePin creates one authorized namespace pin only on the verified published
// leaf dentry; a lost detached realization requires rollback and a new Attempt.
func (s *AttachmentStore) EnsurePin(ctx context.Context, pin provider.WorkspacePinRequest) (result ownership.Receipt, resultErr error) {
	pin = pin.Clone()
	resultErr = s.operate(ctx, func(host attachmentHost) error {
		if err := s.checkPinIntent(pin, host); err != nil {
			return err
		}
		if err := s.rejectCleanup(pin); err != nil {
			return err
		}
		if _, err := s.sourceIdentity(ctx, pin.Plan.Binding); err != nil {
			return err
		}
		obs, err := s.pinObservation(ctx, pin, host, s.readPhase)
		if err != nil {
			return err
		}
		if obs.Receipt != nil {
			result = *obs.Receipt
			return nil
		}
		if _, found, err := s.readPhase(pin, "pin-prepared"); err != nil {
			return err
		} else if found {
			return provider.MarkRollbackRequired(errors.New("workspace detached pin realization lost; new Attempt required"))
		}
		return s.borrow(ctx, pin.Plan, func(ctx context.Context, fd int, n provider.WorkspaceNamespaceReadback) (err error) {
			if n.BootID != pin.Intent.BootID || n.Namespace != pin.Intent.TargetMountNamespace {
				return ErrConflict
			}
			if err = n.Cgroup.Validate(); err != nil {
				return err
			}
			copyFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				return err
			}
			borrowed := os.NewFile(uintptr(copyFD), "workspace-namespace-copy")
			defer func() { err = errors.Join(err, s.ops.close(borrowed)) }()
			leaf, err := s.ops.temporary(s.root)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, s.ops.close(leaf)) }()
			leafID, err := s.ops.identity(leaf)
			if err != nil {
				return err
			}
			if leafID.Mode != unix.S_IFREG|0o600 || leafID.UID != 0 || leafID.GID != 0 || leafID.UUID != s.identity.UUID {
				return ErrUnknown
			}
			tree, err := s.ops.clone(borrowed)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, s.ops.close(tree)) }()
			if err = s.ops.attributes(tree, false, true); err != nil {
				return err
			}
			treeID, err := s.ops.identity(tree)
			if err != nil {
				return err
			}
			if treeID.Device != n.Namespace.Device || treeID.Inode != n.Namespace.Inode || treeID.Magic != unix.NSFS_MAGIC {
				return ErrConflict
			}
			prepared, err := s.publishPhase(attachmentRecord{Phase: "pin-prepared", Pin: pin, Root: s.identity, Leaf: &leafID, Tree: &treeID, Cgroup: &n.Cgroup})
			if err != nil {
				return err
			}
			check, err := s.ops.identity(tree)
			if err != nil || check != treeID {
				return errors.Join(ErrUnknown, err)
			}
			check, err = s.ops.identity(leaf)
			if err != nil || check != leafID {
				return errors.Join(ErrUnknown, err)
			}
			if err = s.ops.sync(leaf); err != nil {
				return err
			}
			if err = s.ops.link(leaf, s.root, pin.Intent.PinKey); err != nil {
				return err
			}
			if err = s.ops.sync(s.root); err != nil {
				return err
			}
			if _, err = s.verifyRoot(ctx); err != nil {
				return err
			}
			// linkat publishes a new dentry; the O_TMPFILE descriptor still
			// names its unhashed anonymous dentry, which is not a mountpoint.
			// Reopen only under the held root and match the journaled inode
			// before granting that published dentry the detached mount.
			published, err := s.openLeaf(pin)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, s.ops.close(published)) }()
			publishedID, err := s.ops.identity(published)
			if err != nil || publishedID != leafID {
				return errors.Join(ErrConflict, err)
			}
			if err = s.ops.move(tree, published); err != nil {
				return err
			}
			h, err := s.ops.host()
			if err != nil {
				return err
			}
			obs, err = s.pinObservation(ctx, pin, h, s.readPhase)
			if err != nil {
				return err
			}
			if obs.Receipt == nil {
				return ErrUnknown
			}
			result = *obs.Receipt
			_, err = s.publishPhase(attachmentRecord{Phase: "pin", Pin: pin, Root: s.identity, Previous: prepared.Checksum, Receipt: &result})
			return err
		})
	})
	if resultErr != nil {
		result = ownership.Receipt{}
	}
	return
}

// attachmentList reads bounded directory names through a fresh FD rather than mutating the retained root's read offset.
func attachmentList(root *os.File) (names []string, resultErr error) {
	fd, err := unix.Openat(int(root.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "workspace-inventory")
	defer func() {
		resultErr = errors.Join(resultErr, f.Close())
		if resultErr != nil {
			names = nil
		}
	}()
	names, err = f.Readdirnames(4097)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > 4096 {
		return nil, ErrUnknown
	}
	return names, nil
}

// borrow preserves uncertainty from the external strong-FD boundary; a callback that ran and then failed cannot be cleared by a later empty directory scan.
func (s *AttachmentStore) borrow(ctx context.Context, r provider.WorkspacePinPlanRequest, action func(context.Context, int, provider.WorkspaceNamespaceReadback) error) error {
	entered := false
	err := s.config.Namespaces.WithWorkspaceMountNamespace(ctx, r, func(ctx context.Context, fd int, n provider.WorkspaceNamespaceReadback) error {
		entered = true
		return action(ctx, fd, n)
	})
	if entered && err != nil {
		s.tainted = true
	}
	return err
}

// attachmentNoUnknownLeaf confirms that only known phase files remain in this exact owner's flat namespace.
func (s *AttachmentStore) attachmentNoUnknownLeaf(pin provider.WorkspacePinRequest) error {
	return s.verifyReleasedLeaf(pin, s.ops.sync)
}

// verifyReleasedLeaf checks every member of the released pin's namespace
// using the caller's durability policy for its complete journal graph.
func (s *AttachmentStore) verifyReleasedLeaf(pin provider.WorkspacePinRequest, synchronize func(*os.File) error) error {
	names, err := attachmentList(s.root)
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, p := range []string{"pin-prepared", "pin", "mount-prepared", "mount", "cleanup", "mount-absent", "pin-absent"} {
		allowed[phaseName(pin, p)] = true
	}
	for _, n := range names {
		if !strings.HasPrefix(n, pin.Intent.PinKey) {
			continue
		}
		if !allowed[n] {
			return fmt.Errorf("%w: unexpected workspace pin entry", ErrUnknown)
		}
		phase := strings.TrimSuffix(strings.TrimPrefix(n, pin.Intent.PinKey+"."), ".json")
		if _, found, err := s.readPhaseWithSync(pin, phase, synchronize); err != nil {
			return err
		} else if !found {
			return ErrUnknown
		}
	}
	return nil
}
