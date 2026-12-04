package isolation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"syscall"

	"mydocker/internal/rootfsview"
	"mydocker/internal/strictjson"
)

// WorkspaceRootfsEvidence records only the actual post-pivot root and empty
// fixed attachment target. It authorizes no mount by itself: callers bind the
// complete ACK to the immutable lease, init receipt and durable kernel intent.
type WorkspaceRootfsEvidence struct {
	SchemaVersion        uint32                   `json:"schema_version"`
	BindingSHA256        string                   `json:"binding_sha256"`
	BootID               string                   `json:"boot_id"`
	MountNamespaceDevice uint64                   `json:"mount_namespace_device"`
	MountNamespaceInode  uint64                   `json:"mount_namespace_inode"`
	Root                 RootfsViewObjectIdentity `json:"root"`
	Target               RootfsViewObjectIdentity `json:"target"`
	RootMount            RootfsViewMountIdentity  `json:"root_mount"`
	MountInfoSHA256      string                   `json:"mount_info_sha256"`
	TargetPath           string                   `json:"target_path"`
	TargetUnmounted      bool                     `json:"target_unmounted"`
}

// Clone detaches mount option slices before evidence crosses a retained ACK.
func (e WorkspaceRootfsEvidence) Clone() WorkspaceRootfsEvidence {
	e.RootMount.MountOptions = append([]string(nil), e.RootMount.MountOptions...)
	e.RootMount.SuperOptions = append([]string(nil), e.RootMount.SuperOptions...)
	return e
}

// ValidateFor checks complete post-pivot facts against independent immutable
// binding and namespace input, never manufacturing missing observations.
func (e WorkspaceRootfsEvidence) ValidateFor(bindingSHA string, namespaceInode uint64) error {
	if e.SchemaVersion != 1 || !workspaceDigestValid(bindingSHA) || e.BindingSHA256 != bindingSHA || namespaceInode == 0 || e.MountNamespaceInode != namespaceInode || e.MountNamespaceDevice == 0 || !workspaceDigestValid(e.MountInfoSHA256) || e.TargetPath != "/workspace" || !e.TargetUnmounted {
		return errors.New("workspace rootfs evidence lacks exact binding, namespace or unmounted target")
	}
	if err := validateBootID(e.BootID); err != nil {
		return err
	}
	for _, object := range []RootfsViewObjectIdentity{e.Root, e.Target} {
		if object.Inode == 0 || object.MountID == 0 || object.Mode != 0040755 || object.UID != 0 || object.GID != 0 || object.RDeviceMajor != 0 || object.RDeviceMinor != 0 || object.FilesystemMagic != 0x794c7630 {
			return errors.New("workspace rootfs directory is not a root-owned traversable overlay directory")
		}
	}
	if e.Root.Inode == e.Target.Inode || e.Root.MountID != e.Target.MountID || e.Root.DeviceMajor != e.Target.DeviceMajor || e.Root.DeviceMinor != e.Target.DeviceMinor {
		return errors.New("workspace target does not belong to the actual root mount")
	}
	m := e.RootMount
	if m.MountID != e.Root.MountID || m.ParentMountID == 0 || m.DeviceMajor != e.Root.DeviceMajor || m.DeviceMinor != e.Root.DeviceMinor || m.Root != "/" || m.Target != "/" || m.Filesystem != "overlay" || m.Source != "overlay" {
		return errors.New("workspace root mountinfo differs from actual root descriptor")
	}
	for _, list := range [][]string{m.MountOptions, m.SuperOptions} {
		parsed, err := viewMountOptions(strings.Join(list, ","))
		if err != nil || !reflect.DeepEqual(parsed, list) {
			return errors.New("workspace root mount options are not complete canonical lists")
		}
	}
	for _, required := range []string{"rw", "nosuid", "nodev"} {
		if !workspaceOption(m.MountOptions, required) {
			return errors.New("workspace root mount lacks required overlay restrictions")
		}
	}
	if workspaceOption(m.MountOptions, "ro") || workspaceOption(m.MountOptions, "noexec") || !workspaceOption(m.SuperOptions, "rw") {
		return errors.New("workspace root mount is not the writable executable Attempt root")
	}
	return nil
}

// EvidenceDigest hashes validated inventory only; a digest is not fresh kernel proof.
func (e WorkspaceRootfsEvidence) EvidenceDigest() (string, error) {
	if err := e.ValidateFor(e.BindingSHA256, e.MountNamespaceInode); err != nil {
		return "", err
	}
	data, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// ValidateWorkspaceRootfsEvidenceJSON requires all canonical fields, including
// zero ownership/device facts, and rejects null, duplicate and aliased members.
func ValidateWorkspaceRootfsEvidenceJSON(payload []byte, e WorkspaceRootfsEvidence) error {
	if len(payload) > 1<<20 {
		return errors.New("workspace rootfs inventory exceeds JSON bound")
	}
	if _, err := e.EvidenceDigest(); err != nil {
		return err
	}
	var decoded WorkspaceRootfsEvidence
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	if !reflect.DeepEqual(decoded, e) {
		return errors.New("workspace rootfs JSON differs from bound evidence")
	}
	canonical, err := json.Marshal(e)
	if err != nil {
		return err
	}
	var got, want any
	for _, entry := range []struct {
		p []byte
		v *any
	}{{payload, &got}, {canonical, &want}} {
		d := json.NewDecoder(bytes.NewReader(entry.p))
		d.UseNumber()
		if err := d.Decode(entry.v); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(got, want) {
		return errors.New("workspace rootfs inventory must contain every canonical fact")
	}
	return nil
}

// workspaceDigestValid accepts only the existing lowercase unprefixed SHA spelling.
func workspaceDigestValid(value string) bool {
	b, err := hex.DecodeString(value)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == value
}

// workspaceOption compares exact option tokens without hiding conflicting keys.
func workspaceOption(options []string, value string) bool {
	for _, option := range options {
		if option == value {
			return true
		}
	}
	return false
}

// workspaceRootfsOps keeps all new mutation and bounded readback primitives
// fakeable; legacy rootfs callers need not implement or invoke this contract.
type workspaceRootfsOps interface {
	rootfsViewOps
	openMountFSLocation(root bool) (int, error)
	mkdirWorkspaceAt(rootFD int) error
	setWorkspaceUmask(mask int) (int, error)
	workspaceDirectoryEmpty(fd int) error
	readWorkspaceProc(path string, limit int64) ([]byte, error)
}

// PrepareRootWithWorkspace performs the one-shot pivot and optional fixed
// devpts setup, then creates and proves an empty /workspace beneath the actual
// new root. Any effect, readback or close error returns no usable ACK inventory.
func (h *LockedHelper) PrepareRootWithWorkspace(ctx context.Context, config RootfsConfig, dnsFD int, plan *rootfsview.Plan, bindingSHA string) (WorkspaceRootfsEvidence, *RootfsViewEvidence, error) {
	if err := validateContext(ctx); err != nil {
		return WorkspaceRootfsEvidence{}, nil, err
	}
	if err := h.checkThread(); err != nil {
		return WorkspaceRootfsEvidence{}, nil, err
	}
	if !workspaceDigestValid(bindingSHA) || dnsFD < -1 {
		return WorkspaceRootfsEvidence{}, nil, errors.New("workspace rootfs requires exact binding and DNS descriptor")
	}
	if plan != nil {
		if err := plan.Validate(); err != nil {
			return WorkspaceRootfsEvidence{}, nil, err
		}
	}
	ops, ok := h.ops.(workspaceRootfsOps)
	if !ok {
		return WorkspaceRootfsEvidence{}, nil, errors.New("isolation Ops do not support workspace rootfs preparation")
	}
	var actual WorkspaceRootfsEvidence
	var view *RootfsViewEvidence
	err := h.prepareRootWithCloseProof(ctx, config, dnsFD, func(ctx context.Context) error {
		if plan != nil {
			got, err := h.preparePrivateDevpts(ctx, ops, *plan)
			if err != nil {
				return err
			}
			view = &got
		}
		var err error
		actual, err = h.prepareWorkspaceTarget(ctx, ops, bindingSHA, nil, nil)
		return err
	}, true)
	if err != nil {
		return WorkspaceRootfsEvidence{}, nil, err
	}
	return actual.Clone(), view, nil
}

// PrepareExecutorWorkspaceTarget creates or verifies the fixed empty directory in
// an already pivoted Executor PID1. The actor supplies its still-open original
// overlay root and its authenticated resolver descriptor. Both must stay original
// across the full mount inventory and the overlay must match before mkdir.
func (h *LockedHelper) PrepareExecutorWorkspaceTarget(ctx context.Context, original, resolver *os.File, bindingSHA string) (WorkspaceRootfsEvidence, error) {
	if err := validateContext(ctx); err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	if err := h.checkThread(); err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	if original == nil || resolver == nil || !workspaceDigestValid(bindingSHA) || !h.pid1Child || h.rootfsStarted || h.created[NamespaceMount] == 0 || h.created[NamespacePID] == 0 {
		return WorkspaceRootfsEvidence{}, errors.New("Executor Workspace requires its original PID1, binding, overlay and DNS")
	}
	ops, ok := h.ops.(workspaceRootfsOps)
	if !ok {
		return WorkspaceRootfsEvidence{}, errors.New("Executor Workspace kernel observations unavailable")
	}
	identity, err := ops.readViewObject(int(original.Fd()))
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	dns, err := ops.readViewObject(int(resolver.Fd()))
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	rule, err := managedDNSRoot(dns)
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	h.rootfsStarted = true
	evidence, err := h.prepareWorkspaceTarget(ctx, ops, bindingSHA, &identity, rule)
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	after, err := ops.readViewObject(int(original.Fd()))
	if err != nil || after != identity {
		return WorkspaceRootfsEvidence{}, errors.Join(ErrUnsafeIdentity, err)
	}
	afterDNS, err := ops.readViewObject(int(resolver.Fd()))
	if err != nil || afterDNS != dns {
		return WorkspaceRootfsEvidence{}, errors.Join(ErrUnsafeIdentity, err)
	}
	return evidence, nil
}

// prepareWorkspaceTarget runs only inside the verified PID1 finalizer. Existing
// image targets are accepted only when independently read back as empty, safe
// directories; symlinks, mounts and unsafe permissions are never repaired.
func (h *LockedHelper) prepareWorkspaceTarget(ctx context.Context, ops workspaceRootfsOps, bindingSHA string, original *RootfsViewObjectIdentity, dnsRoot func(RootfsViewMountIdentity) bool) (_ WorkspaceRootfsEvidence, resultErr error) {
	before, err := h.workspaceNamespace()
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	boot, err := ops.readWorkspaceProc(bootIDPath, 128)
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	// The owned-path opener intentionally rejects filesystem root. Only this
	// verified post-pivot finalizer may inspect the private current-root FD.
	rootFD, err := ops.openMountFSLocation(true)
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, h.ops.Close(rootFD)) }()
	root, err := ops.readViewObject(rootFD)
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	if original != nil && root != *original {
		return WorkspaceRootfsEvidence{}, errors.New("Executor Workspace current root differs from original overlay")
	}
	if root.Inode == 0 || root.MountID == 0 || root.Mode != 0040755 || root.UID != 0 || root.GID != 0 || root.FilesystemMagic != 0x794c7630 {
		return WorkspaceRootfsEvidence{}, errors.New("workspace root is not the safe traversable overlay root")
	}
	if err := validateContext(ctx); err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	if err := h.checkThread(); err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	if err := h.mkdirCanonicalWorkspaceAt(ctx, ops, rootFD); err != nil {
		return WorkspaceRootfsEvidence{}, fmt.Errorf("create fixed workspace target: %w", err)
	}
	targetFD, err := h.ops.OpenDirectoryAt(rootFD, "workspace")
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, h.ops.Close(targetFD)) }()
	target, err := ops.readViewObject(targetFD)
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	if err := ops.workspaceDirectoryEmpty(targetFD); err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	data, err := ops.readWorkspaceProc("/proc/thread-self/mountinfo", maximumViewMountInfoBytes)
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	mount, err := inspectWorkspaceRootMounts(data, root, dnsRoot)
	if err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	for _, entry := range []struct {
		fd   int
		want RootfsViewObjectIdentity
	}{{rootFD, root}, {targetFD, target}} {
		got, err := ops.readViewObject(entry.fd)
		if err != nil || got != entry.want {
			return WorkspaceRootfsEvidence{}, fmt.Errorf("workspace directory identity changed: %w", errors.Join(ErrUnsafeIdentity, err))
		}
	}
	after, err := h.workspaceNamespace()
	if err != nil || after != before {
		return WorkspaceRootfsEvidence{}, fmt.Errorf("workspace mount namespace changed: %w", errors.Join(ErrUnsafeIdentity, err))
	}
	if err := validateContext(ctx); err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	if err := h.checkThread(); err != nil {
		return WorkspaceRootfsEvidence{}, err
	}
	sum := sha256.Sum256(data)
	e := WorkspaceRootfsEvidence{SchemaVersion: 1, BindingSHA256: bindingSHA, BootID: strings.TrimSpace(string(boot)), MountNamespaceDevice: before.Device, MountNamespaceInode: before.Inode, Root: root, Target: target, RootMount: mount, MountInfoSHA256: hex.EncodeToString(sum[:]), TargetPath: "/workspace", TargetUnmounted: true}
	return e, e.ValidateFor(bindingSHA, h.created[NamespaceMount])
}

// mkdirCanonicalWorkspaceAt creates only the fixed target under the verified
// post-pivot root. PID1's inherited fsPrivate marker does not prove separation
// from its other Go threads, so this helper explicitly unshares CLONE_FS before
// changing umask. It restores the original mask before readback, never repairs
// an existing target, and leaves the changed thread tainted for disposal.
func (h *LockedHelper) mkdirCanonicalWorkspaceAt(ctx context.Context, ops workspaceRootfsOps, rootFD int) (resultErr error) {
	if err := validateContext(ctx); err != nil {
		return err
	}
	if err := h.unshare(filesystemContextFlag()); err != nil {
		return fmt.Errorf("isolate workspace mkdir filesystem context: %w", err)
	}
	h.fsPrivate = true
	if err := validateContext(ctx); err != nil {
		return err
	}
	if err := h.checkThread(); err != nil {
		return err
	}
	previous, err := ops.setWorkspaceUmask(0022)
	if err != nil {
		return fmt.Errorf("set private workspace creation mask: %w", err)
	}
	if previous < 0 || previous&^0777 != 0 {
		return fmt.Errorf("%w: private workspace mask returned an invalid previous value", ErrUnsafeIdentity)
	}
	defer func() {
		if err := h.checkThread(); err != nil {
			resultErr = errors.Join(resultErr, err)
			return
		}
		observed, err := ops.setWorkspaceUmask(previous)
		if err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("restore private workspace creation mask: %w", err))
		} else if observed != 0022 {
			resultErr = errors.Join(resultErr, fmt.Errorf("%w: private workspace mask changed during creation", ErrUnsafeIdentity))
		}
	}()
	if err := validateContext(ctx); err != nil {
		return err
	}
	if err := h.checkThread(); err != nil {
		return err
	}
	err = ops.mkdirWorkspaceAt(rootFD)
	if err == syscall.EEXIST {
		// Only the mkdir result is accepted here. A deferred restore failure
		// must remain fatal even when the existing directory can be inspected.
		err = nil
	}
	return errors.Join(err, ctx.Err())
}

// workspaceNamespace verifies an nsfs descriptor for the current locked thread
// against the separately established fresh mount namespace receipt.
func (h *LockedHelper) workspaceNamespace() (_ MountNamespaceIdentity, resultErr error) {
	if err := h.checkThread(); err != nil {
		return MountNamespaceIdentity{}, err
	}
	fd, err := h.ops.OpenNamespace("/proc/thread-self/ns/mnt")
	if err != nil {
		return MountNamespaceIdentity{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, h.ops.Close(fd)) }()
	st, err := h.ops.Fstat(fd)
	if err != nil {
		return MountNamespaceIdentity{}, err
	}
	fs, err := h.ops.FstatFS(fd)
	if err != nil {
		return MountNamespaceIdentity{}, err
	}
	if fs.Type != 0x6e736673 || st.Dev == 0 || st.Ino == 0 || st.Ino != h.created[NamespaceMount] {
		return MountNamespaceIdentity{}, ErrUnsafeIdentity
	}
	return MountNamespaceIdentity{Device: st.Dev, Inode: st.Ino}, nil
}

// inspectWorkspaceRootMounts validates a complete mountinfo dump, requiring a
// single private root row and no mount at or below the fixed attachment target.
// Only the Executor PID1 supplies its separately authenticated resolver row.
func inspectWorkspaceRootMounts(payload []byte, root RootfsViewObjectIdentity, dnsRoot func(RootfsViewMountIdentity) bool) (RootfsViewMountIdentity, error) {
	if len(payload) == 0 || len(payload) > maximumViewMountInfoBytes || payload[len(payload)-1] != '\n' {
		return RootfsViewMountIdentity{}, errors.New("workspace mountinfo is empty, oversized or incomplete")
	}
	seen := make(map[uint64]bool)
	var result RootfsViewMountIdentity
	var foundDNS bool
	for _, line := range strings.Split(string(payload[:len(payload)-1]), "\n") {
		m, optional, err := parseRootfsViewMountInfoWithRoot(line, dnsRoot)
		if err != nil {
			return RootfsViewMountIdentity{}, rootfsInventoryParseError("Workspace", line, dnsRoot != nil, err)
		}
		if seen[m.MountID] {
			return RootfsViewMountIdentity{}, errors.New("workspace mountinfo repeats mount identity")
		}
		seen[m.MountID] = true
		if dnsRoot != nil && m.Target == "/etc/resolv.conf" {
			if err := verifyManagedDNSRow(m, optional, dnsRoot, foundDNS); err != nil {
				return RootfsViewMountIdentity{}, err
			}
			if m.ParentMountID != root.MountID {
				return RootfsViewMountIdentity{}, errors.New("Workspace DNS mount is not under the original overlay")
			}
			foundDNS = true
		}
		if m.Target == "/workspace" || strings.HasPrefix(m.Target, "/workspace/") {
			return RootfsViewMountIdentity{}, errors.New("workspace target is already mounted")
		}
		if m.Target == "/" {
			if result.MountID != 0 || len(optional) != 0 || m.MountID != root.MountID {
				return RootfsViewMountIdentity{}, errors.New("workspace root is duplicated, propagated or mismatched")
			}
			result = m
		}
	}
	if dnsRoot != nil && !foundDNS {
		return RootfsViewMountIdentity{}, errors.New("Workspace inventory omits its original DNS mount")
	}
	if result.MountID == 0 {
		return RootfsViewMountIdentity{}, errors.New("workspace mountinfo omits root")
	}
	return result, nil
}
