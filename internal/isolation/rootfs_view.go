package isolation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"

	"mydocker/internal/rootfsview"
	"mydocker/internal/strictjson"
)

const (
	rootfsViewEvidenceVersion uint32 = 1
	devptsFilesystemMagic     int64  = 0x1cd1
	tmpfsFilesystemMagic      int64  = 0x01021994
)

// RootfsViewObjectIdentity is descriptor-derived evidence for a directory or
// device in the freshly prepared Attempt view; paths never authorize adoption.
type RootfsViewObjectIdentity struct {
	MountID         uint64 `json:"mount_id"`
	DeviceMajor     uint32 `json:"device_major"`
	DeviceMinor     uint32 `json:"device_minor"`
	Inode           uint64 `json:"inode"`
	Mode            uint32 `json:"mode"`
	UID             uint32 `json:"uid"`
	GID             uint32 `json:"gid"`
	RDeviceMajor    uint32 `json:"rdevice_major"`
	RDeviceMinor    uint32 `json:"rdevice_minor"`
	FilesystemMagic int64  `json:"filesystem_magic"`
}

// RootfsViewMountIdentity preserves the exact canonical devpts mountinfo
// projection cross-checked against descriptor identities in one namespace.
type RootfsViewMountIdentity struct {
	MountID       uint64   `json:"mount_id"`
	ParentMountID uint64   `json:"parent_mount_id"`
	DeviceMajor   uint32   `json:"device_major"`
	DeviceMinor   uint32   `json:"device_minor"`
	Root          string   `json:"root"`
	Target        string   `json:"target"`
	Filesystem    string   `json:"filesystem"`
	Source        string   `json:"source"`
	MountOptions  []string `json:"mount_options"`
	SuperOptions  []string `json:"super_options"`
}

// RootfsViewEvidence binds the successful fixed view to its plan and verified
// Attempt mount namespace; callers additionally bind it to their rootfs request.
type RootfsViewEvidence struct {
	SchemaVersion       uint32                   `json:"schema_version"`
	PlanSHA256          string                   `json:"plan_sha256"`
	MountNamespaceInode uint64                   `json:"mount_namespace_inode"`
	Dev                 RootfsViewObjectIdentity `json:"dev"`
	Devpts              RootfsViewObjectIdentity `json:"devpts"`
	PTMX                RootfsViewObjectIdentity `json:"ptmx"`
	Mount               RootfsViewMountIdentity  `json:"mount"`
	PTMXLinkTarget      string                   `json:"ptmx_link_target"`
}

// Clone prevents a retained ACK's canonical option lists from aliasing callers.
func (evidence RootfsViewEvidence) Clone() RootfsViewEvidence {
	evidence.Mount.MountOptions = append([]string(nil), evidence.Mount.MountOptions...)
	evidence.Mount.SuperOptions = append([]string(nil), evidence.Mount.SuperOptions...)
	return evidence
}

// ValidateFor rejects incomplete, substituted, or internally inconsistent view
// evidence before a shim may ACK or a launcher may adopt its rootfs receipt.
func (evidence RootfsViewEvidence) ValidateFor(plan rootfsview.Plan, namespaceInode uint64) error {
	if err := plan.Validate(); err != nil {
		return err
	}
	digest, err := plan.EvidenceDigest()
	if err != nil {
		return err
	}
	if evidence.SchemaVersion != rootfsViewEvidenceVersion || evidence.PlanSHA256 != digest ||
		namespaceInode == 0 || evidence.MountNamespaceInode != namespaceInode {
		return errors.New("rootfs view evidence differs from its plan or mount namespace")
	}
	for _, object := range []RootfsViewObjectIdentity{evidence.Dev, evidence.Devpts, evidence.PTMX} {
		if object.MountID == 0 || object.Inode == 0 || object.UID != 0 || object.GID != evidence.Dev.GID {
			return errors.New("rootfs view object lacks its root-owned descriptor identity")
		}
	}
	if evidence.Dev.FilesystemMagic != tmpfsFilesystemMagic || evidence.Dev.Mode != 0040755 ||
		evidence.Dev.RDeviceMajor != 0 || evidence.Dev.RDeviceMinor != 0 {
		return errors.New("rootfs view /dev is not the private root-owned tmpfs directory")
	}
	if evidence.Devpts.FilesystemMagic != devptsFilesystemMagic || evidence.Devpts.Mode != 0040755 ||
		evidence.Devpts.RDeviceMajor != 0 || evidence.Devpts.RDeviceMinor != 0 || evidence.Devpts.MountID == evidence.Dev.MountID ||
		(evidence.Devpts.DeviceMajor == evidence.Dev.DeviceMajor && evidence.Devpts.DeviceMinor == evidence.Dev.DeviceMinor) {
		return errors.New("rootfs view devpts is not an independent filesystem directory")
	}
	if evidence.PTMX.FilesystemMagic != devptsFilesystemMagic || evidence.PTMX.Mode != 0020000|plan.PTMXMode ||
		evidence.PTMX.RDeviceMajor != 5 || evidence.PTMX.RDeviceMinor != 2 ||
		evidence.PTMX.MountID != evidence.Devpts.MountID || evidence.PTMX.DeviceMajor != evidence.Devpts.DeviceMajor ||
		evidence.PTMX.DeviceMinor != evidence.Devpts.DeviceMinor || evidence.PTMX.Inode == evidence.Devpts.Inode {
		return errors.New("rootfs view ptmx differs from the fresh devpts device")
	}
	mount := evidence.Mount
	if mount.MountID != evidence.Devpts.MountID || mount.ParentMountID != evidence.Dev.MountID ||
		mount.DeviceMajor != evidence.Devpts.DeviceMajor || mount.DeviceMinor != evidence.Devpts.DeviceMinor ||
		mount.Root != "/" || mount.Target != plan.MountTarget || mount.Filesystem != plan.Filesystem || mount.Source != plan.MountSource ||
		!reflect.DeepEqual(mount.MountOptions, []string{"noexec", "nosuid", "relatime", "rw"}) ||
		!reflect.DeepEqual(mount.SuperOptions, []string{"max=" + strconv.FormatUint(uint64(plan.PTYLimit), 10), "mode=" + strconv.FormatUint(uint64(plan.SlaveMode), 8), "ptmxmode=" + strconv.FormatUint(uint64(plan.PTMXMode), 8), "rw"}) ||
		evidence.PTMXLinkTarget != plan.PTMXLinkTarget {
		return errors.New("rootfs view mount or ptmx link differs from its exact plan")
	}
	return nil
}

// EvidenceDigest hashes only validated canonical observations for immutable ACK
// binding; it performs no host observation and cannot refresh stale evidence.
func (evidence RootfsViewEvidence) EvidenceDigest() (string, error) {
	plan, err := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	if err != nil {
		return "", err
	}
	if err := evidence.ValidateFor(plan, evidence.MountNamespaceInode); err != nil {
		return "", err
	}
	payload, err := json.Marshal(evidence)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

// ValidateRootfsViewEvidenceJSON rejects incomplete or ambiguous serialized
// inventory before ACK decoding can turn missing zero-valued facts into proof.
// It validates both the supplied evidence and the complete payload without I/O.
func ValidateRootfsViewEvidenceJSON(payload []byte, evidence RootfsViewEvidence) error {
	if len(payload) > 1<<20 {
		return errors.New("rootfs view inventory exceeds its JSON size limit")
	}
	if _, err := evidence.EvidenceDigest(); err != nil {
		return err
	}
	var decoded RootfsViewEvidence
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	if !reflect.DeepEqual(decoded, evidence) {
		return errors.New("serialized rootfs view inventory differs from its bound evidence")
	}
	canonical, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	var actual, expected any
	for _, input := range []struct {
		payload []byte
		value   *any
	}{{payload, &actual}, {canonical, &expected}} {
		decoder := json.NewDecoder(bytes.NewReader(input.payload))
		decoder.UseNumber()
		if err := decoder.Decode(input.value); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		return errors.New("rootfs view inventory must contain every canonical field")
	}
	return nil
}

// rootfsViewOps adds only fixed-view primitives to a helper that already owns
// its mount namespace; legacy Ops implementations need not support this view.
type rootfsViewOps interface {
	symlinkAt(target string, directoryFD int, name string) error
	readViewObject(fd int) (RootfsViewObjectIdentity, error)
}

// PrepareRootWithView prepares one explicit fixed devpts view before the rootfs
// completion gate. dnsFD=-1 omits DNS; otherwise the caller retains that FD.
// Once preparation begins, failure returns no success evidence and seals this
// wrapper against another pivot; input validation itself has no mount effect.
func (h *LockedHelper) PrepareRootWithView(ctx context.Context, config RootfsConfig, dnsFD int, plan rootfsview.Plan) (RootfsViewEvidence, error) {
	if err := validateContext(ctx); err != nil {
		return RootfsViewEvidence{}, err
	}
	if err := h.checkThread(); err != nil {
		return RootfsViewEvidence{}, err
	}
	if err := plan.Validate(); err != nil {
		return RootfsViewEvidence{}, err
	}
	if dnsFD < -1 {
		return RootfsViewEvidence{}, errors.New("rootfs view DNS descriptor must be -1 or non-negative")
	}
	viewOps, ok := h.ops.(rootfsViewOps)
	if !ok {
		return RootfsViewEvidence{}, errors.New("isolation Ops do not support explicit rootfs views")
	}
	var evidence RootfsViewEvidence
	err := h.prepareRootWithFinalizer(ctx, config, dnsFD, func(ctx context.Context) error {
		var prepareErr error
		evidence, prepareErr = h.preparePrivateDevpts(ctx, viewOps, plan)
		return prepareErr
	})
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	return evidence.Clone(), nil
}

// preparePrivateDevpts creates only the fixed child of the fresh /dev tmpfs,
// then proves descriptor, mountinfo, link and namespace identities before ACK.
func (h *LockedHelper) preparePrivateDevpts(ctx context.Context, ops rootfsViewOps, plan rootfsview.Plan) (_ RootfsViewEvidence, resultErr error) {
	if err := validateContext(ctx); err != nil {
		return RootfsViewEvidence{}, err
	}
	if err := h.checkThread(); err != nil {
		return RootfsViewEvidence{}, err
	}
	namespaceInode := h.created[NamespaceMount]
	beforeNamespace, err := currentNamespaceInode(h.ops, NamespaceMount)
	if err != nil || namespaceInode == 0 || beforeNamespace != namespaceInode {
		return RootfsViewEvidence{}, fmt.Errorf("%w: verify devpts namespace: %v", ErrUnsafeIdentity, err)
	}
	devFD, err := h.ops.OpenDirectoryNoSymlink("/dev")
	if err != nil {
		return RootfsViewEvidence{}, fmt.Errorf("open fresh /dev: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, h.ops.Close(devFD)) }()
	dev, err := ops.readViewObject(devFD)
	if err != nil || dev.FilesystemMagic != tmpfsFilesystemMagic || dev.Mode != 0040755 || dev.UID != 0 {
		return RootfsViewEvidence{}, fmt.Errorf("%w: inspect fresh /dev: %v", ErrUnsafeIdentity, err)
	}
	devPath := "/proc/self/fd/" + strconv.Itoa(devFD)
	if err := validateContext(ctx); err != nil {
		return RootfsViewEvidence{}, err
	}
	if err := mkdirNew(h, devPath+"/pts", 0755); err != nil {
		return RootfsViewEvidence{}, fmt.Errorf("create private devpts target: %w", err)
	}
	if err := h.chmod(devPath+"/pts", 0755); err != nil {
		return RootfsViewEvidence{}, err
	}
	targetFD, err := h.ops.OpenDirectoryAt(devFD, "pts")
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, h.ops.Close(targetFD)) }()
	target, err := ops.readViewObject(targetFD)
	if err != nil || target.MountID != dev.MountID || target.DeviceMajor != dev.DeviceMajor || target.DeviceMinor != dev.DeviceMinor ||
		target.FilesystemMagic != tmpfsFilesystemMagic || target.Mode != 0040755 || target.UID != 0 || target.GID != dev.GID {
		return RootfsViewEvidence{}, fmt.Errorf("%w: devpts target differs from fresh /dev: %v", ErrUnsafeIdentity, err)
	}
	data := "mode=" + strconv.FormatUint(uint64(plan.SlaveMode), 8) + ",ptmxmode=" + strconv.FormatUint(uint64(plan.PTMXMode), 8) + ",max=" + strconv.FormatUint(uint64(plan.PTYLimit), 10)
	if err := validateContext(ctx); err != nil {
		return RootfsViewEvidence{}, err
	}
	if err := h.mount(plan.MountSource, "/proc/self/fd/"+strconv.Itoa(targetFD), plan.Filesystem, privateDevptsMountFlags(), data); err != nil {
		return RootfsViewEvidence{}, fmt.Errorf("mount private devpts: %w", err)
	}
	if err := validateContext(ctx); err != nil {
		return RootfsViewEvidence{}, err
	}
	if err := h.checkThread(); err != nil {
		return RootfsViewEvidence{}, err
	}
	if err := ops.symlinkAt(plan.PTMXLinkTarget, devFD, "ptmx"); err != nil {
		return RootfsViewEvidence{}, fmt.Errorf("create private ptmx link: %w", err)
	}
	ptsFD, err := h.ops.OpenDirectoryAt(devFD, "pts")
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, h.ops.Close(ptsFD)) }()
	ptmxFD, err := h.ops.OpenFileAt(ptsFD, "ptmx")
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, h.ops.Close(ptmxFD)) }()
	pts, err := ops.readViewObject(ptsFD)
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	ptmx, err := ops.readViewObject(ptmxFD)
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	link, err := h.ops.Readlink(devPath + "/ptmx")
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	contents, err := h.ops.ReadFile("/proc/thread-self/mountinfo")
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	mount, err := inspectPrivateDevptsMounts(contents, dev, pts, plan)
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	afterDev, err := ops.readViewObject(devFD)
	if err != nil || afterDev != dev {
		return RootfsViewEvidence{}, fmt.Errorf("%w: /dev identity changed: %v", ErrUnsafeIdentity, err)
	}
	afterNamespace, err := currentNamespaceInode(h.ops, NamespaceMount)
	if err != nil || afterNamespace != namespaceInode {
		return RootfsViewEvidence{}, fmt.Errorf("%w: devpts namespace changed: %v", ErrUnsafeIdentity, err)
	}
	if err := validateContext(ctx); err != nil {
		return RootfsViewEvidence{}, err
	}
	if err := h.checkThread(); err != nil {
		return RootfsViewEvidence{}, err
	}
	digest, err := plan.EvidenceDigest()
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	evidence := RootfsViewEvidence{SchemaVersion: rootfsViewEvidenceVersion, PlanSHA256: digest, MountNamespaceInode: namespaceInode,
		Dev: dev, Devpts: pts, PTMX: ptmx, Mount: mount, PTMXLinkTarget: link}
	return evidence, evidence.ValidateFor(plan, namespaceInode)
}
