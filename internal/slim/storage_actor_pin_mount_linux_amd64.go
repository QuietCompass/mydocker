//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// storageActorPinMount owns the fresh attempt-specific ext4 mount under the
// controller. Journal files remain on the original ext4 directory after unmount.
type storageActorPinMount struct {
	Parent, Bare, Mounted quotaPinIdentity
	path                  string
	released              bool
}

// checkBare requires the immediate private ext4 parent, its named original
// directory, and no existing host mounts at or below that directory.
func (m *storageActorPinMount) checkBare(raw []byte) (string, error) {
	rows, err := parseQuotaPinMounts(raw)
	if err != nil {
		return "", err
	}
	var root string
	for _, row := range rows {
		if row.Target == m.path || strings.HasPrefix(row.Target, m.path+"/") {
			return "", errors.New("actor pin controller already contains a mount")
		}
		if row.ID != m.Parent.MountID {
			continue
		}
		rel, err := filepath.Rel(row.Target, m.path)
		if err != nil || root != "" || row.Device != m.Parent.Device || row.Filesystem != "ext4" || len(row.Optional) != 0 || !quotaPinOption(row.Options, "rw") || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
			return "", errors.New("actor pin controller requires its private ext4 parent")
		}
		root = filepath.Join(row.Root, rel)
	}
	if root == "" {
		return "", errors.New("actor pin parent absent from mount table")
	}
	return root, nil
}

// checkMounted compares both full host inventories and admits exactly the
// private ext4 mount cloned from this directory and attached to its parent.
func (m *storageActorPinMount) checkMounted(bare, mounted []byte) error {
	root, err := m.checkBare(bare)
	if err != nil {
		return err
	}
	rows, err := parseQuotaPinMounts(mounted)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSuffix(string(mounted), "\n"), "\n")
	var kept []string
	found := false
	for i, row := range rows {
		if row.Target != m.path {
			kept = append(kept, lines[i])
			continue
		}
		parent := strings.Fields(lines[i])[1]
		if found || parent != strconv.FormatUint(m.Parent.MountID, 10) || row.ID != m.Mounted.MountID || row.Device != m.Mounted.Device || row.Root != root || row.Filesystem != "ext4" || len(row.Optional) != 0 {
			return errors.New("actor pin ext4 mount identity changed")
		}
		for _, flag := range []string{"rw", "nosuid", "nodev", "noexec"} {
			if !quotaPinOption(row.Options, flag) {
				return errors.New("actor pin ext4 mount flags changed")
			}
		}
		found = true
	}
	if !found || strings.Join(kept, "\n")+"\n" != string(bare) {
		return errors.New("actor pin transition changed other host mounts")
	}
	return nil
}

// barePinFile opens one root-owned directory beneath its held parent without
// crossing an existing mount or resolving a symlink.
func barePinFile(parent *os.File, name string) (*os.File, error) {
	if parent == nil || filepath.Base(name) != name || name == ".." {
		return nil, errors.New("invalid pin child")
	}
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "actor-original-pin-dir"), nil
}

// attachPinMount clones the original empty directory by FD before the v3
// controller takes its flock. Journaling precedes attachment. Any ambiguous
// result preserves the exact partial attempt and prevents reattachment.
func (a *storageActorAttempt) attachPinMount(ctx context.Context, parent *os.File) (resultErr error) {
	m := a.pinMount
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	target, err := barePinFile(parent, filepath.Base(m.path))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, target.Close()) }()
	m.Bare, err = readQuotaPinIdentity(target)
	if err != nil || !storageActorArtifactDirectory(m.Bare) || m.Bare.Device != m.Parent.Device || m.Bare.MountID != m.Parent.MountID || m.Bare.UniqueMountID != m.Parent.UniqueMountID || m.Bare.Inode == m.Parent.Inode {
		return errors.Join(errors.New("actor pin bare directory changed"), err)
	}
	entries, err := target.ReadDir(-1)
	if err != nil || len(entries) != 0 {
		return errors.Join(errors.New("actor pin directory is not newly empty"), err)
	}
	before, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		return err
	}
	if _, err := m.checkBare(before); err != nil {
		return err
	}
	tree, err := cloneQuotaPin(target)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, tree.Close()) }()
	if err := restrictQuotaPin(tree); err != nil {
		return err
	}
	// open_tree returns an O_PATH mount FD. Read ext4 generation through a
	// readable alias inside that detached tree before making it visible.
	alias, err := barePinFile(tree, ".")
	if err != nil {
		return err
	}
	m.Mounted, err = readQuotaPinIdentity(alias)
	if err = errors.Join(err, alias.Close()); err != nil {
		return err
	}
	mapped := m.Mounted
	mapped.MountID, mapped.UniqueMountID = m.Bare.MountID, m.Bare.UniqueMountID
	if mapped != m.Bare || m.Mounted.MountID == m.Bare.MountID || m.Mounted.UniqueMountID == m.Bare.UniqueMountID {
		return errors.New("actor detached mount differs from original ext4 directory")
	}
	if err := a.journal.append(ctx, &a.reference, "pin-controller-before", m); err != nil {
		return err
	}
	again, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil || !bytes.Equal(before, again) {
		return errors.Join(errors.New("actor host mounts changed before pin attachment"), err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := moveQuotaPin(tree, target); err != nil {
		return err
	}
	after, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		return err
	}
	if err := m.checkMounted(before, after); err != nil {
		return err
	}
	named, err := openQuotaPinRoot(m.path)
	if err != nil {
		return err
	}
	id, err := readQuotaPinIdentity(named)
	if err = errors.Join(err, named.Close()); err != nil || id != m.Mounted {
		return errors.Join(errors.New("actor mounted pin name changed"), err)
	}
	return a.journal.append(ctx, &a.reference, "pin-controller-attached", m)
}

// detachPinMount drops the controller root only after its original nsfs leaf
// is restored. The caller holds pin.mu; any error consumes cleanup admission.
func (a *storageActorAttempt) detachPinMount(ctx context.Context, p *quotaNamespacePin) error {
	m := a.pinMount
	if m == nil || m.released || p.root == nil || p.path != m.path || p.identity != m.Mounted {
		return errors.New("actor pin controller release missing original")
	}
	if err := p.verifyRecords(ctx); err != nil {
		return err
	}
	before, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		return err
	}
	rows, err := parseQuotaPinMounts(before)
	if err != nil {
		return err
	}
	var bareRows []string
	lines := strings.Split(strings.TrimSuffix(string(before), "\n"), "\n")
	for i, row := range rows {
		if row.Target != m.path {
			bareRows = append(bareRows, lines[i])
		}
	}
	expected := []byte(strings.Join(bareRows, "\n") + "\n")
	if err := m.checkMounted(expected, before); err != nil {
		return err
	}
	if err := a.journal.append(ctx, &a.reference, "pin-controller-release-before", m); err != nil {
		return err
	}
	if err := p.closeRootLocked(); err != nil {
		return err
	}
	again, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil || !bytes.Equal(before, again) {
		return errors.Join(errors.New("actor pin controller changed before release"), err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Unmount(m.path, 0); err != nil {
		return err
	}
	after, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil || !bytes.Equal(expected, after) {
		return errors.Join(errors.New("actor controller release changed unexpected mounts"), err)
	}
	if err := m.checkRetainedHistory(ctx, p); err != nil {
		return err
	}
	if err := a.journal.append(ctx, &a.reference, "pin-controller-released", m); err != nil {
		return err
	}
	m.released = true
	return nil
}

// verifyReleased checks the live bare directory and same retained frozen journal
// for recovery/inspection. This observation cannot reactivate a retired pin.
func (m *storageActorPinMount) verifyReleased(ctx context.Context, p *quotaNamespacePin) error {
	if m == nil || !m.released {
		return errors.New("actor private controller release is missing")
	}
	return m.checkRetainedHistory(ctx, p)
}

// checkRetainedHistory compares every unchanged original file on the restored
// parent mount. Only mount IDs translate between the two views of each inode.
func (m *storageActorPinMount) checkRetainedHistory(ctx context.Context, p *quotaNamespacePin) (resultErr error) {
	if ctx == nil || ctx.Err() != nil || p == nil || p.root != nil || p.closeErr != nil || p.tainted || p.path != m.path || p.identity != m.Mounted || !p.frozen || len(p.records) < 3 || p.records[len(p.records)-1].Phase != "frozen" {
		return errors.New("actor retired pin history unavailable")
	}
	raw, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		return err
	}
	if _, err := m.checkBare(raw); err != nil {
		return err
	}
	parent, err := openQuotaPinRoot(filepath.Dir(m.path))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	id, err := readQuotaPinIdentity(parent)
	if err != nil || id != m.Parent {
		return errors.Join(errors.New("actor retired pin parent changed"), err)
	}
	bare, err := barePinFile(parent, filepath.Base(m.path))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, bare.Close()) }()
	id, err = readQuotaPinIdentity(bare)
	if err != nil || id != m.Bare {
		return errors.Join(errors.New("actor retired pin bare directory changed"), err)
	}
	view := &quotaNamespacePin{root: bare, identity: m.Mounted, intent: p.intent, host: p.host, ops: p.ops}
	view.ops.identity = func(file *os.File) (quotaPinIdentity, error) {
		got, err := readQuotaPinIdentity(file)
		if err != nil || got.MountID != m.Bare.MountID || got.UniqueMountID != m.Bare.UniqueMountID || got.Device != m.Bare.Device {
			return quotaPinIdentity{}, errors.Join(errors.New("actor retired pin file moved"), err)
		}
		got.MountID, got.UniqueMountID = m.Mounted.MountID, m.Mounted.UniqueMountID
		return got, nil
	}
	names, err := view.names()
	if err != nil || len(names) != len(p.records)+1 {
		return errors.Join(errors.New("actor retired pin history changed"), err)
	}
	for i, original := range p.records {
		r, err := view.readRecord(quotaPinRecordName(i))
		if err != nil || !reflect.DeepEqual(r, original) {
			return errors.Join(errors.New("actor retired pin record changed"), err)
		}
	}
	leaf, err := view.openLeaf(quotaPinLeaf)
	if err != nil {
		return err
	}
	id, err = view.ops.identity(leaf)
	if err = errors.Join(err, leaf.Close()); err != nil || id != p.records[0].Leaf {
		return errors.Join(errors.New("actor retired pin leaf changed"), err)
	}
	return ctx.Err()
}
