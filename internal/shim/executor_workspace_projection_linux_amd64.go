//go:build linux && amd64

package shim

import (
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/ownership"
)

// ExecutorWorkspaceProjection conveys the detached tree identity observed
// through the original pin. PID1 checks its own named target and mount table.
type ExecutorWorkspaceProjection struct {
	BindingSHA256 string                     `json:"binding_sha256"`
	Tree          ownership.IOObjectIdentity `json:"tree"`
	SourceRoot    string                     `json:"source_root"`
}

// ExpectWorkspace prevents any E birth before the exact original quota mount
// has been sealed. The preparation-time private-devpts check remains available.
func (o *ExecutorArtifactOwner) ExpectWorkspace(b ownership.WorkspaceAttachmentBinding) error {
	if err := b.Validate(); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if b.Source.SchemaVersion != 2 || o.failure != nil || o.closeAttempted || !o.receipt.FinalSealed || o.receipt.BirthBound || o.workspace != nil {
		return errors.New("Workspace cannot bind this artifact lifetime")
	}
	o.workspace = b.Clone()
	return nil
}

// SealWorkspaceProjection verifies the expected private ext4 target and the
// unchanged remainder of both full mount tables before allowing the first E birth.
func (o *ExecutorArtifactOwner) SealWorkspaceProjection(p ExecutorWorkspaceProjection) (row string, resultErr error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	defer func() { o.taint(resultErr) }()
	if o.workspace == nil || o.failure != nil || o.closeAttempted || !o.receipt.FinalSealed || o.receipt.BirthBound {
		return "", errors.New("Workspace original artifact unavailable")
	}
	digest, err := o.workspace.EvidenceDigest()
	if err != nil || digest != p.BindingSHA256 || p.Tree.Validate() != nil || p.Tree.Inode != o.workspace.Source.Data.Inode || p.Tree.UID != o.workspace.Source.UID || p.Tree.GID != o.workspace.Source.GID || p.Tree.Mode&unix.S_IFMT != unix.S_IFDIR {
		return "", errors.Join(errors.New("Workspace tree differs from original data"), err)
	}
	if err := o.ops.currentRoot(o.root); err != nil {
		return "", err
	}
	if err := o.verifyObjects(); err != nil {
		return "", err
	}
	if err := o.verifyWorkspaceTree(p); err != nil {
		return "", err
	}
	raw, err := o.ops.inventory()
	if err != nil {
		return "", err
	}
	without, row, err := executorWorkspaceMountRow(raw, p, o.receipt.Root.Object.MountID, o.workspace.Mode)
	if err != nil {
		return "", err
	}
	if o.workspaceTree != nil {
		if *o.workspaceTree != p || raw != o.receipt.FinalMountInfo {
			return "", errors.New("Workspace sealed projection changed")
		}
		return row, nil
	}
	if without != o.receipt.FinalMountInfo {
		return "", errors.New("Workspace mount changed a sealed mount")
	}
	baseline, err := o.projectionBaseline(raw, true)
	if err != nil {
		return "", err
	}
	remainder, baseRow, err := executorWorkspaceMountRow(baseline, p, o.receipt.Root.Object.MountID, o.workspace.Mode)
	if err != nil || remainder != o.receipt.FinalBaseline || baseRow != row {
		return "", errors.Join(errors.New("Workspace mount changed artifact cleanup inventory"), err)
	}
	o.workspaceTree = &p
	o.receipt.FinalMountInfo, o.receipt.FinalBaseline = raw, baseline
	return row, nil
}

// verifyWorkspaceTree opens only the fixed target relative to the held overlay
// and checks both mount identifiers, file identity, type and numeric ownership.
func (o *ExecutorArtifactOwner) verifyWorkspaceTree(p ExecutorWorkspaceProjection) error {
	file, err := o.ops.child(o.root, "workspace", true)
	if err != nil {
		return err
	}
	k, readErr := o.ops.object(file)
	closeErr := o.ops.close(file)
	id := k.Object
	actual := ownership.IOObjectIdentity{Device: unix.Mkdev(id.DeviceMajor, id.DeviceMinor), Inode: id.Inode, MountID: id.MountID, UniqueMountID: k.UniqueMountID, Mode: id.Mode, UID: id.UID, GID: id.GID}
	expected := p.Tree
	actual.Mode &= unix.S_IFMT
	expected.Mode &= unix.S_IFMT
	if readErr != nil || closeErr != nil || actual != expected || id.FilesystemMagic != unix.EXT4_SUPER_MAGIC {
		return errors.Join(errors.New("Workspace target no longer names the original detached tree"), readErr, closeErr)
	}
	return nil
}

// executorWorkspaceMountRow extracts exactly one fully bound private ext4
// projection and preserves every other byte for comparison with the prior seal.
func executorWorkspaceMountRow(raw string, p ExecutorWorkspaceProjection, parent uint64, mode domain.WorkspaceMode) (string, string, error) {
	if p.SourceRoot == "/" || !strings.HasPrefix(p.SourceRoot, "/") || path.Clean(p.SourceRoot) != p.SourceRoot || strings.ContainsAny(p.SourceRoot, "\x00\n\r") || len(raw) == 0 || len(raw) > 1<<20 || raw[len(raw)-1] != '\n' {
		return "", "", errors.New("Workspace projection inventory incomplete")
	}
	escaped := strings.NewReplacer("\\", "\\134", " ", "\\040", "\t", "\\011", "\n", "\\012").Replace(p.SourceRoot)
	var remainder strings.Builder
	var row string
	for _, line := range strings.Split(raw[:len(raw)-1], "\n") {
		f := strings.Split(line, " ")
		if len(f) < 10 || strings.HasPrefix(f[4], "/workspace/") {
			return "", "", errors.New("Workspace inventory contains a malformed row or nested mount")
		}
		if f[4] != "/workspace" {
			remainder.WriteString(line)
			remainder.WriteByte('\n')
			continue
		}
		flags := "," + f[5] + ","
		has := func(name string) bool { return strings.Contains(flags, ","+name+",") }
		if row != "" || len(f) != 10 || f[6] != "-" || f[7] != "ext4" || f[8] == "" || f[3] != escaped || f[0] != strconv.FormatUint(p.Tree.MountID, 10) || f[1] != strconv.FormatUint(parent, 10) || f[2] != fmt.Sprintf("%d:%d", unix.Major(p.Tree.Device), unix.Minor(p.Tree.Device)) || !has("nodev") || !has("nosuid") || has("noexec") || has("ro") != (mode == domain.WorkspaceReadOnly) || has("rw") != (mode == domain.WorkspaceReadWrite) || !strings.Contains(","+f[9]+",", ",rw,") {
			return "", "", errors.New("Workspace mount row differs from original source or restrictions")
		}
		row = line
	}
	if row == "" {
		return "", "", errors.New("Workspace mount missing")
	}
	return remainder.String(), row, nil
}

// ReadSealedWorkspace reobserves the already sealed PID1 mount and complete
// final mountinfo while retaining the original source, root and artifact lock.
// It cannot install a new mount, seal an unbound tree or change the receipt.
func (o *ExecutorArtifactOwner) ReadSealedWorkspace() (ExecutorWorkspaceProjection, string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var zero ExecutorWorkspaceProjection
	if o.workspace == nil || o.workspaceTree == nil {
		return zero, "", errors.New("PID1 has no sealed Workspace")
	}
	if err := o.verify(); err != nil {
		return zero, "", err
	}
	p := *o.workspaceTree
	if err := o.verifyWorkspaceTree(p); err != nil {
		return zero, "", err
	}
	_, row, err := executorWorkspaceMountRow(o.receipt.FinalMountInfo, p, o.receipt.Root.Object.MountID, o.workspace.Mode)
	if err != nil {
		return zero, "", err
	}
	return p, row, nil
}
