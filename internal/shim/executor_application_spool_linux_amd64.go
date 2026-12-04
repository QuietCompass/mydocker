//go:build linux && amd64

package shim

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/pkg/executorabi"
)

const executorApplicationConfigPath = "/run/mydocker-executor/application.json"
const executorApplicationSpoolPath = "/run/mydocker-executor/spool"

// ExecutorApplicationSpoolReceipt describes the separately budgeted original
// application leaf and its single writable/noexec projection. It neither owns
// nor borrows the Attempt root stdout/stderr budget or workspace quota.
type ExecutorApplicationSpoolReceipt struct {
	Policy            executorabi.ApplicationSpool `json:"policy"`
	UID               uint32                       `json:"uid"`
	GID               uint32                       `json:"gid"`
	Source            ExecutorArtifactObject       `json:"source"`
	Bare              ExecutorArtifactObject       `json:"bare"`
	Projection        ExecutorArtifactObject       `json:"projection"`
	Configuration     ExecutorArtifactObject       `json:"configuration"`
	ControlDirectory  ExecutorArtifactObject       `json:"control_directory"`
	PreparedPath      string                       `json:"prepared_path"`
	BindAttempted     bool                         `json:"bind_attempted"`
	RestrictAttempted bool                         `json:"restrict_attempted"`
	Prepared          bool                         `json:"prepared"`
	ProjectionClosed  bool                         `json:"projection_closed"`
	UnmountAttempted  bool                         `json:"unmount_attempted"`
	Unmounted         bool                         `json:"unmounted"`
	BareRestored      bool                         `json:"bare_restored"`
}

// executorApplicationSpoolOwner shares the artifact owner's namespace, whole
// inventory and one-shot FD ledger, preventing independently drifting baselines.
type executorApplicationSpoolOwner struct {
	source, bare, projection, configuration, control *os.File
	configInfo                                       unix.Stat_t
	receipt                                          ExecutorApplicationSpoolReceipt
}

// PrepareApplicationSpool consumes no caller descriptor. PID1 supplies the
// actor's inherited slot10 original and catalog-approved limits before pivot,
// rootfs observation or SealIO. Any partial mutation taints the combined owner.
func (owner *ExecutorArtifactOwner) PrepareApplicationSpool(original *os.File, policy domain.ExecutorApplicationSpoolPolicy, uid, gid uint32) (result error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() { owner.taint(result) }()
	if original == nil || policy.Validate() != nil || uid == 0 || gid == 0 || uid == ^uint32(0) || gid == ^uint32(0) || owner.spool != nil || owner.receipt.FinalSealed || owner.receipt.BirthBound || owner.closeAttempted {
		return errors.New("application spool originals or preparation phase differ")
	}
	if err := owner.verifyForClose(); err != nil {
		return err
	}
	echo, err := executorApplicationPolicy(&policy)
	if err != nil {
		return err
	}
	spool := &executorApplicationSpoolOwner{receipt: ExecutorApplicationSpoolReceipt{Policy: echo, UID: uid, GID: gid}}
	owner.spool = spool
	retain := func(file *os.File) *os.File {
		if file != nil {
			owner.files.add(file)
			owner.receipt.OwnedFDs++
		}
		return file
	}
	spool.source, err = owner.ops.duplicate(original)
	retain(spool.source)
	if err != nil {
		return err
	}
	spool.receipt.Source, err = owner.ops.object(spool.source)
	if err != nil {
		return err
	}
	want := spool.receipt.Source.Object
	if want.Mode != unix.S_IFDIR|0700 || want.UID != uid || want.GID != gid {
		return errors.New("application spool source differs from leased identity")
	}
	if err := owner.ops.emptyDirectory(spool.source); err != nil {
		return err
	}
	parent := owner.parents[1]
	spool.configuration, err = owner.ops.child(parent, "application.json", false)
	retain(spool.configuration)
	if err != nil {
		return err
	}
	spool.configInfo, err = owner.ops.verifyConfig(spool.configuration, policy.ConfigSHA256)
	if err != nil {
		return err
	}
	spool.receipt.Configuration, err = owner.ops.object(spool.configuration)
	if err != nil {
		return err
	}
	spool.control, err = owner.ops.child(parent, "control", true)
	retain(spool.control)
	if err != nil {
		return err
	}
	spool.receipt.ControlDirectory, err = owner.ops.object(spool.control)
	if err != nil {
		return err
	}
	control := spool.receipt.ControlDirectory.Object
	if control.Mode != unix.S_IFDIR|0700 || control.UID != 0 || control.GID != 0 {
		return errors.New("application retained-oldroot control directory is not root0700")
	}
	spool.bare, err = owner.ops.child(parent, "spool", true)
	retain(spool.bare)
	if err != nil {
		return err
	}
	spool.receipt.Bare, err = owner.ops.object(spool.bare)
	if err != nil {
		return err
	}
	bare := spool.receipt.Bare.Object
	if bare.Mode != unix.S_IFDIR|0700 || bare.UID != 0 || bare.GID != 0 {
		return errors.New("application spool requires an empty root0700 image target")
	}
	if err := owner.ops.emptyDirectory(spool.bare); err != nil {
		return err
	}
	spool.receipt.PreparedPath, err = owner.ops.readlink(spool.bare)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(spool.receipt.PreparedPath, "/") || strings.ContainsAny(spool.receipt.PreparedPath, " \t\n\\") || !strings.HasSuffix(spool.receipt.PreparedPath, executorApplicationSpoolPath) {
		return errors.New("application spool target differs from fixed image path")
	}
	before, err := owner.ops.inventory()
	if err != nil || before != owner.receipt.PreparedMountInfo {
		return errors.Join(errors.New("application spool preparation view drifted"), err)
	}
	if _, err := executorOwnedProjection(before, spool.receipt.PreparedPath, ExecutorArtifactObject{}, bare.MountID, false, true); err != nil {
		return err
	}
	spool.receipt.BindAttempted = true
	attached, err := owner.ops.attach(spool.source, spool.bare, true)
	if err != nil {
		return fmt.Errorf("attach application spool projection: %w", err)
	}
	spool.projection, err = owner.ops.child(parent, "spool", true)
	retain(spool.projection)
	if err != nil {
		return err
	}
	spool.receipt.Projection, err = owner.ops.object(spool.projection)
	if err != nil {
		return err
	}
	if spool.receipt.Projection != attached || !sameExecutorArtifactFile(spool.receipt.Source, spool.receipt.Projection) || spool.receipt.Projection.UniqueMountID == spool.receipt.Source.UniqueMountID || spool.receipt.Projection.Object.MountID == bare.MountID {
		return errors.New("application spool projection is not the inherited original")
	}
	spool.receipt.RestrictAttempted = true
	if err := owner.ops.restrictSpool(spool.projection); err != nil {
		return err
	}
	raw, err := owner.ops.inventory()
	if err != nil {
		return err
	}
	remaining, err := executorOwnedProjection(raw, spool.receipt.PreparedPath, spool.receipt.Projection, bare.MountID, true, true)
	if err != nil || remaining != before {
		return errors.Join(errors.New("application spool mount changed unrelated inventory"), err)
	}
	if err := owner.verifyObjects(); err != nil {
		return err
	}
	spool.receipt.Prepared = true
	owner.receipt.PreparedMountInfo = raw
	return nil
}

// verifyApplicationSpoolObjects checks the retained source/config/control and
// their exact current paths. Legitimate spool content changes do not change its
// directory identity; configuration bytes and metadata must remain immutable.
func (owner *ExecutorArtifactOwner) verifyApplicationSpoolObjects() (result error) {
	spool := owner.spool
	if spool == nil {
		return nil
	}
	for _, entry := range []struct {
		file *os.File
		want ExecutorArtifactObject
	}{{spool.source, spool.receipt.Source}, {spool.bare, spool.receipt.Bare}, {spool.projection, spool.receipt.Projection}, {spool.configuration, spool.receipt.Configuration}, {spool.control, spool.receipt.ControlDirectory}} {
		actual, err := owner.ops.object(entry.file)
		if err != nil || actual != entry.want {
			return errors.Join(errors.New("application spool retained original changed"), err)
		}
	}
	for _, entry := range []struct {
		name      string
		directory bool
		want      ExecutorArtifactObject
	}{{"spool", true, spool.receipt.Projection}, {"application.json", false, spool.receipt.Configuration}, {"control", true, spool.receipt.ControlDirectory}} {
		file, err := owner.ops.child(owner.parents[1], entry.name, entry.directory)
		if file == nil {
			return errors.Join(errors.New("application original path missing"), err)
		}
		actual, readErr := owner.ops.object(file)
		closeErr := owner.ops.close(file)
		if err != nil || readErr != nil || closeErr != nil || actual != entry.want {
			return errors.Join(errors.New("application original path changed"), err, readErr, closeErr)
		}
	}
	info, err := owner.ops.verifyConfig(spool.configuration, spool.receipt.Policy.ConfigSHA256)
	if err != nil || !sameExecutorStaticObject(info, spool.configInfo) {
		return errors.Join(errors.New("application configuration changed"), err)
	}
	return nil
}

// projectionBaseline removes exactly the owned rows from the complete actual
// view, preserving the entire protected oldroot subtree and all other mounts.
func (owner *ExecutorArtifactOwner) projectionBaseline(raw string, final bool) (string, error) {
	artifactPath := owner.receipt.PreparedPath
	if final {
		artifactPath = commandAnchorExecutable
	}
	var err error
	if owner.spool != nil {
		path := owner.spool.receipt.PreparedPath
		if final {
			path = executorApplicationSpoolPath
		}
		raw, err = executorOwnedProjection(raw, path, owner.spool.receipt.Projection, owner.spool.receipt.Bare.Object.MountID, true, true)
		if err != nil {
			return "", err
		}
	}
	return executorArtifactProjection(raw, artifactPath, owner.receipt.Projection, owner.receipt.Bare.Object.MountID, true)
}

// closeApplicationSpoolProjection is called only after the combined owner has
// verified the actual original session closure (or proven never-born rollback).
// It closes the projection FD before one normal unmount and checks the exact
// intermediate table before the executable projection may be removed.
func (owner *ExecutorArtifactOwner) closeApplicationSpoolProjection() error {
	spool := owner.spool
	if spool == nil {
		return nil
	}
	if !spool.receipt.Prepared {
		return errors.New("application spool preparation remains unknown")
	}
	raw := owner.receipt.PreparedMountInfo
	target := spool.receipt.PreparedPath
	if owner.receipt.FinalSealed {
		raw = owner.receipt.FinalMountInfo
		target = executorApplicationSpoolPath
	}
	remaining, err := executorOwnedProjection(raw, target, spool.receipt.Projection, spool.receipt.Bare.Object.MountID, true, true)
	if err != nil {
		return err
	}
	if err := owner.closeFile(spool.projection); err != nil {
		return err
	}
	spool.receipt.ProjectionClosed = true
	spool.receipt.UnmountAttempted = true
	if err := owner.ops.unmountSpool(owner.parents[1]); err != nil {
		return err
	}
	spool.receipt.Unmounted = true
	file, err := owner.ops.child(owner.parents[1], "spool", true)
	if file == nil {
		return errors.Join(errors.New("application bare spool missing after unmount"), err)
	}
	actual, readErr := owner.ops.object(file)
	closeErr := owner.ops.close(file)
	if err != nil || readErr != nil || closeErr != nil || actual != spool.receipt.Bare {
		return errors.Join(errors.New("application original bare spool not restored"), err, readErr, closeErr)
	}
	spool.receipt.BareRestored = true
	after, err := owner.ops.inventory()
	if err != nil || after != remaining {
		return errors.Join(errors.New("application spool unmount changed unrelated view"), err)
	}
	return nil
}

// executorEmptyApplicationSpool observes one bounded empty directory through
// its retained descriptor. The initial source must be a fresh actor-owned leaf.
func executorEmptyApplicationSpool(file *os.File) (result error) {
	var opened *os.File
	err := executorFileControl(file, func(fd uintptr) error {
		n, err := unix.Openat(int(fd), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		opened = os.NewFile(uintptr(n), "application-spool-empty-observation")
		var a, b unix.Stat_t
		if err := unix.Fstat(int(fd), &a); err != nil {
			return err
		}
		if err := unix.Fstat(n, &b); err != nil {
			return err
		}
		if !sameAnchorInode(a, b) {
			return errors.New("application spool directory observation changed")
		}
		return nil
	})
	if opened != nil {
		defer func() { result = errors.Join(result, opened.Close()) }()
	}
	if err != nil {
		return err
	}
	names, err := opened.Readdirnames(1)
	if err != io.EOF || len(names) != 0 {
		return errors.Join(errors.New("application spool source/target is not empty"), err)
	}
	return nil
}

// verifyExecutorApplicationConfig hashes bounded actual root0444 image bytes
// with positional reads, avoiding shared OFD offsets and never printing secrets.
func verifyExecutorApplicationConfig(file *os.File, want string) (unix.Stat_t, error) {
	var before, after unix.Stat_t
	if file == nil || !validDigest(want) {
		return before, errors.New("application config original missing")
	}
	if err := executorFileControl(file, func(fd uintptr) error { return unix.Fstat(int(fd), &before) }); err != nil {
		return before, err
	}
	if before.Mode != unix.S_IFREG|0444 || before.Uid != 0 || before.Gid != 0 || before.Size <= 0 || before.Size > 64<<10 {
		return before, errors.New("application config requires bounded root0444")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(file, 0, before.Size))
	if err != nil || n != before.Size || hex.EncodeToString(hash.Sum(nil)) != want {
		return before, errors.Join(errors.New("application config original bytes differ"), err)
	}
	if err := executorFileControl(file, func(fd uintptr) error { return unix.Fstat(int(fd), &after) }); err != nil {
		return before, err
	}
	if !sameExecutorStaticObject(before, after) {
		return before, errors.New("application config changed during read")
	}
	return before, nil
}

// executorApplicationPolicy copies only the complete approved domain value to
// the public observation shape; neither schema can silently default a budget.
func executorApplicationPolicy(policy *domain.ExecutorApplicationSpoolPolicy) (executorabi.ApplicationSpool, error) {
	if policy == nil {
		return executorabi.ApplicationSpool{}, errors.New("external application spool policy missing")
	}
	if err := policy.Validate(); err != nil {
		return executorabi.ApplicationSpool{}, err
	}
	value := executorabi.ApplicationSpool{Profile: policy.Profile, ConfigSHA256: policy.ConfigSHA256, EncodedBytes: policy.EncodedBytes, MaxCommands: policy.MaxCommands, MaxActive: policy.MaxActive, MaxMutations: policy.MaxMutations}
	return value, value.Validate()
}

// validateExecutorApplicationSpoolReceipt joins the actual verified owner's
// value to final config. The caller must separately hold and Verify that owner;
// passing a serialized receipt to this pure comparison creates no authority.
func validateExecutorApplicationSpoolReceipt(config RuntimeConfig, receipt ExecutorArtifactReceipt) error {
	if config.Executor == nil {
		return errors.New("external application binding absent")
	}
	policy, err := executorApplicationPolicy(config.Executor.ApplicationSpool)
	if err != nil {
		return err
	}
	spool := receipt.ApplicationSpool
	if spool == nil || !spool.Prepared || spool.Policy != policy || spool.UID != config.Executor.UID || spool.GID != config.Executor.GID || spool.ProjectionClosed || spool.UnmountAttempted || spool.Unmounted {
		return errors.New("external application spool original differs from approved binding")
	}
	return nil
}
