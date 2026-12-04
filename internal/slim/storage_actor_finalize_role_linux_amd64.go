//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
	"mydocker/internal/strictjson"
)

// storageActorFinalRuntime retains the real PID1 view, runner and init wrapper.
// It is reachable from the gated role even if a later irreversible effect fails.
type storageActorFinalRuntime struct {
	ctx         context.Context
	owner       *os.File
	request     shim.RootfsRequest
	pivot       *storageActorPivotOwner
	artifact    *shim.ExecutorArtifactOwner
	dns         *shim.ExecutorDNS
	runner      shim.ChildRunner
	closeRunner func() error
	init        *shim.ExecutorInitRuntime
}

// openFinalizeOwner derives the original private directory from inherited
// application-spool slot 10 and verifies its named child and both immutable
// Gate/Streams inodes. The runtime configuration supplies no path authority.
func (role *storageActorNewbornRuntime) openFinalizeOwner(artifacts [2]quotaPinIdentity) (_ *os.File, resultErr error) {
	spool := role.input.ApplicationSpool
	if spool == nil || role.applicationSpool == nil {
		return nil, errors.New("actor finalization spool directory missing")
	}
	leaf, err := readQuotaPinIdentity(role.applicationSpool)
	if err != nil || leaf != spool.Leaf {
		return nil, errors.Join(errors.New("actor finalization inherited spool changed"), err)
	}
	fd, err := unix.Openat(int(role.applicationSpool.Fd()), "..", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	owner := os.NewFile(uintptr(fd), "actor-final-original-owner")
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, owner.Close())
		}
	}()
	parent, err := readQuotaPinIdentity(owner)
	if err != nil || parent != spool.Parent || !storageActorArtifactDirectory(parent) {
		return nil, errors.Join(errors.New("actor runtime directory differs from sealed parent"), err)
	}
	named, err := openStorageActorSpoolChild(owner, storageActorApplicationSpoolLeaf, true)
	if err != nil {
		return nil, err
	}
	namedID, readErr := readQuotaPinIdentity(named)
	closeErr := named.Close()
	if readErr != nil || closeErr != nil || namedID != leaf {
		return nil, errors.Join(errors.New("actor named application spool changed"), readErr, closeErr)
	}
	for index, receipt := range []ownership.Receipt{role.input.Request.Gate, role.input.Request.Streams} {
		file, err := openStorageActorSpoolChild(owner, localIDFor(receipt.Kind)+".json", false)
		if err != nil {
			return nil, err
		}
		record, readErr := readStorageActorArtifact(file, artifacts[index], parent)
		closeErr := file.Close()
		want := artifactStateClosed
		if index == 1 {
			want = artifactStateReady
		}
		if readErr != nil || closeErr != nil || record.Kind != receipt.Kind || record.Owner != role.input.Request.Owner || record.ReceiptEvidence != receipt.EvidenceSHA256 || record.State != want {
			return nil, errors.Join(errors.New("actor actual Gate/Streams differ"), readErr, closeErr)
		}
	}
	return owner, nil
}

// openStorageActorDNSDirectory resolves a kernel-reported name below PID1's
// retained initial root before pivot. Only a double-checked ext4 UUID, generation,
// inode and separate mount pair can authorize the short-lived read-only alias.
func openStorageActorDNSDirectory(root, original *os.File, expected quotaPinIdentity) (_ *os.File, _ ownership.IORuntimeJoin, resultErr error) {
	var empty ownership.IORuntimeJoin
	if root == nil || original == nil || expected.Magic != unix.EXT4_SUPER_MAGIC || !storageActorArtifactDirectory(expected) {
		return nil, empty, errors.New("DNS runtime directory lacks protected ext4 original")
	}
	path, err := os.Readlink(fmt.Sprintf("/proc/thread-self/fd/%d", original.Fd()))
	if err != nil {
		return nil, empty, err
	}
	if !cleanAbsoluteNonRoot(path) || strings.HasSuffix(path, " (deleted)") || len(path) >= unix.PathMax {
		return nil, empty, errors.New("DNS original has no live canonical name")
	}
	fd, err := unix.Openat2(int(root.Fd()), strings.TrimPrefix(path, "/"), &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, empty, err
	}
	alias := os.NewFile(uintptr(fd), "executor-dns-directory-alias")
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, alias.Close())
		}
	}()
	want := ownership.IOObjectIdentity{Device: expected.Device, Inode: expected.Inode, MountID: expected.MountID, UniqueMountID: expected.UniqueMountID, Mode: expected.Mode, UID: expected.UID, GID: expected.GID}
	join, err := readIORuntimeJoin(original, alias, want, actualIORuntimeOps())
	if err != nil || join.Generation != expected.Generation {
		return nil, empty, errors.Join(errors.New("DNS namespace alias does not join original runtime directory"), err)
	}
	return alias, join, nil
}

// PrepareRootfs refuses a legacy command for a runtime requiring private devpts.
func (live *storageActorFinalRuntime) PrepareRootfs(request shim.RootfsRequest) error {
	return errors.New("actor rootfs requires the launch-bound private view")
}

// PrepareRootfsView reobserves the already installed Executor projections for
// the exact original wrapper request; it never repeats a mount or pivot.
func (live *storageActorFinalRuntime) PrepareRootfsView(request shim.RootfsRequest) (isolation.RootfsViewEvidence, error) {
	if live == nil || live.pivot == nil || !live.pivot.evidence.ForwardComplete || live.pivot.devices == nil || live.dns == nil || live.artifact == nil || !sameActorViewRequest(request, live.request) {
		return isolation.RootfsViewEvidence{}, errors.New("actor wrapper rootfs differs from original prepared request")
	}
	if err := live.artifact.Verify(); err != nil {
		return isolation.RootfsViewEvidence{}, err
	}
	view, err := live.dns.ObservePrivateDevpts(live.pivot.plan, request.MountNamespaceInode)
	if err != nil || !reflect.DeepEqual(view, live.pivot.devices.view) {
		return isolation.RootfsViewEvidence{}, errors.Join(errors.New("actor private devices changed before ACK"), err)
	}
	return view, view.ValidateFor(*request.RootfsView, request.MountNamespaceInode)
}

// PrepareWorkspaceRootfs verifies the final private devices and original overlay,
// then delegates only the fixed target mkdir and readback to a verified PID1
// thread with the same original DNS target held across its mount inventory.
func (live *storageActorFinalRuntime) PrepareWorkspaceRootfs(request shim.RootfsRequest) (isolation.WorkspaceRootfsEvidence, *isolation.RootfsViewEvidence, error) {
	if live == nil || live.ctx == nil || request.SchemaVersion != shim.WorkspaceRootfsRequestVersion || request.Workspace == nil {
		return isolation.WorkspaceRootfsEvidence{}, nil, errors.New("actor Workspace requires its gated rootfs request")
	}
	if err := request.Validate(); err != nil {
		return isolation.WorkspaceRootfsEvidence{}, nil, err
	}
	view, err := live.PrepareRootfsView(request)
	if err != nil {
		return isolation.WorkspaceRootfsEvidence{}, nil, err
	}
	pivot := live.pivot
	if err := pivot.verifyRoot(live.ctx, pivot.evidence.Overlay); err != nil {
		return isolation.WorkspaceRootfsEvidence{}, nil, err
	}
	var target isolation.WorkspaceRootfsEvidence
	err = isolation.RunPID1Child(live.ctx, isolation.NewSystemOps(), pivot.bootstrap, func(ctx context.Context, helper *isolation.LockedHelper) error {
		var err error
		target, err = live.dns.PrepareWorkspaceTarget(ctx, helper, pivot.overlay, request.WorkspaceBindingSHA256)
		return err
	})
	if err != nil {
		return isolation.WorkspaceRootfsEvidence{}, nil, err
	}
	if err := pivot.verifyRoot(live.ctx, pivot.evidence.Overlay); err != nil {
		return isolation.WorkspaceRootfsEvidence{}, nil, err
	}
	return target, &view, nil
}

// sameActorViewRequest compares the complete original wrapper command or its
// fixed-view preparation input. Binding that input must reproduce the original
// I/O command byte for byte, including DNS, namespace and bundle evidence.
func sameActorViewRequest(request, original shim.RootfsRequest) bool {
	if reflect.DeepEqual(request, original) {
		return true
	}
	if original.SchemaVersion != shim.IORootfsRequestVersion || (request.SchemaVersion != shim.RootfsViewRequestVersion && request.SchemaVersion != shim.WorkspaceRootfsRequestVersion) {
		return false
	}
	bound, err := shim.BindRootfsIO(request, original.IOPolicySHA256)
	return err == nil && reflect.DeepEqual(bound, original)
}

// RequireIOEvidence verifies the source already captured by the actor's
// pre-pivot owner and post-pivot DNS bind before the wrapper issues an ACK.
func (live *storageActorFinalRuntime) RequireIOEvidence() error {
	_, err := live.IOSourceEvidence()
	return err
}

// IOSourceEvidence reobserves the original DNS source and target for the
// immutable I/O policy. Losing either original prevents the rootfs ACK.
func (live *storageActorFinalRuntime) IOSourceEvidence() (ownership.IODNSOrigin, error) {
	if live == nil || live.dns == nil || live.request.SchemaVersion != shim.IORootfsRequestVersion || live.request.Validate() != nil {
		return ownership.IODNSOrigin{}, errors.New("actor I/O source requires the original I/O rootfs command and DNS")
	}
	return live.dns.Observe()
}

// verifyStorageActorDNSRows checks the single fixed read-only addition against
// the complete pre-bind graph and observations of the real ext4 source/target.
func verifyStorageActorDNSRows(raw []byte, before storageActorPivotRows, root quotaPinIdentity, dns ownership.IODNSOrigin) error {
	if err := dns.Validate(); err != nil {
		return err
	}
	rows, err := parseStorageActorPivotRows(raw)
	if err != nil {
		return err
	}
	if len(rows) != len(before)+1 || len(rows[dns.Target.MountID]) < 10 {
		return errors.New("actor DNS mount inventory incomplete")
	}
	for id, row := range before {
		if id == dns.Target.MountID || !reflect.DeepEqual(row, rows[id]) || row[4] == "/etc/resolv.conf" {
			return errors.New("actor DNS replaced an existing mount")
		}
	}
	mounts, err := parseQuotaPinMounts(raw)
	if err != nil {
		return err
	}
	for _, m := range mounts {
		if m.ID != dns.Target.MountID {
			continue
		}
		if rows[m.ID][1] != strconv.FormatUint(root.MountID, 10) || m.Target != "/etc/resolv.conf" || m.Device != dns.Target.Device || m.Filesystem != "ext4" {
			return errors.New("actor DNS mount source or destination differs")
		}
		for _, flag := range []string{"ro", "nosuid", "nodev", "noexec"} {
			if !quotaPinOption(m.Options, flag) {
				return errors.New("actor DNS mount missing fixed flags")
			}
		}
		return nil
	}
	return errors.New("actor DNS mount missing")
}

// finalize consumes the parent's one original command on the locked PID1
// thread, constructs the external runner, and acknowledges only after the same
// wrapper has read back the whole view and bound its private control socket.
func (role *storageActorNewbornRuntime) finalize(ctx context.Context, frame storageActorFrame) (resultErr error) {
	step := "validate-role"
	defer func() {
		if resultErr != nil && step != "" {
			resultErr = fmt.Errorf("storage actor PID1 finalize %s: %w", step, resultErr)
		}
	}()
	if role.input.ApplicationSpool == nil || role.finalRuntime != nil || role.sequence != 1 {
		return errors.New("actor finalization lacks a fresh original role")
	}
	step = "decode-plan"
	var plan storageActorFinalizePlan
	if err := strictjson.Decode(frame.Payload, &plan); err != nil {
		return err
	}
	step = "authenticate-plan"
	if err := storageActorReplyMatches(frame, role.binding, role.sequence, "finalize", plan); err != nil {
		return err
	}
	birth := role.input.Request
	step = "verify-final-configuration"
	config, err := storageActorFinalConfig(plan.Request, role.input.ApplicationSpool.Reference, birth)
	if err != nil {
		return err
	}
	step = "verify-snapshot-metadata"
	if err := plan.Metadata.ValidateFor(plan.Exposure, plan.Completion, plan.Exposure.Authority.Reservation); err != nil {
		return err
	}
	step = "verify-newborn-namespace"
	if plan.Originals.StaticShimSHA256 != role.input.StaticShimSHA256 || plan.Exposure.Owner.Namespace.Inode != role.observation.Namespaces["mnt"] {
		return errors.New("actor finalization original shim or namespace differs")
	}
	step = "verify-launch-originals"
	if err := shim.VerifyExecutorLaunchOriginals(config, plan.Originals, role.aaParent, role.aaChild, role.staticShim); err != nil {
		return err
	}
	step = "derive-rootfs-request"
	command, err := storageActorRootRequest(birth, config, plan.Request.Bundle, role.observation.Namespaces["pid"], role.observation.Namespaces["mnt"])
	if err != nil {
		return err
	}
	live := &storageActorFinalRuntime{ctx: ctx, request: command}
	role.finalRuntime = live
	step = "open-runtime-owner"
	live.owner, err = role.openFinalizeOwner(plan.Artifacts)
	if err != nil {
		return err
	}
	step = "prepare-init-clock"
	timer, err := shim.PrepareExecutorInitClock(config, live.owner, role.input.BootID)
	if err != nil {
		return err
	}
	defer func() {
		if timer != nil {
			resultErr = errors.Join(resultErr, timer.Close())
		}
	}()
	step = "prepare-pivot"
	live.pivot, err = prepareStorageActorPivot(ctx, role, plan.Metadata, plan.Exposure, plan.Completion, systemStorageActorPivot())
	if err != nil {
		return err
	}
	step = "prepare-artifact"
	live.artifact, err = shim.PrepareExecutorArtifact(live.pivot.overlay, role.staticShim, plan.Originals.StaticShimSHA256, role.projectionTrees[0], role.projectionTrees[1])
	if err != nil {
		return err
	}
	step = "prepare-application-spool"
	if err = live.artifact.PrepareApplicationSpool(role.applicationSpool, *config.Executor.ApplicationSpool, config.Executor.UID, config.Executor.GID); err != nil {
		return err
	}
	step = "release-projection-descriptors"
	if err := role.closeProjectionTrees(); err != nil {
		return err
	}
	step = "join-dns-runtime-directory"
	dnsDirectory, join, err := openStorageActorDNSDirectory(live.pivot.initial, live.owner, role.input.ApplicationSpool.Parent)
	if err != nil {
		return err
	}
	defer func() {
		if dnsDirectory != nil {
			resultErr = errors.Join(resultErr, dnsDirectory.Close())
		}
	}()
	step = "forward-pivot"
	if err = live.pivot.forward(ctx, live.artifact); err != nil {
		return err
	}
	step = "observe-pivoted-mounts"
	raw, err := live.pivot.task.mounts(ctx)
	if err != nil {
		return err
	}
	before, err := parseStorageActorPivotRows(raw)
	if err != nil {
		return err
	}
	step = "prepare-dns"
	live.dns, err = shim.PrepareExecutorDNS(live.pivot.overlay, live.owner, dnsDirectory, join, command)
	err = errors.Join(err, dnsDirectory.Close())
	dnsDirectory = nil
	if err != nil {
		return err
	}
	step = "observe-dns"
	dns, err := live.dns.Observe()
	if err != nil {
		return err
	}
	step = "observe-dns-mounts"
	raw, err = live.pivot.task.mounts(ctx)
	if err != nil {
		return err
	}
	step = "verify-dns-inventory"
	if err = verifyStorageActorDNSRows(raw, before, live.pivot.evidence.Overlay, dns); err != nil {
		return err
	}
	step = "seal-final-view"
	if err = live.artifact.SealFinalView(); err != nil {
		return err
	}
	step = "expect-workspace"
	if config.Workspace != nil {
		if err := live.artifact.ExpectWorkspace(*config.Workspace); err != nil {
			return err
		}
	}
	step = "prepare-child-runner"
	group := role.input.Cgroup
	originalGroup := shim.ExecutorCgroupOriginal{File: role.cgroup, HostPath: role.input.CgroupPath, Identity: iobinding.ObjectIdentity{Device: group.Device, Inode: group.Inode, MountID: group.MountID, UniqueMountID: group.UniqueMountID, Mode: group.Mode, UID: group.UID, GID: group.GID}}
	live.runner, live.closeRunner, err = shim.NewRuntimeChildRunnerWithExecutorOriginals(config, plan.Originals, role.aaParent, role.aaChild, role.staticShim, live.artifact, &live.pivot.devices.view, live.dns, originalGroup)
	if err != nil {
		return err
	}
	step = "open-init-runtime"
	live.init, err = shim.OpenExecutorInitRuntime(ctx, config, live.owner, live.runner, live, timer)
	if err != nil {
		return err
	}
	timer = nil // The init now owns the pre-pivot controller.
	step = "prepare-rootfs"
	preparation, err := live.init.Wrapper().PrepareRootfs(command)
	if err != nil {
		return err
	}
	step = "verify-prepared-rootfs"
	if err = preparation.ValidateFor(command); err != nil {
		return err
	}
	ack := storageActorFinalObservation{ConfigurationSHA256: plan.Request.ConfigurationSHA256, Rootfs: preparation, DNS: dns}
	step = "write-finalized"
	if err := role.writeRuntimeReply("finalized", ack); err != nil {
		return err
	}
	step = "" // The confirmed Finalize reply belongs to the preceding exchange.
	return role.serveFinalRuntime(ctx)
}

// writeRuntimeReply echoes the private sequence and advances only after the
// entire canonical response was delivered to the original parent.
func (role *storageActorNewbornRuntime) writeRuntimeReply(action string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := role.writer.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	if err := writeStorageActorFrame(role.writer, storageActorFrame{SchemaVersion: 1, Binding: role.binding, Sequence: role.sequence, Action: action, Payload: raw}); err != nil {
		return err
	}
	role.sequence++
	return nil
}

// serveFinalRuntime routes the actor's authenticated requests through the same
// live wrapper used by the private listener. A transport EOF loses authority
// and cannot masquerade as a confirmed close of the original command domain.
func (role *storageActorNewbornRuntime) serveFinalRuntime(ctx context.Context) (resultErr error) {
	step := "start-private-runtime"
	defer func() {
		if resultErr != nil {
			resultErr = fmt.Errorf("storage actor PID1 runtime %s: %w", step, resultErr)
		}
	}()
	live := role.finalRuntime
	serving, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var serveErr error
	go func() {
		defer close(done)
		serveErr = live.init.Serve(serving)
		if serving.Err() == nil || ctx.Err() != nil {
			_ = role.reader.SetReadDeadline(time.Now())
		}
	}()
	defer func() {
		cancel()
		<-done
		resultErr = errors.Join(resultErr, serveErr)
		if resultErr != nil && live.pivot != nil && !live.pivot.evidence.ReverseAttempted {
			live.waitForOriginalWork(ctx)
		}
	}()
	for {
		step = "read-control"
		frame, err := readStorageActorFrame(role.reader)
		if err != nil {
			return err
		}
		if frame.Action == "read-workspace-seal" {
			if err := storageActorReplyMatches(frame, role.binding, role.sequence, frame.Action, nil); err != nil {
				return err
			}
			response := workspaceSealObservation{}
			p, row, err := live.artifact.ReadSealedWorkspace()
			if err != nil {
				response.Error = err.Error()
			} else {
				response.Seal = &storageActorWorkspaceSeal{Projection: p, Row: row}
			}
			if err = role.writeRuntimeReply("workspace-seal-read", response); err != nil {
				return err
			}
			continue
		}
		if frame.Action == "seal-workspace" {
			step = "seal-workspace"
			var p shim.ExecutorWorkspaceProjection
			if err := decodeStorageActorAction(frame.Payload, &p); err != nil {
				return err
			}
			if err := storageActorReplyMatches(frame, role.binding, role.sequence, "seal-workspace", p); err != nil {
				return err
			}
			if live.request.Workspace == nil || p.BindingSHA256 != live.request.WorkspaceBindingSHA256 {
				return errors.New("unexpected Workspace seal")
			}
			row, err := live.artifact.SealWorkspaceProjection(p)
			if err != nil {
				return err
			}
			seal := storageActorWorkspaceSeal{Projection: p, Row: row}
			live.pivot.workspaceSeal = &seal
			if err := role.writeRuntimeReply("workspace-sealed", seal); err != nil {
				return err
			}
			continue
		}
		if frame.Action == "inspect-io-view" {
			step = "inspect-io-view"
			if err := storageActorReplyMatches(frame, role.binding, role.sequence, frame.Action, nil); err != nil {
				return err
			}
			response := struct {
				View  *storageActorIOView `json:"view,omitempty"`
				Error string              `json:"error,omitempty"`
			}{}
			view, err := live.readIOView(ctx)
			if err != nil {
				response.Error = err.Error()
			} else {
				response.View = &view
			}
			if err := role.writeRuntimeReply("io-view-inspected", response); err != nil {
				return err
			}
			continue
		}
		if frame.Action == "inspect-view" {
			step = "inspect-view"
			if err := storageActorReplyMatches(frame, role.binding, role.sequence, "inspect-view", nil); err != nil {
				return err
			}
			observation := live.inspectCurrentView(ctx)
			if err := role.writeRuntimeReply("view-inspected", observation); err != nil {
				return err
			}
			continue
		}
		if frame.Action == "close-runtime" {
			step = "check-close-runtime"
			if err := storageActorReplyMatches(frame, role.binding, role.sequence, "close-runtime", nil); err != nil {
				return err
			}
			// Stop every independent action producer before observing closure.
			cancel()
			<-done
			step = "stop-private-listener"
			if serveErr != nil {
				return serveErr
			}
			step = "inspect-closing-wrapper"
			observation, err := live.init.Wrapper().Inspect()
			if err != nil {
				return err
			}
			if (observation.State != shim.StateTerminal && observation.State != shim.StatePrepared) || observation.Owner != role.input.Request.Owner {
				return errors.New("actor runtime still has live or uncertain work")
			}
			step = "close-init-runtime"
			if err := live.init.Close(); err != nil {
				return err
			}
			step = "close-child-runner"
			if err := live.closeRunner(); err != nil {
				return err
			}
			step = "close-artifact"
			if observation.State == shim.StatePrepared {
				err = live.artifact.CloseBeforeBirth()
			} else {
				err = live.artifact.Close()
			}
			if err != nil {
				return err
			}
			step = "close-dns"
			if err := live.dns.Close(); err != nil {
				return err
			}
			step = "reverse-pivot"
			if err := live.pivot.reverse(ctx); err != nil {
				return err
			}
			step = "close-pivot-originals"
			if err := live.pivot.closeOriginals(); err != nil {
				return err
			}
			step = "close-runtime-owner"
			if err := live.owner.Close(); err != nil {
				return err
			}
			// The overlay remains the host actor's original. Scratch/proc and inherited
			// root-only references are retired by its separate release protocol.
			step = "write-closed"
			if err := role.writeRuntimeReply("runtime-closed", storageActorRuntimeClosure{Pivot: live.pivot.evidence, Observation: observation}); err != nil {
				return err
			}
			step = "finish-for-overlay"
			return role.finishForPinnedOverlay(ctx)
		}
		step = "decode-control"
		var request shim.ControlRequest
		if err := strictjson.Decode(frame.Payload, &request); err != nil {
			return err
		}
		if err := storageActorReplyMatches(frame, role.binding, role.sequence, "control", request); err != nil {
			return err
		}
		if err := request.Validate(); err != nil {
			return err
		}
		if request.Owner != role.input.Request.Owner || request.Action == shim.ActionPrepareRootfs {
			return fmt.Errorf("actor final wrapper refuses %s for this owner", request.Action)
		}
		step = "handle-control"
		response := live.init.Wrapper().HandleControl(request)
		if err := response.Validate(); err != nil {
			return err
		}
		step = "write-control-reply"
		if err := role.writeRuntimeReply("controlled", response); err != nil {
			return err
		}
	}
}

// finishForPinnedOverlay retires PID1's references after a verified reverse
// pivot. The frozen host pin owns the remaining management mounts; retaining
// these mounts lets the public Overlay stage perform its own normal unmount.
func (role *storageActorNewbornRuntime) finishForPinnedOverlay(ctx context.Context) (resultErr error) {
	frame, err := readStorageActorFrame(role.reader)
	if err != nil {
		return err
	}
	if err := storageActorReplyMatches(frame, role.binding, role.sequence, "retire-runtime", nil); err != nil {
		return err
	}
	pivot := role.finalRuntime.pivot
	if !pivot.evidence.Closed || !pivot.evidence.ReverseComplete || role.proc == nil {
		return errors.New("actor final retirement lacks reversed view originals")
	}
	if err := role.proc.verifyInventory(ctx, pivot.evidence.RestoredMountInfo); err != nil {
		return err
	}
	if err := role.proc.closeOriginals(); err != nil {
		return err
	}
	slots := []**os.File{&role.staticShim, &role.aaChild, &role.aaParent, &role.applicationSpool}
	if role.input.SchemaVersion == 4 || role.cgroup != nil {
		slots = append(slots, &role.cgroup)
	}
	for _, slot := range slots {
		file := *slot
		*slot = nil
		if file == nil {
			return errors.New("actor final retirement missing inherited original")
		}
		resultErr = errors.Join(resultErr, role.closeFile(file))
	}
	if resultErr != nil {
		return resultErr
	}
	if err := role.writer.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	if err := writeStorageActorFrame(role.writer, storageActorFrame{SchemaVersion: 1, Binding: role.binding, Sequence: role.sequence, Action: "retired"}); err != nil {
		return err
	}
	for _, slot := range []**os.File{&role.writer, &role.reader} {
		file := *slot
		*slot = nil
		resultErr = errors.Join(resultErr, role.closeFile(file))
	}
	return resultErr
}

// waitForOriginalWork keeps PID1 resident after a lost controller, allowing
// its existing command and wrapper reap to finish. The listener has already
// drained. No replacement command, signal or cleanup authority is created.
func (live *storageActorFinalRuntime) waitForOriginalWork(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		observed, err := live.init.Wrapper().Inspect()
		if err == nil && (observed.State == shim.StatePrepared || observed.State == shim.StateTerminal) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
