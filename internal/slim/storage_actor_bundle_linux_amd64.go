//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/bundle"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
	"mydocker/internal/strictjson"
)

// storageActorBundleInput is the pure projection used by the concrete actor
// after original receipt matching. Unknown/default fields cannot disappear in a
// permissive JSON decode, and image defaults cannot widen the approved process.
func storageActorBundleInput(birth providerapi.ExecutorNewbornRequest, request providerapi.ExecutorBundleRequest, completion snapshot.QuotaNamespaceCompletion) (bundle.Input, error) {
	if err := request.ValidateFor(request.Reference.Incarnation, birth); err != nil {
		return bundle.Input{}, err
	}
	if request.Request.Workspace != nil && request.Request.Workspace.Source.SchemaVersion != 2 {
		return bundle.Input{}, errors.New("Executor Workspace requires an original quota publication")
	}
	var defaults bundle.ImageDefaults
	if err := strictjson.Decode(request.ImageDefaults, &defaults); err != nil {
		return bundle.Input{}, err
	}
	canonical, err := json.Marshal(defaults)
	if err != nil || !bytes.Equal(canonical, request.ImageDefaults) {
		return bundle.Input{}, errors.Join(errors.New("actor image defaults are not canonical"), err)
	}
	merged, _, err := bundle.MergeProcess(defaults, birth.Process)
	if err != nil || !reflect.DeepEqual(merged, birth.Process) {
		return bundle.Input{}, errors.Join(errors.New("actor image defaults changed approved process"), err)
	}
	if err := birth.Executor.ValidateFor(birth.ImageDigest, merged); err != nil {
		return bundle.Input{}, err
	}
	if completion.SchemaVersion != 1 || !validDigest(completion.Checksum) || completion.Mount.Target != storageActorRootfsTarget || completion.Mount.Identity.Magic != unix.OVERLAYFS_SUPER_MAGIC {
		return bundle.Input{}, errors.New("actor bundle lacks its actual namespace overlay")
	}
	binding, err := birth.Executor.EvidenceDigest()
	if err != nil {
		return bundle.Input{}, err
	}
	value := request.Request
	return bundle.Input{Executor: birth.Executor.Clone(), ExecutorBindingSHA256: binding, AttemptID: birth.AttemptID, ImageDigest: birth.ImageDigest, ChainID: birth.ParentChainID, RootFS: bundle.RootFSIdentity{SnapshotKey: birth.Owner.Token, ManagedRoot: storageActorViewParent, Path: storageActorRootfsTarget, EvidenceSHA256: "sha256:" + completion.Checksum}, Image: defaults, Process: merged, Limits: birth.Limits.Clone(), RootfsView: birth.RootfsView.Clone(), Workspace: value.Workspace.Clone(), Namespaces: bundle.NamespaceInputs{SandboxUTS: birth.SandboxNamespaces.UTS.LocalID, SandboxIPC: birth.SandboxNamespaces.IPC.LocalID, SandboxNetwork: birth.SandboxNamespaces.Network.LocalID, AttemptPID: value.PID.LocalID, AttemptMount: value.Mount.LocalID}, CgroupID: birth.Cgroup.LocalID}, nil
}

// ensureBundle publishes with the real Builder under the original pin borrow.
// The Attempt lock serializes its stages, while the global actor routing lock is
// never held here. Any post-intent read/Close/restore failure keeps this original
// Attempt unknown, including bundle.ErrReferenceClosure; no Build retry occurs.
func (attempt *storageActorAttempt) ensureBundle(ctx context.Context, server *storageActorServer, request providerapi.ExecutorBundleRequest) (_ providerapi.ExecutorBundleResult, resultErr error) {
	if attempt == nil || server == nil || server.builder == nil || ctx == nil || ctx.Err() != nil {
		return providerapi.ExecutorBundleResult{}, errors.New("actor bundle producer unavailable")
	}
	attempt.mu.Lock()
	defer attempt.mu.Unlock()
	if request.Request.Workspace != nil {
		if server.workspaceSources == nil || server.workspaceAttachments == nil {
			return providerapi.ExecutorBundleResult{}, errors.New("Workspace source or attachment owner unavailable")
		}
		var result providerapi.ExecutorBundleResult
		err := server.workspaceSources.WithQuotaWorkspaceSource(ctx, *request.Request.Workspace, func(_ *os.File) error {
			var err error
			result, err = attempt.publishBundleLocked(ctx, server.builder, request)
			return err
		})
		if err != nil {
			return providerapi.ExecutorBundleResult{}, err
		}
		return result, nil
	}
	return attempt.publishBundleLocked(ctx, server.builder, request)
}

// publishBundleLocked builds from the original quota and namespace receipts
// under the attempt lock and, for Workspace, the original source owner's borrow.
func (attempt *storageActorAttempt) publishBundleLocked(ctx context.Context, builder *bundle.Builder, request providerapi.ExecutorBundleRequest) (_ providerapi.ExecutorBundleResult, resultErr error) {
	if attempt.cancelFence != nil {
		return providerapi.ExecutorBundleResult{}, errors.New("actor acquisition fenced by cancellation")
	}
	if err := request.ValidateFor(attempt.reference.Incarnation, attempt.birth); err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	requestSHA, err := ownership.EvidenceDigest(request)
	if err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	if attempt.unknown != nil {
		return providerapi.ExecutorBundleResult{}, errors.Join(errors.New("actor bundle owner unknown"), attempt.unknown)
	}
	if attempt.bundleRequestSHA256 != "" {
		if attempt.bundleRequestSHA256 != requestSHA || len(attempt.bundleResult.Bundle) == 0 {
			return providerapi.ExecutorBundleResult{}, errors.New("actor bundle changed or incomplete prior publication")
		}
		return attempt.bundleResult.Clone(), nil
	}
	if attempt.source == nil || attempt.pinOwner == nil || attempt.child == nil || attempt.artifacts == nil {
		return providerapi.ExecutorBundleResult{}, errors.New("actor bundle lacks original completed source")
	}
	select {
	case <-attempt.source.done:
	default:
		return providerapi.ExecutorBundleResult{}, errors.New("actor bundle source is still acquiring")
	}
	attempt.source.mu.Lock()
	complete, exposure := attempt.source.completion, attempt.source.exposure
	snapshotReceipt, overlayReceipt := attempt.source.snapshotReceipt.Clone(), attempt.source.overlayReceipt.Clone()
	sourceErr := attempt.source.failure
	attempt.source.mu.Unlock()
	if sourceErr != nil {
		return providerapi.ExecutorBundleResult{}, sourceErr
	}
	for _, pair := range [][2]ownership.Receipt{{request.Pin, attempt.pinReceipt}, {request.Request.Snapshot, snapshotReceipt}, {request.Request.Overlay, overlayReceipt}, {request.Request.PID, attempt.namespaces[ownership.KindPIDNamespace]}, {request.Request.Mount, attempt.namespaces[ownership.KindMountNamespace]}} {
		if err := requireStorageActorReceipt(pair[0], pair[1]); err != nil {
			return providerapi.ExecutorBundleResult{}, err
		}
	}
	input, err := storageActorBundleInput(attempt.birth, request, complete)
	if err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	owner := attempt.pinOwner
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.uncertain != nil || owner.pin == nil || owner.child != attempt.child {
		return providerapi.ExecutorBundleResult{}, errors.New("actor bundle original pin unavailable")
	}
	// From this exact-request gate onward, any original observation/Close error
	// permanently fences this Attempt rather than allowing an uncertain retry.
	attempt.bundleRequestSHA256 = requestSHA
	defer func() {
		if resultErr != nil {
			attempt.unknown = errors.Join(attempt.unknown, resultErr)
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
			if attempt.apparmor != nil {
				attempt.apparmor.Taint(resultErr)
			}
		}
	}()
	if err := attempt.artifacts.verify(); err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	attempt.child.mu.Lock()
	live := attempt.child.anchor != nil && !attempt.child.closed && !attempt.child.finalized && !attempt.child.cancelAttempted && attempt.child.uncertain == nil && attempt.child.sequence == 1
	var ended bool
	if live {
		_, ended, err = attempt.child.anchor.ObserveExit(ctx)
	}
	var observed storageActorNewbornObservation
	if err == nil {
		err = strictjson.Decode(attempt.child.ready.Payload, &observed)
	}
	attempt.child.mu.Unlock()
	if !live || ended || err != nil {
		return providerapi.ExecutorBundleResult{}, errors.Join(errors.New("actor bundle newborn no longer gated"), err)
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "bundle-before", struct {
		RequestSHA256 string       `json:"request_sha256"`
		Input         bundle.Input `json:"input"`
	}{requestSHA, input}); err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	step := "open-original-pin"
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, attempt.journal.append(context.Background(), &attempt.reference, "bundle-unknown", storageActorStageIncident(step, resultErr)))
		}
	}()
	var built bundle.BuildResult
	err = owner.pin.borrowPrincipal(ctx, nil, nil, owner, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
		step = "open-original-root"
		err := session.WithRoot(ctx, owner.pin.intent.Root, func(root int) error {
			step = "verify-original-view"
			view, err := newStorageActorBorrowedMountView(session, observed, exposure, complete)
			if err != nil {
				return err
			}
			if err := verifyStorageActorBundleView(ctx, view, root, observed.Scratch, complete); err != nil {
				return err
			}
			step = "build-original-bundle"
			built, err = builder.Build(ctx, input)
			if err != nil {
				return err
			}
			step = "verify-published-view"
			if err = verifyStorageActorBundleView(ctx, view, root, observed.Scratch, complete); err != nil {
				return err
			}
			step = "close-original-root"
			return nil
		})
		if err == nil {
			step = "close-original-pin"
		}
		return err
	})
	if err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	step = "validate-published-bundle"
	if built.Reused {
		return providerapi.ExecutorBundleResult{}, errors.New("actor first bundle publication found an existing artifact")
	}
	if err := built.Bundle.Validate(); err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	raw, err := json.Marshal(built.Bundle)
	if err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	hash := sha256.Sum256(raw)
	step = "create-bundle-receipt"
	receipt, err := bundle.ExecutorReceipt(attempt.birth.Owner, built.Bundle)
	if err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	result := providerapi.ExecutorBundleResult{Receipt: receipt, Bundle: raw, BundleSHA256: hex.EncodeToString(hash[:])}
	step = "verify-original-artifacts"
	if err := attempt.artifacts.verify(); err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	step = "construct-runtime-configuration"
	result.Configuration, result.ConfigurationSHA256, err = storageActorConfiguration(attempt.runtimeRoot, attempt.birth, attempt.reference, request, result)
	if err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	step = "publish-bundle-completion"
	if err := attempt.journal.append(ctx, &attempt.reference, "bundle-complete", result); err != nil {
		return providerapi.ExecutorBundleResult{}, err
	}
	attempt.bundleResult = result.Clone()
	return result, nil
}

type storageActorStageFailure struct {
	Step  string `json:"step"`
	Error string `json:"error"`
}

// storageActorStageIncident records the failing operation and bounded error,
// without adding configuration or request data to the diagnostic journal.
func storageActorStageIncident(step string, err error) storageActorStageFailure {
	const maximum = 4096
	message := err.Error()
	if len(message) > maximum {
		message = message[:maximum-3] + "..."
	}
	return storageActorStageFailure{Step: step, Error: message}
}

// verifyStorageActorBundleView reopens only fixed paths from the session's root
// FD, joins every ancestor to the newborn tmpfs and target to the actual overlay,
// and requires the full original inventory plus exactly that one mount row.
// Every temporary close is checked before Builder or a completion can proceed.
func verifyStorageActorBundleView(ctx context.Context, session storageActorBundleViewReader, root int, scratch storageActorScratch, complete snapshot.QuotaNamespaceCompletion) (resultErr error) {
	return verifyStorageActorBundleViewWith(ctx, session, root, scratch, complete, storageActorBundleViewOps{open: func(parent int, name string) (*os.File, error) {
		fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), "actor-bundle-original"), nil
	}, identity: readQuotaPinIdentity, overlay: snapshot.ReadQuotaNamespaceFileIdentity, close: func(file *os.File) error { return file.Close() }})
}

// storageActorBundleViewReader exposes only the retained session's readback;
// ordinary tests cannot inject a replacement callback into the public producer.
type storageActorBundleViewReader interface {
	ReadMountInfo(context.Context) ([]byte, error)
}

// storageActorBundleViewOps replaces descriptor syscalls for deterministic
// read/Close faults; production supplies fixed NOFOLLOW paths and real identities.
type storageActorBundleViewOps struct {
	open     func(int, string) (*os.File, error)
	identity func(*os.File) (quotaPinIdentity, error)
	overlay  func(*os.File) (snapshot.QuotaNamespaceFileIdentity, error)
	close    func(*os.File) error
}

// verifyStorageActorBundleViewWith runs the real sequence with syscall seams;
// all before/after inventory and original object comparisons remain mandatory.
func verifyStorageActorBundleViewWith(ctx context.Context, session storageActorBundleViewReader, root int, scratch storageActorScratch, complete snapshot.QuotaNamespaceCompletion, ops storageActorBundleViewOps) (resultErr error) {
	if ctx == nil || ctx.Err() != nil || session == nil || root < 0 || ops.open == nil || ops.identity == nil || ops.overlay == nil || ops.close == nil {
		return errors.New("actor bundle view operations incomplete")
	}
	if err := validateStorageActorScratch(scratch); err != nil {
		return err
	}
	raw, err := session.ReadMountInfo(ctx)
	if err != nil {
		return err
	}
	if err := validateStorageActorBundleInventory(raw, scratch, complete); err != nil {
		return err
	}
	current := root
	var files []*os.File
	defer func() {
		for i := len(files) - 1; i >= 0; i-- {
			resultErr = errors.Join(resultErr, ops.close(files[i]))
		}
	}()
	for index, part := range []string{"tmp", "mydocker-executor", "rootfs"} {
		file, err := ops.open(current, part)
		if err != nil {
			return err
		}
		files = append(files, file)
		current = int(file.Fd())
		if index < 2 {
			id, err := ops.identity(file)
			want := []quotaPinIdentity{scratch.Anchor, scratch.Parent}[index]
			if err != nil || id != want {
				return errors.Join(errors.New("actor bundle scratch original changed"), err)
			}
		} else {
			id, err := ops.overlay(file)
			if err != nil || id != complete.Mount.Identity {
				return errors.Join(errors.New("actor bundle overlay original changed"), err)
			}
		}
	}
	after, err := session.ReadMountInfo(ctx)
	if err != nil || !bytes.Equal(raw, after) {
		return errors.Join(errors.New("actor bundle mount inventory changed during read"), err)
	}
	return ctx.Err()
}

// validateStorageActorBundleInventory compares complete kernel rows. Mount
// options containing source fd/N names remain diagnostics, never reopen inputs.
func validateStorageActorBundleInventory(raw []byte, scratch storageActorScratch, complete snapshot.QuotaNamespaceCompletion) error {
	if complete.Mount.Target != storageActorRootfsTarget || complete.Mount.Identity.Magic != unix.OVERLAYFS_SUPER_MAGIC {
		return errors.New("actor bundle target differs")
	}
	before := strings.Split(strings.TrimSpace(scratch.MountInfo), "\n")
	after := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(after) != len(before)+1 {
		return errors.New("actor bundle inventory has unexpected effects")
	}
	counts := map[string]int{}
	for _, line := range before {
		counts[line]++
	}
	counts[complete.Mount.MountInfo]++
	for _, line := range after {
		if counts[line] != 1 {
			return errors.New("actor bundle inventory row changed or duplicated")
		}
		delete(counts, line)
	}
	if len(counts) != 0 {
		return errors.New("actor bundle inventory missing original row")
	}
	rows, err := parseQuotaPinMounts(raw)
	if err != nil {
		return err
	}
	targets := 0
	for _, row := range rows {
		if len(row.Optional) != 0 {
			return errors.New("actor bundle inventory is not private")
		}
		if row.Target == storageActorRootfsTarget {
			targets++
			if row.ID != complete.Mount.Identity.MountID || row.Device != complete.Mount.Identity.Device || row.Filesystem != "overlay" || row.Root != "/" || !quotaPinOption(row.Options, "rw") || !quotaPinOption(row.Options, "nosuid") || !quotaPinOption(row.Options, "nodev") {
				return errors.New("actor bundle overlay row identity differs")
			}
		}
	}
	if targets != 1 {
		return errors.New("actor bundle overlay row absent")
	}
	return nil
}
