//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

// storageActorKernelInputs retains the original keeper, all three namespace
// owners and the exact Attempt cgroup before clone. A concrete actor owns this
// object through publication; an error never upgrades these facts to readiness.
type storageActorKernelInputs struct {
	keeper        *isolation.ProcessHandle
	namespaces    [3]*isolation.NamespaceHandle
	files         [3]*os.File
	evidence      [3]isolation.NamespaceEvidence
	group         *os.File
	groupID       quotaPinIdentity
	groupParentID quotaPinIdentity
	groupRootID   quotaPinIdentity
	groupPath     string
	request       providerapi.ExecutorNewbornRequest
	cgroups       *cgroupv2.Manager
	closeErr      error
}

// openStorageActorKernelInputs restores only the already-adopted Sandbox keeper
// through its complete identity, then retains its original nsfs handles. Attempt
// PID1 ownership is never restored this way: it must come from this actor's clone.
func openStorageActorKernelInputs(ctx context.Context, manager *cgroupv2.Manager, request providerapi.ExecutorNewbornRequest) (_ *storageActorKernelInputs, resultErr error) {
	if ctx == nil || ctx.Err() != nil || manager == nil || request.Validate() != nil {
		return nil, errors.New("actor newborn kernel inputs incomplete")
	}
	inputs := &storageActorKernelInputs{request: request.Clone(), cgroups: manager}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, inputs.closeTemporary(), inputs.closeGroup())
		}
	}()
	receipts := []ownership.Receipt{request.SandboxNamespaces.UTS, request.SandboxNamespaces.IPC, request.SandboxNamespaces.Network}
	var keeper isolation.ProcessEvidence
	for index, receipt := range receipts {
		if err := validateSlimReceipt(receipt); err != nil {
			return nil, err
		}
		var original isolation.ProcessEvidence
		if err := strictjson.Decode([]byte(receipt.Attributes[processEvidenceAttribute]), &original); err != nil {
			return nil, err
		}
		if index == 0 {
			keeper = original
		} else if original != keeper {
			return nil, errors.New("Sandbox namespace receipts changed keeper identity")
		}
	}
	var err error
	inputs.keeper, err = isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), keeper)
	if err != nil {
		return nil, err
	}
	if err := manager.ConfirmKeeperProcess(ctx, request.SandboxID, inputs.keeper); err != nil {
		return nil, err
	}
	for index, kind := range []isolation.NamespaceType{isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork} {
		handle, err := isolation.OpenNamespaceHandle(ctx, inputs.keeper, kind)
		if err != nil {
			return nil, err
		}
		inputs.namespaces[index] = handle
		evidence, err := handle.Evidence()
		if err != nil {
			return nil, err
		}
		digest, err := ownership.EvidenceDigest(evidence)
		if err != nil || evidence.Owner != keeper || evidence.Type != kind || digest != receipts[index].Attributes[launcherEvidenceAttribute] {
			return nil, errors.Join(errors.New("Sandbox namespace original differs from receipt"), err)
		}
		fd, duplicate, err := handle.Duplicate(ctx)
		if err != nil {
			return nil, err
		}
		inputs.files[index] = os.NewFile(uintptr(fd), "actor-original-sandbox-namespace")
		if duplicate != evidence {
			return nil, errors.New("Sandbox duplicate changed original identity")
		}
		inputs.evidence[index] = evidence
	}
	scope, err := validateCgroupReceipt(providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: request.Cgroup}, ownership.KindAttemptCgroup)
	if err != nil || scope.sandboxID != request.SandboxID || scope.attemptID != request.AttemptID || scope.effective == nil {
		return nil, errors.Join(errors.New("actor Attempt cgroup receipt differs"), err)
	}
	inputs.groupPath, err = manager.AttemptPath(request.SandboxID, request.AttemptID)
	if err != nil {
		return nil, err
	}
	sandboxPath := filepath.Dir(inputs.groupPath)
	inputs.groupRootID, err = inspectActorNamedIdentity(filepath.Dir(sandboxPath))
	if err != nil || inputs.groupRootID.Magic != unix.CGROUP2_SUPER_MAGIC {
		return nil, errors.Join(errors.New("actor cgroup manager root unavailable"), err)
	}
	inputs.groupParentID, err = inspectActorNamedIdentity(sandboxPath)
	if err != nil {
		return nil, err
	}
	inputs.group, err = openQuotaPinRoot(inputs.groupPath)
	if err != nil {
		return nil, err
	}
	inputs.groupID, err = readQuotaPinIdentity(inputs.group)
	if err != nil {
		return nil, err
	}
	if inputs.groupID.Magic != unix.CGROUP2_SUPER_MAGIC || inputs.groupID.Mode&unix.S_IFMT != unix.S_IFDIR || inputs.groupID.UID != 0 || inputs.groupID.GID != 0 {
		return nil, errors.New("actor original cgroup is unsafe")
	}
	if err := inputs.verify(ctx, 0); err != nil {
		return nil, err
	}
	return inputs, nil
}

// verify brackets current limits and a complete direct-member/child inventory
// with the held and named original cgroup. Empty membership here is solely a
// before-birth condition; it cannot establish later command reference closure.
func (inputs *storageActorKernelInputs) verify(ctx context.Context, expectedPID int) (resultErr error) {
	if inputs == nil || inputs.group == nil || inputs.closeErr != nil || ctx == nil || ctx.Err() != nil {
		return errors.New("actor original kernel inputs unavailable")
	}
	defer func() {
		if resultErr != nil {
			inputs.closeErr = errors.Join(inputs.closeErr, resultErr)
		}
	}()
	if err := inputs.verifyGroupLimits(ctx); err != nil {
		return err
	}
	expected := ""
	if expectedPID > 0 {
		expected = strconv.Itoa(expectedPID) + "\n"
	}
	if err := verifyStorageActorGroupMembers(inputs.group, expected); err != nil {
		return err
	}
	after, err := readQuotaPinIdentity(inputs.group)
	if err != nil || after != inputs.groupID {
		return errors.Join(errors.New("actor cgroup changed during inventory"), err)
	}
	if inputs.keeper != nil {
		if err := inputs.keeper.Verify(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// verifyGroupLimits compares the retained and named cgroup plus its current
// enforcement controls without restricting the number of legal descendants.
func (inputs *storageActorKernelInputs) verifyGroupLimits(ctx context.Context) error {
	if err := inputs.verifyGroupDirectory(); err != nil {
		return err
	}
	scope, err := validateCgroupReceipt(providerapi.OwnedReceiptRequest{Owner: inputs.request.Owner, Receipt: inputs.request.Cgroup}, ownership.KindAttemptCgroup)
	if err != nil {
		return err
	}
	effective, err := inputs.cgroups.ReadEffectiveLimits(ctx, inputs.request.SandboxID, inputs.request.AttemptID)
	if err != nil || scope.effective == nil || !effective.Equal(*scope.effective) {
		return errors.Join(errors.New("actor effective cgroup limits changed"), err)
	}
	return errors.Join(inputs.verifyGroupDirectory(), ctx.Err())
}

// verifyGroupDirectory compares the exact retained cgroup with its managed
// pathname, consuming the temporary descriptor on every outcome.
func (inputs *storageActorKernelInputs) verifyGroupDirectory() error {
	held, err := readQuotaPinIdentity(inputs.group)
	if err != nil || held != inputs.groupID {
		return errors.Join(errors.New("actor held cgroup changed"), err)
	}
	named, err := openQuotaPinRoot(inputs.groupPath)
	if err != nil {
		return err
	}
	actual, readErr := readQuotaPinIdentity(named)
	closeErr := named.Close()
	if readErr != nil || closeErr != nil || actual != held {
		return errors.Join(errors.New("actor named cgroup changed"), readErr, closeErr)
	}
	return nil
}

// recoveryOOMSnapshot samples the original Attempt's local counters without
// reopening a cgroup by logical ID. The caller holds the actor's Attempt lock;
// both descriptor identity and its current managed name bracket the read.
func (inputs *storageActorKernelInputs) recoveryOOMSnapshot() (_ providerapi.OOMSnapshot, resultErr error) {
	var zero providerapi.OOMSnapshot
	if inputs == nil || inputs.group == nil || inputs.closeErr != nil || inputs.groupID.Magic != unix.CGROUP2_SUPER_MAGIC {
		return zero, errors.New("original Executor cgroup unavailable for OOM recovery")
	}
	if err := inputs.verifyGroupDirectory(); err != nil {
		return zero, err
	}
	file, err := openStorageActorSpoolChild(inputs.group, "memory.events.local", false)
	if err != nil {
		return zero, err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close(), inputs.verifyGroupDirectory()) }()
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(raw) > 4096 {
		return zero, errors.Join(errors.New("original cgroup OOM counter read incomplete"), err)
	}
	counters, err := cgroupv2.ParseLocalOOM(raw)
	if err != nil {
		return zero, err
	}
	return providerapi.NewOOMSnapshot(providerapi.OwnedReceiptRequest{Owner: inputs.request.Owner, Receipt: inputs.request.Cgroup}, counters.OOM, counters.OOMKill, counters.OOMGroupKill)
}

// verifyStorageActorGroupMembers reads one exact original leaf and requires
// explicit EOF plus no child cgroups; it neither signals nor migrates processes.
func verifyStorageActorGroupMembers(group *os.File, expected string) (resultErr error) {
	if group == nil {
		return errors.New("missing original actor cgroup")
	}
	fd, err := unix.Openat(int(group.Fd()), "cgroup.procs", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "actor-cgroup-procs")
	raw, readErr := io.ReadAll(io.LimitReader(file, 4097))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(raw) > 4096 || string(raw) != expected {
		return errors.Join(errors.New("actor cgroup membership differs"), readErr, closeErr)
	}
	fd, err = unix.Openat(int(group.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	directory := os.NewFile(uintptr(fd), "actor-cgroup-inventory")
	defer func() { resultErr = errors.Join(resultErr, directory.Close()) }()
	names, err := directory.Readdirnames(257)
	if err != nil && !errors.Is(err, io.EOF) || len(names) > 256 {
		return errors.Join(errors.New("actor cgroup inventory exceeds bound"), err)
	}
	tail, err := directory.Readdirnames(1)
	if len(tail) != 0 || !errors.Is(err, io.EOF) {
		return errors.Join(errors.New("actor cgroup inventory incomplete"), err)
	}
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			return errors.Join(errors.New("actor cgroup contains child or unknown entry"), err)
		}
	}
	return nil
}

// closeTemporary consumes the actor's namespace and keeper duplicates after
// the child acknowledged inheritance. Any close ambiguity remains sticky and
// prevents the actor from publishing the otherwise successful newborn receipt.
func (inputs *storageActorKernelInputs) closeTemporary() error {
	if inputs == nil {
		return nil
	}
	for index := 2; index >= 0; index-- {
		file := inputs.files[index]
		inputs.files[index] = nil
		if file != nil {
			inputs.closeErr = errors.Join(inputs.closeErr, file.Close())
		}
		handle := inputs.namespaces[index]
		inputs.namespaces[index] = nil
		if handle != nil {
			inputs.closeErr = errors.Join(inputs.closeErr, handle.Close())
		}
	}
	keeper := inputs.keeper
	inputs.keeper = nil
	if keeper != nil {
		inputs.closeErr = errors.Join(inputs.closeErr, keeper.Close())
	}
	return inputs.closeErr
}

// closeGroup consumes only this input owner's cgroup FD; it never deletes the
// cgroup and cannot classify any child lifecycle or quota allocation as absent.
func (inputs *storageActorKernelInputs) closeGroup() error {
	if inputs == nil {
		return nil
	}
	group := inputs.group
	inputs.group = nil
	if group != nil {
		inputs.closeErr = errors.Join(inputs.closeErr, group.Close())
	}
	return inputs.closeErr
}

// evidenceJSON keeps canonical read-only observations separate from descriptor
// ownership when a server journals the actual kernel inputs before clone.
func (inputs *storageActorKernelInputs) evidenceJSON() (json.RawMessage, error) {
	if inputs == nil || inputs.group == nil {
		return nil, errors.New("actor input originals unavailable")
	}
	return json.Marshal(struct {
		Cgroup     quotaPinIdentity               `json:"cgroup"`
		Namespaces [3]isolation.NamespaceEvidence `json:"sandbox_namespaces"`
	}{inputs.groupID, inputs.evidence})
}
