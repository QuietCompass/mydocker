//go:build linux && amd64

package security

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// ExecutorAppArmorObject identifies one retained real AAFS object. Serialized
// identities are evidence only; a live owner must retain and recheck its FDs.
type ExecutorAppArmorObject struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

// ExecutorAppArmorLoadedProfile preserves each actual profile directory and
// kernel hash/mode/ABI field, separately from the compiler's original blob.
type ExecutorAppArmorLoadedProfile struct {
	Directory     string                 `json:"directory"`
	Object        ExecutorAppArmorObject `json:"object"`
	Name          string                 `json:"name"`
	Mode          string                 `json:"mode"`
	ProfileSHA256 string                 `json:"profile_sha256"`
	RawSHA256     string                 `json:"raw_sha256"`
	RawABI        string                 `json:"raw_abi"`
}

// ExecutorAppArmorNamespaceOriginal binds one Attempt's independent policy
// namespace and revision. Root observer labels are namespace-qualified; policy
// source and E-to-C stack transitions retain their original unqualified bytes.
type ExecutorAppArmorNamespaceOriginal struct {
	Version              uint32                          `json:"version"`
	Namespace            string                          `json:"namespace"`
	Parent               ExecutorAppArmorObject          `json:"parent"`
	NamespaceDirectory   ExecutorAppArmorObject          `json:"namespace_directory"`
	Child                ExecutorAppArmorObject          `json:"child"`
	Revision             string                          `json:"revision"`
	Policy               ExecutorAppArmorPolicy          `json:"policy"`
	CompiledSHA256       string                          `json:"compiled_sha256"`
	KernelFeaturesSHA256 string                          `json:"kernel_features_sha256"`
	Profiles             []ExecutorAppArmorLoadedProfile `json:"profiles"`
}

// QualifiedLabel returns the exact root-namespace attr/current representation;
// this does not assert that an onexec transition has occurred in the kernel.
func (original ExecutorAppArmorNamespaceOriginal) QualifiedLabel(role string) (string, error) {
	if original.Version != 1 || !executorAANamespaceName(original.Namespace) || original.Policy.Validate() != nil {
		return "", errors.New("invalid namespace policy binding")
	}
	label := original.Policy.ExecutorProfile
	if role == "command" {
		label = original.Policy.CommandLabel
	} else if role != "executor" {
		return "", errors.New("invalid namespaced AppArmor role")
	}
	return ":" + original.Namespace + ":" + label + " (enforce)\n", nil
}

// ExecutorAppArmorNamespaceOwner is the filesystem actor's sole mutable owner
// of a fresh child policy namespace. No method reopens authority by a persisted
// name; every action compares held parent/child FDs to the original objects.
type ExecutorAppArmorNamespaceOwner struct {
	mu                                          sync.Mutex
	parent, namespaces, child                   *os.File
	name                                        string
	parentObject, namespacesObject, childObject ExecutorAppArmorObject
	creationAttempted                           bool
	initialRevision                             string
	closeOperations                             executorAANamespaceCloseOps
	born                                        bool
	loaded                                      bool
	unknown                                     error
	closeAttempted                              bool
	closeErr                                    error
	original                                    ExecutorAppArmorNamespaceOriginal
	compiled                                    []byte
	runtimePIDFD                                *os.File
	runtimePID                                  int
	runtimeStart                                uint64
	runtimeNamespace                            *os.File
	runtimeNamespaceObject                      ExecutorAppArmorObject
}

// NewExecutorAppArmorNamespaceOwner creates one fresh child beneath an already
// pinned root policy directory. It duplicates the borrowed parent and returns
// a partial owner after an ambiguous effect, so callers preserve the failure.
func NewExecutorAppArmorNamespaceOwner(parent *os.File, name string) (owner *ExecutorAppArmorNamespaceOwner, result error) {
	if parent == nil || !executorAANamespaceName(name) || os.Geteuid() != 0 {
		return nil, errors.New("AppArmor child namespace requires original root policy and canonical Attempt name")
	}
	owner = &ExecutorAppArmorNamespaceOwner{name: name}
	defer func() {
		if result == nil {
			return
		}
		if owner.creationAttempted {
			owner.unknown = result
			return
		}
		// Before the only namespace mutation, no runtime or child policy can hold
		// these local duplicates. Consume them and return no fictional partial owner.
		for _, slot := range []**os.File{&owner.child, &owner.namespaces, &owner.parent} {
			file := *slot
			*slot = nil
			if file != nil {
				result = errors.Join(result, file.Close())
			}
		}
		owner = nil
	}()
	fd, err := executorAADup(parent)
	if err != nil {
		return owner, err
	}
	owner.parent = os.NewFile(uintptr(fd), "executor-AA-parent")
	owner.parentObject, err = executorAAObject(owner.parent, unix.S_IFDIR)
	if err != nil {
		return owner, err
	}
	label, err := executorAAProcRead("/proc/thread-self/attr/current", 4096)
	if err != nil || string(label) != "unconfined\n" {
		return owner, errors.Join(errors.New("AppArmor owner must observe the root policy namespace"), err)
	}
	// policy is the kernel's task-relative AAFS magic symlink. Follow only this
	// fixed root-view entry, then compare its real AAFS object to the pinned parent.
	rootFD, err := unix.Open("/sys/kernel/security/apparmor/policy", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return owner, err
	}
	rootFile := os.NewFile(uintptr(rootFD), "executor-AA-root-policy")
	rootObject, readErr := executorAAObject(rootFile, unix.S_IFDIR)
	closeErr := rootFile.Close()
	if readErr != nil || closeErr != nil || rootObject != owner.parentObject {
		return owner, errors.Join(errors.New("AppArmor parent is not pinned root policy"), readErr, closeErr)
	}
	owner.namespaces, err = executorAAOpen(owner.parent, "namespaces", unix.O_RDONLY|unix.O_DIRECTORY, unix.S_IFDIR)
	if err != nil {
		return owner, err
	}
	owner.namespacesObject, err = executorAAObject(owner.namespaces, unix.S_IFDIR)
	if err != nil {
		return owner, err
	}
	// mkdir is the one namespace-birth effect. EEXIST is never adopted as ours.
	owner.creationAttempted = true
	if err = unix.Mkdirat(int(owner.namespaces.Fd()), name, 0700); err != nil {
		return owner, err
	}
	owner.child, err = executorAAOpen(owner.namespaces, name, unix.O_RDONLY|unix.O_DIRECTORY, unix.S_IFDIR)
	if err != nil {
		return owner, err
	}
	owner.childObject, err = executorAAObject(owner.child, unix.S_IFDIR)
	if err != nil {
		return owner, err
	}
	owner.initialRevision, err = owner.emptyRevision()
	return owner, err
}

// BirthFiles returns owned CLOEXEC duplicates for the fixed parent/child slots.
// Calling it irreversibly marks a possible runtime birth; the actor must close
// both returned files, and CloseBeforeBirth can never later guess no inheritance.
func (owner *ExecutorAppArmorNamespaceOwner) BirthFiles() (parent, child *os.File, result error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if result != nil {
			owner.unknown = errors.Join(owner.unknown, result)
		}
	}()
	if owner.born {
		return nil, nil, errors.New("AppArmor birth originals were already borrowed")
	}
	if err := owner.usable(); err != nil {
		return nil, nil, err
	}
	owner.born = true
	fd, err := executorAADup(owner.parent)
	if err != nil {
		return nil, nil, err
	}
	parent = os.NewFile(uintptr(fd), "executor-AA-parent-birth")
	fd, err = executorAADup(owner.child)
	if err != nil {
		return parent, nil, err
	}
	child = os.NewFile(uintptr(fd), "executor-AA-child-birth")
	p, pe := executorAAObject(parent, unix.S_IFDIR)
	c, ce := executorAAObject(child, unix.S_IFDIR)
	if pe != nil || ce != nil || p != owner.parentObject || c != owner.childObject {
		return parent, child, errors.Join(errors.New("AppArmor birth duplicates differ"), pe, ce)
	}
	return parent, child, owner.verifyObjects()
}

// Taint permanently records lost lifecycle authority. It never removes policy
// or closes an FD whose remaining runtime users have become unknown.
func (owner *ExecutorAppArmorNamespaceOwner) Taint(err error) {
	if owner == nil || err == nil {
		return
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	owner.unknown = errors.Join(owner.unknown, err)
}

// Verify checks the same namespace objects, own revision and both original
// compiled profiles. Sibling namespace loads do not alter this revision.
func (owner *ExecutorAppArmorNamespaceOwner) Verify() (result error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if result != nil {
			owner.unknown = errors.Join(owner.unknown, result)
		}
	}()
	if err := owner.usable(); err != nil {
		return err
	}
	if !owner.loaded {
		return errors.New("AppArmor namespace has no completed original load")
	}
	actual, err := owner.snapshot(owner.original.Policy, owner.compiled, owner.original.KernelFeaturesSHA256)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(actual, owner.original) {
		return errors.New("AppArmor child policy original changed")
	}
	return nil
}

// Evidence returns a detached diagnostic copy and cannot restore lost FDs.
func (owner *ExecutorAppArmorNamespaceOwner) Evidence() ExecutorAppArmorNamespaceOriginal {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	value := owner.original
	value.Profiles = append([]ExecutorAppArmorLoadedProfile(nil), value.Profiles...)
	return value
}

// CloseBeforeBirth removes only a never-borrowed, never-loaded fresh namespace.
// A possible inherited reference or any prior error permanently refuses removal.
func (owner *ExecutorAppArmorNamespaceOwner) CloseBeforeBirth() (result error) {
	if owner == nil {
		return nil
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	return owner.closeNamespace(false)
}

// usable never allows a partial or previously closed namespace to authorize work.
func (owner *ExecutorAppArmorNamespaceOwner) usable() error {
	if owner.unknown != nil {
		return owner.unknown
	}
	if owner.closeAttempted || owner.parent == nil || owner.namespaces == nil || owner.child == nil {
		return errors.New("AppArmor namespace original unavailable")
	}
	return owner.verifyObjects()
}

// verifyObjects compares held objects with fresh descendants of the retained
// parent. A same-name replacement cannot revive the authority of this owner.
func (owner *ExecutorAppArmorNamespaceOwner) verifyObjects() (result error) {
	p, err := executorAAObject(owner.parent, unix.S_IFDIR)
	if err != nil || p != owner.parentObject {
		return errors.Join(errors.New("AppArmor parent original differs"), err)
	}
	n, err := executorAAObject(owner.namespaces, unix.S_IFDIR)
	if err != nil || n != owner.namespacesObject {
		return errors.Join(errors.New("AppArmor namespace directory original differs"), err)
	}
	current, err := executorAAOpen(owner.parent, "namespaces", unix.O_RDONLY|unix.O_DIRECTORY, unix.S_IFDIR)
	if err != nil {
		return err
	}
	currentObject, readErr := executorAAObject(current, unix.S_IFDIR)
	closeErr := current.Close()
	if readErr != nil || closeErr != nil || currentObject != owner.namespacesObject {
		return errors.Join(errors.New("AppArmor parent namespace directory changed"), readErr, closeErr)
	}
	c, err := executorAAObject(owner.child, unix.S_IFDIR)
	if err != nil || c != owner.childObject {
		return errors.Join(errors.New("AppArmor child original differs"), err)
	}
	fresh, err := executorAAOpen(owner.namespaces, owner.name, unix.O_RDONLY|unix.O_DIRECTORY, unix.S_IFDIR)
	if err != nil {
		return err
	}
	got, readErr := executorAAObject(fresh, unix.S_IFDIR)
	closeErr = fresh.Close()
	if readErr != nil || closeErr != nil || got != owner.childObject {
		return errors.Join(errors.New("AppArmor child path no longer names original"), readErr, closeErr)
	}
	return nil
}

// executorAAFSMissingFirstEvent is private pre-load evidence. It is never
// serialized as a revision read from the kernel or accepted for loaded policy.
const executorAAFSMissingFirstEvent = "fresh-child-no-revision-event"

// emptyRevision brackets an empty policy inventory with two independent opens
// of the original child revision file. Only this never-loaded namespace can
// use the kernel's no-initial-notification result on a fresh descriptor.
func (owner *ExecutorAppArmorNamespaceOwner) emptyRevision() (string, error) {
	if owner.loaded || !owner.creationAttempted {
		return "", errors.New("empty revision requires the originally created, unloaded AppArmor namespace")
	}
	if err := owner.verifyObjects(); err != nil {
		return "", err
	}
	before, err := owner.revision(true)
	if err != nil {
		return "", err
	}
	profiles, err := owner.profileDirectories()
	if err != nil || len(profiles) != 0 {
		return "", errors.Join(errors.New("fresh AppArmor namespace profile inventory unavailable or nonempty"), err)
	}
	after, err := owner.revision(true)
	if err != nil || !bytes.Equal(before, after) {
		return "", errors.Join(errors.New("empty AppArmor child revision changed during inspection"), err)
	}
	return string(before), owner.verifyObjects()
}

// VerifyNewborn checks the unloaded namespace and its original live PID1.
// The actor uses it before handing out the newborn receipt. Finalization and
// subsequent observations continue to require the complete loaded profile set.
func (owner *ExecutorAppArmorNamespaceOwner) VerifyNewborn() (result error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if result != nil {
			owner.unknown = errors.Join(owner.unknown, result)
		}
	}()
	if !owner.born || owner.loaded || owner.initialRevision == "" || owner.runtimeNamespace == nil || owner.runtimePIDFD == nil || owner.runtimeStart == 0 {
		return errors.New("AppArmor newborn lacks its original pre-load binding")
	}
	if err := owner.usable(); err != nil {
		return err
	}
	if err := owner.runtimePIDFDBound(false); err != nil {
		return err
	}
	actual, err := executorAAKernelObject(owner.runtimeNamespace, unix.NSFS_MAGIC, unix.S_IFREG)
	if err != nil || actual != owner.runtimeNamespaceObject {
		return errors.Join(errors.New("AppArmor newborn PID namespace differs"), err)
	}
	baseline, err := owner.emptyRevision()
	if err != nil || baseline != owner.initialRevision {
		return errors.Join(errors.New("AppArmor newborn empty revision differs"), err)
	}
	return owner.runtimePIDFDBound(false)
}

// revision performs one nonblocking read on a fresh, pinned child AAFS file.
// Errors opening, identifying or closing the descriptor invalidate every result.
func (owner *ExecutorAppArmorNamespaceOwner) revision(empty bool) (raw []byte, result error) {
	file, err := executorAAOpen(owner.child, "revision", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, unix.S_IFREG)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, file.Close())
		if result != nil {
			raw = nil
		}
	}()
	err = executorAAControl(file, func(fd int) error {
		var buffer [32]byte
		n, readErr := unix.Read(fd, buffer[:])
		raw, readErr = executorAAFirstRevision(buffer[:], n, readErr, empty)
		return readErr
	})
	return raw, err
}

// executorAAFirstRevision decodes only the read syscall from a newly opened
// descriptor. A no-event result is meaningful only when both the caller's
// immutable namespace and its empty profile inventory are checked independently.
func executorAAFirstRevision(buffer []byte, n int, readErr error, empty bool) ([]byte, error) {
	if empty && readErr == unix.EAGAIN && (n == -1 || n == 0) {
		return []byte(executorAAFSMissingFirstEvent), nil
	}
	if readErr != nil {
		return nil, &os.PathError{Op: "read AppArmor", Path: "revision", Err: readErr}
	}
	if n <= 0 || n >= len(buffer) || buffer[n-1] != '\n' {
		return nil, errors.New("child AppArmor revision is incomplete")
	}
	value, err := strconv.ParseUint(string(buffer[:n-1]), 10, 63)
	if err != nil || string(buffer[:n]) != strconv.FormatUint(value, 10)+"\n" {
		return nil, errors.New("child AppArmor revision is not canonical")
	}
	return append([]byte(nil), buffer[:n]...), nil
}

// profileDirectories inventories only this child's real profiles using a fresh
// directory description; reading a borrowed OFD would consume someone else's offset.
func (owner *ExecutorAppArmorNamespaceOwner) profileDirectories() (result map[string]string, err error) {
	directory, err := executorAAOpen(owner.child, "profiles", unix.O_RDONLY|unix.O_DIRECTORY, unix.S_IFDIR)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, directory.Close())
		if err != nil {
			result = nil
		}
	}()
	names, err := directory.Readdirnames(1025)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > 1024 {
		return nil, errors.New("AppArmor profile inventory exceeds bound")
	}
	result = map[string]string{}
	for _, entry := range names {
		if entry == "." || entry == ".." || strings.ContainsAny(entry, "/\x00") {
			return nil, errors.New("invalid AppArmor directory entry")
		}
		raw, err := executorAARead(owner.child, "profiles/"+entry+"/name", 4096)
		if err != nil {
			return nil, err
		}
		name := strings.TrimSuffix(string(raw), "\n")
		if name == "" || name+"\n" != string(raw) || result[name] != "" {
			return nil, errors.New("ambiguous AppArmor profile name")
		}
		result[name] = "profiles/" + entry
	}
	return result, nil
}

// snapshot brackets complete loaded originals with the child revision, never
// the mutable parent/global revision. Caller retains the exclusive load owner.
func (owner *ExecutorAppArmorNamespaceOwner) snapshot(policy ExecutorAppArmorPolicy, compiled []byte, featuresSHA string) (ExecutorAppArmorNamespaceOriginal, error) {
	var zero ExecutorAppArmorNamespaceOriginal
	if err := owner.verifyObjects(); err != nil {
		return zero, err
	}
	revision, err := owner.revision(false)
	if err != nil {
		return zero, err
	}
	dirs, err := owner.profileDirectories()
	if err != nil {
		return zero, err
	}
	names := []string{policy.ExecutorProfile, policy.CommandProfile}
	sort.Strings(names)
	if len(dirs) != 2 {
		return zero, errors.New("AppArmor namespace has unexpected profile set")
	}
	result := ExecutorAppArmorNamespaceOriginal{Version: 1, Namespace: owner.name, Parent: owner.parentObject, NamespaceDirectory: owner.namespacesObject, Child: owner.childObject, Revision: string(revision), Policy: policy, CompiledSHA256: executorAppArmorHash(compiled), KernelFeaturesSHA256: featuresSHA}
	abi, err := executorAACompiledABI(compiled)
	if err != nil {
		return zero, err
	}
	for _, name := range names {
		dir := dirs[name]
		if dir == "" {
			return zero, errors.New("AppArmor profile original absent")
		}
		file, err := executorAAOpen(owner.child, dir, unix.O_RDONLY|unix.O_DIRECTORY, unix.S_IFDIR)
		if err != nil {
			return zero, err
		}
		obj, readErr := executorAAObject(file, unix.S_IFDIR)
		closeErr := file.Close()
		if readErr != nil || closeErr != nil {
			return zero, errors.Join(readErr, closeErr)
		}
		item := ExecutorAppArmorLoadedProfile{Directory: dir, Object: obj, Name: name}
		for _, field := range []struct {
			name   string
			limit  int64
			target *string
		}{{"mode", 64, &item.Mode}, {"sha256", 128, &item.ProfileSHA256}, {"raw_sha256", 128, &item.RawSHA256}, {"raw_abi", 64, &item.RawABI}} {
			raw, err := executorAARead(owner.child, dir+"/"+field.name, field.limit)
			if err != nil {
				return zero, err
			}
			*field.target = string(raw)
		}
		if item.Mode != "enforce\n" || !executorAAHashLine(item.ProfileSHA256) || item.RawSHA256 != result.CompiledSHA256+"\n" || item.RawABI != abi {
			return zero, errors.New("AppArmor profile mode/hash/ABI differs")
		}
		raw, err := executorAARead(owner.child, dir+"/raw_data", maximumAppArmorInputBytes)
		if err != nil {
			return zero, err
		}
		if !bytes.Equal(raw, compiled) {
			return zero, errors.New("AppArmor profile raw_data differs")
		}
		result.Profiles = append(result.Profiles, item)
	}
	after, err := owner.revision(false)
	if err != nil {
		return zero, err
	}
	again, err := owner.profileDirectories()
	if err != nil {
		return zero, err
	}
	if !bytes.Equal(after, revision) || !reflect.DeepEqual(dirs, again) {
		return zero, errors.New("AppArmor child namespace changed during readback")
	}
	return result, owner.verifyObjects()
}

// executorAANamespaceName restricts the actor-created name to one canonical scope.
func executorAANamespaceName(name string) bool {
	return strings.HasPrefix(name, "mydocker-") && executorAppArmorDigest(strings.TrimPrefix(name, "mydocker-"))
}

// executorAADup preserves the borrowed original with an owned CLOEXEC descriptor.
func executorAADup(file *os.File) (int, error) {
	if file == nil {
		return -1, errors.New("nil AppArmor original")
	}
	fd := -1
	raw, err := file.SyscallConn()
	if err != nil {
		return -1, err
	}
	var duplicateErr error
	err = raw.Control(func(value uintptr) { fd, duplicateErr = unix.FcntlInt(value, unix.F_DUPFD_CLOEXEC, 3) })
	return fd, errors.Join(err, duplicateErr)
}

// executorAAObject rejects ordinary filesystem stand-ins and non-root objects.
func executorAAObject(file *os.File, kind uint32) (ExecutorAppArmorObject, error) {
	var zero ExecutorAppArmorObject
	if file == nil {
		return zero, errors.New("missing AppArmor descriptor")
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if err := executorAAControl(file, func(fd int) error { return errors.Join(unix.Fstat(fd, &st), unix.Fstatfs(fd, &fs)) }); err != nil {
		return zero, err
	}
	if fs.Type != executorAppArmorFSMagic || st.Mode&unix.S_IFMT != kind || st.Uid != 0 || st.Gid != 0 {
		return zero, errors.New("AppArmor object is not original root AAFS type")
	}
	return ExecutorAppArmorObject{Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid}, nil
}

// executorAAOpen resolves fixed relative AAFS paths beneath a held namespace.
// Real raw_data symlinks may resolve within that namespace; escape/magic links
// and a final object on any other filesystem are rejected without fallback.
func executorAAOpen(parent *os.File, path string, flags int, kind uint32) (_ *os.File, result error) {
	if parent == nil || path == "" || strings.HasPrefix(path, "/") {
		return nil, errors.New("invalid relative AppArmor path")
	}
	fd := -1
	err := executorAAControl(parent, func(parentFD int) error {
		var e error
		fd, e = executorAAOpenAt(parentFD, path, flags, unix.Openat2)
		return e
	})
	if err != nil {
		return nil, &os.PathError{Op: "AppArmor openat2", Path: path, Err: err}
	}
	file := os.NewFile(uintptr(fd), "executor-AA-original")
	if _, err := executorAAObject(file, kind); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// executorAAOpenAt retries a transient scoped lookup only for the read-only
// modes used by AAFS observers. The caller holds parentFD throughout, and every
// attempt uses the same resolution rules. Policy writes get a single attempt.
func executorAAOpenAt(parentFD int, path string, flags int, openat2 func(int, string, *unix.OpenHow) (int, error)) (int, error) {
	const readOptions = unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK
	attempts := 1
	if flags&^readOptions == unix.O_RDONLY {
		attempts = 4
	}
	how := unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS}
	for {
		fd, err := openat2(parentFD, path, &how)
		attempts--
		if err != unix.EAGAIN || attempts == 0 {
			return fd, err
		}
	}
}

// executorAARead consumes only bounded regular AAFS data and retains every
// Close failure. Revision streams deliberately use the separate single reader.
func executorAARead(parent *os.File, path string, limit int64) (raw []byte, result error) {
	if path == "revision" {
		return nil, errors.New("revision requires single-read notification observer")
	}
	file, err := executorAAOpen(parent, path, unix.O_RDONLY, unix.S_IFREG)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, file.Close())
		if result != nil {
			raw = nil
		}
	}()
	raw, err = io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || int64(len(raw)) > limit {
		return nil, errors.New("AppArmor data empty or oversized")
	}
	return raw, nil
}

// executorAAHashLine accepts the exact kernel hash format without whitespace aliases.
func executorAAHashLine(raw string) bool {
	return len(raw) == 65 && raw[64] == '\n' && executorAppArmorDigest(raw[:64])
}

// executorAACompiledABI validates the original pinned parser binary header.
func executorAACompiledABI(raw []byte) (string, error) {
	prefix := []byte{4, 8, 0, 'v', 'e', 'r', 's', 'i', 'o', 'n', 0, 2}
	if len(raw) < 16 || !bytes.Equal(raw[:12], prefix) {
		return "", errors.New("invalid AppArmor compiled header")
	}
	value := binary.LittleEndian.Uint32(raw[12:16])
	abi := value & 0x3ff
	if abi < 5 || abi > 9 || value&0x800 != 0 {
		return "", errors.New("unsupported or complain AppArmor ABI")
	}
	return fmt.Sprintf("v%d\n", abi), nil
}

// executorAAControl borrows an owned descriptor without File.Fd changing its
// nonblocking flags. The raw revision read must never enter Go's poller.
func executorAAControl(file *os.File, operation func(int) error) error {
	if file == nil {
		return errors.New("missing AppArmor original")
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var effect error
	err = raw.Control(func(fd uintptr) { effect = operation(int(fd)) })
	return errors.Join(err, effect)
}

// executorAAOriginalEqual compares all original per-namespace evidence without
// weakening the existing whole-blob, profile or revision identity checks.
func executorAAOriginalEqual(left, right ExecutorAppArmorNamespaceOriginal) bool {
	return reflect.DeepEqual(left, right)
}
