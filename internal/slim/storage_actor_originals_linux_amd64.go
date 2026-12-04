//go:build linux && amd64

package slim

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
)

// readStorageActorFile compares two held-FD kernel observations. It does not
// reopen a path or infer identity from a serialized device/inode pair.
func readStorageActorFile(file *os.File) (storageActorFileOriginal, error) {
	if file == nil {
		return storageActorFileOriginal{}, errors.New("missing storage actor original file")
	}
	var first, last unix.Stat_t
	var fs, fsAfter unix.Statfs_t
	if err := unix.Fstat(int(file.Fd()), &first); err != nil {
		return storageActorFileOriginal{}, err
	}
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil {
		return storageActorFileOriginal{}, err
	}
	if err := unix.Fstat(int(file.Fd()), &last); err != nil {
		return storageActorFileOriginal{}, err
	}
	if err := unix.Fstatfs(int(file.Fd()), &fsAfter); err != nil {
		return storageActorFileOriginal{}, err
	}
	before := storageActorFileOriginal{Device: uint64(first.Dev), Inode: first.Ino, Mode: first.Mode, UID: first.Uid, GID: first.Gid, Size: first.Size, Magic: fs.Type}
	after := storageActorFileOriginal{Device: uint64(last.Dev), Inode: last.Ino, Mode: last.Mode, UID: last.Uid, GID: last.Gid, Size: last.Size, Magic: fsAfter.Type}
	if before != after {
		return storageActorFileOriginal{}, errors.New("storage actor original changed during observation")
	}
	return before, nil
}

// storageActorNamespaceIDs reads actual same-thread namespace inodes and nsfs
// types, consuming every temporary FD before returning an observation.
func storageActorNamespaceIDs() (map[string]uint64, error) {
	out := map[string]uint64{}
	for _, kind := range []string{"mnt", "pid", "uts", "ipc", "net", "user", "cgroup"} {
		file, err := os.Open("/proc/thread-self/ns/" + kind)
		if err != nil {
			return nil, err
		}
		original, readErr := readStorageActorFile(file)
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || original.Magic != int64(isolation.NamespaceFSMagic) || original.Inode == 0 {
			return nil, errors.Join(errors.New("storage actor namespace original invalid"), readErr, closeErr)
		}
		out[kind] = original.Inode
	}
	return out, nil
}

// verifyStorageActorInherited binds request receipts to original Sandbox FDs,
// exact AA directories, static shim bytes and the same live Attempt cgroup.
// It performs no clone, setns, mount, quota write or artifact publication.
func verifyStorageActorInherited(input storageActorBirthInput, originals storageActorInherited) error {
	if err := input.validate(); err != nil {
		return err
	}
	if err := input.verifyApplicationSpoolFD(originals.ApplicationSpool, readQuotaPinIdentity); err != nil {
		return err
	}
	boot, err := readQuotaPinBounded("/proc/sys/kernel/random/boot_id", 128)
	if err != nil || strings.TrimSpace(string(boot)) != input.BootID {
		return errors.Join(errors.New("storage actor original boot differs"), err)
	}
	namespaces, err := storageActorNamespaceIDs()
	if err != nil || !reflect.DeepEqual(namespaces, input.ParentNamespaces) {
		return errors.Join(errors.New("storage actor parent namespace changed"), err)
	}
	for i, kind := range []int{unix.CLONE_NEWUTS, unix.CLONE_NEWIPC, unix.CLONE_NEWNET} {
		original, err := readStorageActorFile(originals.Sandbox[i])
		if err != nil {
			return err
		}
		actualKind, err := unix.IoctlRetInt(int(originals.Sandbox[i].Fd()), unix.NS_GET_NSTYPE)
		if err != nil || actualKind != kind || original.Magic != int64(isolation.NamespaceFSMagic) || original.Inode != input.Namespaces[i].Inode {
			return errors.Join(errors.New("storage actor inherited Sandbox namespace differs"), err)
		}
		receipt := []ownership.Receipt{input.Request.SandboxNamespaces.UTS, input.Request.SandboxNamespaces.IPC, input.Request.SandboxNamespaces.Network}[i]
		if err := validateSlimReceipt(receipt); err != nil {
			return err
		}
	}
	for _, pair := range []struct {
		file     *os.File
		expected storageActorFileOriginal
	}{{originals.AAParent, input.AAParent}, {originals.AAChild, input.AAChild}, {originals.StaticShim, input.StaticShim}} {
		observed, err := readStorageActorFile(pair.file)
		if err != nil || observed != pair.expected {
			return errors.Join(errors.New("storage actor inherited file original differs"), err)
		}
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(originals.StaticShim, 0, input.StaticShim.Size))
	if err != nil || n != input.StaticShim.Size || hex.EncodeToString(hash.Sum(nil)) != input.StaticShimSHA256 {
		return errors.Join(errors.New("storage actor static shim bytes differ"), err)
	}
	if err := validateStorageActorStaticShim(originals.StaticShim); err != nil {
		return err
	}
	observed, err := readStorageActorFile(originals.StaticShim)
	if err != nil || observed != input.StaticShim {
		return errors.Join(errors.New("storage actor shim original changed after hashing"), err)
	}
	group, err := readQuotaPinIdentity(originals.Cgroup)
	if err != nil || group != input.Cgroup {
		return errors.Join(errors.New("storage actor original cgroup differs"), err)
	}
	return nil
}

// validateStorageActorStaticShim rejects an interpreter before the original FD
// is used for namespace reexec. elf.NewFile borrows ReaderAt and owns no FD;
// the actor retains that same executable through all births and finalizations.
func validateStorageActorStaticShim(original io.ReaderAt) error {
	executable, err := elf.NewFile(original)
	if err != nil {
		return err
	}
	if executable.Class != elf.ELFCLASS64 || executable.Machine != elf.EM_X86_64 || executable.Data != elf.ELFDATA2LSB || executable.Type != elf.ET_EXEC && executable.Type != elf.ET_DYN {
		return errors.New("storage actor shim is not a native amd64 ELF executable")
	}
	for _, program := range executable.Progs {
		if program.Type == elf.PT_INTERP {
			return errors.New("storage actor shim must be statically linked")
		}
	}
	return nil
}

// storageActorNewbornObservation is the trusted PID1's actual pre-Snapshot ACK.
// The parent also checks its retained proc/pidfd originals before any pin effect;
// this pipe record alone does not prove a live namespace or close references.
type storageActorNewbornObservation struct {
	CgroupOriginal   *quotaPinIdentity           `json:"cgroup_original,omitempty"`
	ProjectionMounts *[2]uint64                  `json:"projection_mounts,omitempty"`
	SchemaVersion    uint32                      `json:"schema_version"`
	BootID           string                      `json:"boot_id"`
	PID              int                         `json:"pid"`
	Namespaces       map[string]uint64           `json:"namespaces"`
	Root             isolation.MountRootIdentity `json:"root"`
	MountInfo        string                      `json:"mountinfo"`
	Scratch          storageActorScratch         `json:"scratch"`
	Proc             storageActorProc            `json:"proc"`
	AAParent         storageActorFileOriginal    `json:"apparmor_parent"`
	AAChild          storageActorFileOriginal    `json:"apparmor_child"`
	StaticShim       storageActorFileOriginal    `json:"static_shim"`
	ApplicationSpool *quotaPinIdentity           `json:"application_spool,omitempty"`
}

// validateStorageActorNewbornFrame joins the fresh target namespaces and full
// private inventory to the original outer child, without equating the outer
// caller's PID namespace to the namespace in which the actual child is PID1.
func validateStorageActorNewbornFrame(frame storageActorFrame, input storageActorBirthInput, child isolation.CommandAnchorIdentity) error {
	if frame.Action != "newborn" || frame.SchemaVersion != 1 || frame.Sequence != 0 || frame.Failure != "" || child.SchemaVersion != 1 || child.BootID != input.BootID || child.PIDNamespace != input.ParentNamespaces["pid"] || child.PID <= 1 || child.PGID != child.PID || child.SID != child.PID || child.ExecutableDev != input.StaticShim.Device || child.ExecutableIno != input.StaticShim.Inode {
		return errors.New("storage actor newborn outer identity differs")
	}
	_, digest, err := encodeStorageActorBirth(input)
	if err != nil || frame.Binding != digest {
		return errors.Join(errors.New("storage actor newborn binding differs"), err)
	}
	var observed storageActorNewbornObservation
	if err := strictjson.Decode(frame.Payload, &observed); err != nil {
		return err
	}
	raw, err := json.Marshal(observed)
	if err != nil || !bytes.Equal(raw, frame.Payload) {
		return errors.Join(errors.New("storage actor newborn observation noncanonical"), err)
	}
	if err := input.verifyApplicationSpoolAck(observed); err != nil {
		return err
	}
	if observed.BootID != input.BootID || observed.PID != 1 || len(observed.Namespaces) != 7 || observed.AAParent != input.AAParent || observed.AAChild != input.AAChild || observed.StaticShim != input.StaticShim {
		return errors.New("storage actor newborn actual originals differ")
	}
	for kind, before := range input.ParentNamespaces {
		actual := observed.Namespaces[kind]
		if actual == 0 {
			return errors.New("storage actor newborn namespace missing")
		}
		switch kind {
		case "mnt", "pid":
			if actual == before {
				return errors.New("storage actor newborn did not create Attempt namespace")
			}
		case "user", "cgroup":
			if actual != before {
				return errors.New("storage actor newborn changed unsupported namespace")
			}
		case "uts", "ipc", "net":
			index := map[string]int{"uts": 0, "ipc": 1, "net": 2}[kind]
			if actual != input.Namespaces[index].Inode {
				return errors.New("storage actor newborn did not join original Sandbox")
			}
		default:
			return errors.New("storage actor newborn namespace inventory foreign")
		}
	}
	rows, err := parseQuotaPinMounts([]byte(observed.MountInfo))
	if err != nil {
		return err
	}
	roots := 0
	for _, row := range rows {
		if len(row.Optional) != 0 {
			return errors.New("storage actor newborn mount propagation is not private")
		}
		if row.Target == "/" {
			roots++
			if row.ID != observed.Root.MountID || row.Device != observed.Root.Device {
				return errors.New("storage actor newborn root differs from mountinfo")
			}
		}
	}
	if roots != 1 || observed.Root.Device == 0 || observed.Root.Inode == 0 || observed.Root.MountID == 0 {
		return errors.New("storage actor newborn root identity incomplete")
	}
	if observed.Proc.Namespace != observed.Namespaces["mnt"] || observed.Proc.MountInfo != observed.Scratch.BeforeMountInfo {
		return errors.New("storage actor proc and scratch origins differ")
	}
	if err := validateStorageActorProc(observed.Proc); err != nil {
		return err
	}
	if observed.Scratch.MountInfo != observed.MountInfo {
		return errors.New("storage actor scratch is not the original newborn inventory")
	}
	if err := validateStorageActorScratch(observed.Scratch); err != nil {
		return err
	}
	return nil
}

// storageActorFDPath is used only by the pre-pivot trusted bootstrap for its
// fixed inherited originals; API requests cannot select or reopen these paths.
func storageActorFDPath(fd int) string { return fmt.Sprintf("/proc/self/fd/%s", strconv.Itoa(fd)) }
