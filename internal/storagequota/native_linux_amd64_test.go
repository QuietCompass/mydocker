//go:build linux && amd64 && mydocker_rootful

package storagequota

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/operation"
	"mydocker/internal/strictjson"
)

const nativeQuotaOptIn = "disposable-kvm-project-quota-v1"
const nativeQuotaRoot = "/m5-storage-quota"
const nativeQuotaEvidence = "/opt/m5-storage-quota/evidence/runtime"
const nativeQuotaConfigPath = "/opt/m5-storage-quota/native.json"
const nativeQuotaProbePrefix = "M5_QUOTA_PROBE_RESULT "
const nativeQuotaWriteSize = 64 << 10
const nativeQuotaMaximumFiles = 512

// nativeQuotaConfig binds a one-shot dedicated guest and filesystem. The external
// harness must independently freeze source, build and configuration bytes.
type nativeQuotaConfig struct {
	Version        uint32 `json:"schema_version"`
	VMUUID         string `json:"vm_uuid"`
	BootID         string `json:"boot_id"`
	Candidate      string `json:"declared_candidate_commit"`
	FilesystemUUID string `json:"filesystem_uuid"`
	ManagerID      string `json:"manager_id"`
	UID            uint32 `json:"uid"`
	GID            uint32 `json:"gid"`
}

// readNativeQuotaConfig consumes the original root-owned descriptor without
// changing its offset; children receive this same file through an inherited FD.
func readNativeQuotaConfig(file *os.File) (nativeQuotaConfig, error) {
	var c nativeQuotaConfig
	var st unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		return c, err
	}
	if st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > 16384 {
		return c, errors.New("invalid fixed native quota config file")
	}
	raw := make([]byte, int(st.Size))
	if n, err := file.ReadAt(raw, 0); err != nil || n != len(raw) {
		return c, errors.Join(errors.New("incomplete native quota config"), err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != os.Getenv("MYDOCKER_QUOTA_CONFIG_SHA256") {
		return c, errors.New("native quota config hash differs")
	}
	if err := strictjson.Decode(raw, &c); err != nil {
		return c, err
	}
	if c.Version != 1 || !canonicalBootID(c.VMUUID) || !canonicalBootID(c.BootID) || !canonicalHex(c.Candidate, 20, true) || !canonicalHex(c.FilesystemUUID, 16, true) || !canonicalHex(c.ManagerID, 32, true) || c.UID == 0 || c.GID == 0 || c.UID == ^uint32(0) || c.GID == ^uint32(0) {
		return c, errors.New("native quota config identity is incomplete")
	}
	for path, want := range map[string]string{"/proc/sys/kernel/random/boot_id": c.BootID, "/sys/class/dmi/id/sys_vendor": "QEMU"} {
		raw, err := os.ReadFile(path)
		if err != nil || strings.TrimSpace(string(raw)) != want {
			return c, errors.Join(errors.New("native quota guest identity differs"), err)
		}
	}
	return c, nil
}

// nativeQuotaRecord retains original fixture evidence outside the tested volume,
// with exclusive creation and file/parent synchronization before returning its hash.
func nativeQuotaRecord(t *testing.T, name string, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	file, err := os.OpenFile(filepath.Join(nativeQuotaEvidence, name+".json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, writeErr := file.Write(raw)
	if n != len(raw) {
		writeErr = errors.Join(writeErr, errors.New("short native evidence write"))
	}
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(nativeQuotaEvidence)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(parent.Sync(), parent.Close()); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// nativeQuotaOpenDir retains only a no-follow original directory for the fixture;
// its caller must close it before claiming that quota references were released.
func nativeQuotaOpenDir(t *testing.T, path string) *os.File {
	t.Helper()
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// TestRootfulStorageQuotaAcceptance uses actual public allocator operations and
// a bounded, non-root child to observe EDQUOT for both scopes. It is a component
// gate only: no overlay, Workspace API, hostile execution, reboot or performance claim.
func TestRootfulStorageQuotaAcceptance(t *testing.T) {
	if os.Getenv("MYDOCKER_QUOTA_NATIVE") != nativeQuotaOptIn {
		t.Skip("requires a fresh dedicated ext4 quota KVM and explicit preflight")
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("native quota parent requires guest root")
	}
	configFile, err := os.OpenFile(nativeQuotaConfigPath, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := configFile.Close(); err != nil {
			t.Error(err)
		}
	}()
	config, err := readNativeQuotaConfig(configFile)
	if err != nil {
		t.Fatal(err)
	}
	uuid, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil || strings.ToLower(strings.TrimSpace(string(uuid))) != config.VMUUID {
		t.Fatal("native quota VM UUID differs", err)
	}
	root := nativeQuotaOpenDir(t, nativeQuotaRoot)
	identity, err := readDirectoryIdentity(root)
	filesystem, quotaErr := nativeQuotaProjectOnly(root)
	closeErr := root.Close()
	if err != nil || quotaErr != nil || closeErr != nil || identity.FilesystemUUID != config.FilesystemUUID || validateManagerRoot(identity) != nil {
		t.Fatal("native quota root differs", identity, err, quotaErr, closeErr)
	}
	if err := os.Mkdir(nativeQuotaEvidence, 0700); err != nil {
		t.Fatal("one-shot runtime evidence directory", err)
	}
	nativeQuotaRecord(t, "preflight", struct {
		Config     nativeQuotaConfig
		Identity   directoryIdentity
		Filesystem filesystemQuota
	}{config, identity, filesystem})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	managerConfig := ManagerConfig{ManagerID: config.ManagerID, FirstProjectID: 8192, LastProjectID: 8207}
	manager, err := InitializeManager(ctx, nativeQuotaRoot, managerConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if manager != nil {
			if err := manager.Close(); err != nil {
				t.Error(err)
			}
		}
	}()
	var reservations []Reservation
	for _, scope := range []Scope{WorkspaceData, AttemptUpperWork} {
		policy, err := Resolve(scope, Limits{AllocatedBytes: 16 << 20, Inodes: 128})
		if err != nil {
			t.Fatal(err)
		}
		kind := operation.TargetWorkspace
		attempt := ""
		axis := "inodes"
		if scope == AttemptUpperWork {
			kind = operation.TargetContainer
			attempt = "native-quota-attempt"
			axis = "bytes"
		}
		intent := AllocationIntent{OperationID: operation.OperationID("native-create-" + axis), Target: operation.Target{Kind: kind, ID: "native-quota-" + axis}, Generation: 1, SandboxID: "native-quota-sandbox", AttemptID: attempt, Policy: policy}
		intent.RequestFingerprint, err = operation.CanonicalRequestFingerprint(struct {
			Scope  Scope
			Policy Policy
		}{scope, policy})
		if err != nil {
			t.Fatal(err)
		}
		intent.OwnerToken, err = intent.ownerDigest()
		if err != nil {
			t.Fatal(err)
		}
		nativeQuotaRecord(t, axis+"-create-intent", intent)
		reservation, err := manager.Reserve(ctx, intent)
		if err != nil {
			t.Fatal(err)
		}
		reservations = append(reservations, reservation)
		initial, err := manager.PrepareLimits(ctx, reservation)
		if err != nil || initial.ChargedBytes != 0 || initial.ChargedInodes != 0 {
			t.Fatal("fresh project is not empty", initial, err)
		}
		parentPath := filepath.Join(nativeQuotaRoot, "native-"+axis)
		if err := os.Mkdir(parentPath, 0700); err != nil {
			t.Fatal(err)
		}
		parent := nativeQuotaOpenDir(t, parentPath)
		openFiles := []*os.File{parent}
		// Register ownership immediately so a later mkdir/open failure closes earlier FDs.
		defer func() {
			for _, file := range openFiles {
				if file != nil {
					if err := file.Close(); err != nil {
						t.Error("close retained fixture directory", err)
					}
				}
			}
		}()
		var leaves []*os.File
		for i := 0; i < directoryCount(scope); i++ {
			path := filepath.Join(parentPath, directoryLeafName(scope, i))
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			leaf := nativeQuotaOpenDir(t, path)
			leaves = append(leaves, leaf)
			openFiles = append(openFiles, leaf)
		}
		facts, err := manager.ReadFreshDirectories(ctx, reservation, parent, leaves)
		if err != nil {
			t.Fatal(err)
		}
		binding := facts.directoryBinding()
		binding.SchemaVersion = 1
		binding.ParentOwnerSHA256 = nativeQuotaRecord(t, axis+"-owner", struct {
			Reservation Reservation
			Parent      FreshDirectoryFacts
		}{reservation, facts.Parent})
		binding.FreshJournalSHA256 = nativeQuotaRecord(t, axis+"-fresh", facts)
		authority, err := manager.PrepareDirectories(ctx, reservation, binding, parent, leaves)
		if err != nil {
			t.Fatal(err)
		}
		nativeQuotaRecord(t, axis+"-prepared", authority)
		if err := leaves[0].Chown(int(config.UID), int(config.GID)); err != nil {
			t.Fatal(err)
		}
		if err := leaves[0].Sync(); err != nil {
			t.Fatal(err)
		}
		original, err := captureNativeQuotaTree(manager.root, filepath.Base(parentPath), parent, leaves)
		if err != nil {
			t.Fatal(err)
		}
		baseline, err := manager.InspectDirectories(ctx, authority, parent, leaves)
		if err != nil {
			t.Fatal(err)
		}
		before, err := nativeQuotaProjectOnly(manager.root)
		if err != nil {
			t.Fatal(err)
		}
		nativeQuotaRecord(t, axis+"-before-probe", struct {
			Filesystem filesystemQuota
			Baseline   LimitObservation
			Original   nativeQuotaTree
		}{before, baseline, original})
		executable, err := os.Open("/proc/self/exe")
		if err != nil {
			t.Fatal(err)
		}
		command := exec.CommandContext(ctx, "/proc/self/fd/4", "-test.run=^TestRootfulStorageQuotaProbe$", "-test.v", "-test.count=1")
		command.ExtraFiles = []*os.File{leaves[0], executable, configFile}
		command.Env = []string{"GOMAXPROCS=1", "MYDOCKER_QUOTA_NATIVE=" + nativeQuotaOptIn, "MYDOCKER_QUOTA_PROBE=" + axis, "MYDOCKER_QUOTA_CONFIG_SHA256=" + os.Getenv("MYDOCKER_QUOTA_CONFIG_SHA256")}
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: config.UID, Gid: config.GID, Groups: []uint32{}}}
		output, runErr := command.CombinedOutput()
		closeErr := executable.Close()
		nativeQuotaRecord(t, axis+"-probe", struct {
			Output string
			Error  string
		}{string(output), fmt.Sprint(errors.Join(runErr, closeErr))})
		if runErr != nil || closeErr != nil {
			t.Fatal("non-root EDQUOT probe failed", string(output), runErr, closeErr)
		}
		probe, err := decodeNativeQuotaProbe(output, axis)
		if err != nil || !sameNativeQuotaDirectory(probe.Directory, original.Leaves[0]) {
			t.Fatal("probe result differs from original data descriptor", err)
		}
		after, err := nativeQuotaProjectOnly(manager.root)
		if err != nil || after != before {
			t.Fatal("quota filesystem changed across probe", err)
		}
		observed, err := manager.InspectDirectories(ctx, authority, parent, leaves)
		if err != nil {
			t.Fatal("post-workload quota readback", observed, err)
		}
		if err := validateNativeQuotaAttribution(probe, baseline, observed); err != nil {
			t.Fatal("EDQUOT does not prove the selected project axis", err)
		}
		nativeQuotaRecord(t, axis+"-charged", struct {
			Filesystem filesystemQuota
			Observed   LimitObservation
			Probe      nativeQuotaProbeResult
		}{after, observed, probe})
		if err := manager.Close(); err != nil {
			t.Fatal(err)
		}
		manager = nil
		manager, err = OpenManager(ctx, nativeQuotaRoot, managerConfig)
		if err != nil {
			t.Fatal(err)
		}
		replay, err := manager.Reserve(ctx, intent)
		if err != nil || replay != reservation {
			t.Fatal("reopen changed original reservation", err)
		}
		if _, err := manager.InspectDirectories(ctx, authority, parent, leaves); err != nil {
			t.Fatal("reopen lost labels or limits", err)
		}
		if reopened, err := nativeQuotaProjectOnly(manager.root); err != nil || reopened != before {
			t.Fatal("quota filesystem changed after same-boot reopen", err)
		}
		// The successful Wait reaped the only writer; exact manifests authorize only original inodes.
		if err := removeNativeQuotaPayload(original, manager.root, parent, leaves, probe, func() error { return manager.check(ctx) }); err != nil {
			t.Fatal("remove exact probe payload", err)
		}
		if _, err := manager.InspectDirectories(ctx, authority, parent, leaves); err != nil {
			t.Fatal(err)
		}
		if err := removeNativeQuotaDirectories(original, manager.root, parent, leaves, func() error { return manager.check(ctx) }); err != nil {
			t.Fatal("remove original directories", err)
		}
		for i, file := range openFiles {
			closeErr := file.Close()
			openFiles[i] = nil
			if closeErr != nil {
				t.Fatal(closeErr)
			}
		}
		if err := errors.Join(manager.root.Sync(), manager.check(ctx)); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(parentPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("original parent path is not absent after removal", err)
		}
		var absent unix.Stat_t
		if err := unix.Fstatat(int(manager.root.Fd()), original.ParentName, &absent, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			t.Fatal("original parent name is not absent after removal", err)
		}
		proof := RetirementProof{SchemaVersion: 1, CleanupOperationID: operation.OperationID("native-delete-" + axis), CleanupOperationType: operation.TypeDelete, CleanupTarget: intent.Target, Directories: binding}
		proof.CleanupFingerprint, err = operation.CanonicalRequestFingerprint(reservation)
		if err != nil {
			t.Fatal(err)
		}
		proof.ReferencesReleasedSHA256 = nativeQuotaRecord(t, axis+"-released", struct {
			Reservation                                               Reservation
			DirectChildReaped, AllBorrowedDataFDsClosed, NeverMounted bool
		}{reservation, true, true, true})
		proof.DirectoriesRemovedSHA256 = nativeQuotaRecord(t, axis+"-removed", struct {
			Binding      DirectoryBinding
			ParentAbsent bool
		}{binding, true})
		retired, err := manager.Retire(ctx, reservation, proof)
		if err != nil || retired.Validate() != nil {
			t.Fatal("retirement did not prove zero usage", err)
		}
		nativeQuotaRecord(t, axis+"-retired", retired)
		if again, err := manager.Retire(ctx, reservation, proof); err != nil || again != retired {
			t.Fatal("retirement replay changed", err)
		}
		finalFilesystem, err := nativeQuotaProjectOnly(manager.root)
		if err != nil || finalFilesystem != before {
			t.Fatal("quota filesystem changed after retirement", err)
		}
		nativeQuotaRecord(t, axis+"-final-filesystem", finalFilesystem)
	}
	if reservations[0].ProjectID == reservations[1].ProjectID {
		t.Fatal("retired project ID was recycled")
	}
	allocations, err := manager.List(ctx)
	if err != nil || len(allocations) != 2 {
		t.Fatal("final allocation inventory", err)
	}
	for _, allocation := range allocations {
		if allocation.State != AllocationRetired {
			t.Fatal("allocation not retired")
		}
	}
	nativeQuotaRecord(t, "complete", allocations)
	t.Logf("M5_QUOTA_COMPONENT_COMPLETE %s", config.Candidate)
}

// TestRootfulStorageQuotaProbe is a bounded direct child with no fork, mount or
// quota administration. It accepts only the parent's exact config/data FDs inside
// the matching disposable guest and requires actual EDQUOT, never ENOSPC.
func TestRootfulStorageQuotaProbe(t *testing.T) {
	axis := os.Getenv("MYDOCKER_QUOTA_PROBE")
	if axis == "" {
		t.Skip("internal native quota child")
	}
	if axis != "bytes" && axis != "inodes" {
		t.Fatal("unknown quota probe axis")
	}
	if os.Getenv("MYDOCKER_QUOTA_NATIVE") != nativeQuotaOptIn {
		t.Fatal("quota probe requires its parent's explicit disposable-guest opt-in")
	}
	configFile := os.NewFile(5, "original-config")
	defer configFile.Close()
	config, err := readNativeQuotaConfig(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != int(config.UID) || os.Geteuid() != int(config.UID) || os.Getgid() != int(config.GID) || os.Getegid() != int(config.GID) {
		t.Fatal("probe identity differs")
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"CapInh:", "CapPrm:", "CapEff:", "CapAmb:"} {
		found := false
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, field) {
				found = strings.TrimSpace(strings.TrimPrefix(line, field)) == "0000000000000000"
			}
		}
		if !found {
			t.Fatal("probe retains capabilities", field)
		}
	}
	groups, err := os.Getgroups()
	if err != nil || len(groups) != 0 {
		t.Fatal("probe supplementary groups", groups, err)
	}
	var directory unix.Stat_t
	if err := unix.Fstat(3, &directory); err != nil || directory.Mode != unix.S_IFDIR|0700 || directory.Uid != config.UID {
		t.Fatal("probe data descriptor differs", err)
	}
	probe := nativeQuotaProbeResult{SchemaVersion: 1, Axis: axis, Directory: nativeQuotaFileFact(".", directory)}
	count := 0
	var failure error
	if axis == "inodes" {
		for ; count < 512; count++ {
			fd, err := unix.Openat(3, fmt.Sprintf("probe-%06d", count), unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
			if err != nil {
				failure = err
				break
			}
			var st unix.Stat_t
			statErr := unix.Fstat(fd, &st)
			if err := errors.Join(statErr, unix.Close(fd)); err != nil {
				t.Fatal(err)
			}
			probe.Files = append(probe.Files, nativeQuotaFileFact(fmt.Sprintf("probe-%06d", count), st))
		}
	} else {
		fd, err := unix.Openat(3, "probe-bytes", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err != nil {
			t.Fatal(err)
		}
		file := os.NewFile(uintptr(fd), "probe-bytes")
		buffer := make([]byte, nativeQuotaWriteSize)
		for i := range buffer {
			buffer[i] = 0x5a
		}
		for ; count < 512; count++ {
			n, err := file.Write(buffer)
			probe.WrittenBytes += uint64(n)
			if err == nil && n != len(buffer) {
				err = errors.New("short write without quota error")
			}
			if err == nil {
				err = file.Sync()
			}
			if err != nil {
				failure = err
				break
			}
		}
		var st unix.Stat_t
		statErr := unix.Fstat(int(file.Fd()), &st)
		if err := errors.Join(statErr, file.Close()); err != nil {
			t.Fatal(err)
		}
		probe.Files = append(probe.Files, nativeQuotaFileFact("probe-bytes", st))
	}
	if count == 0 || !errors.Is(failure, unix.EDQUOT) {
		t.Fatalf("expected actual %s EDQUOT after successful allocations: count=%d error=%v", axis, count, failure)
	}
	probe.SuccessfulOperations, probe.Errno = uint32(count), int(unix.EDQUOT)
	raw, err := json.Marshal(probe)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("%s%s\n", nativeQuotaProbePrefix, raw)
}

// nativeQuotaNode records an actual child-created inode or an original directory.
// Directory size/link count may change through owned effects; file facts are exact.
type nativeQuotaNode struct {
	Name   string `json:"name"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Links  uint64 `json:"links"`
	Size   int64  `json:"size"`
	Blocks int64  `json:"blocks"`
}

// nativeQuotaProbeResult is the bounded child evidence, independent of Go test
// PASS text. Every returned payload entry must later match a held original inode.
type nativeQuotaProbeResult struct {
	SchemaVersion        uint32            `json:"schema_version"`
	Axis                 string            `json:"axis"`
	Directory            nativeQuotaNode   `json:"directory"`
	SuccessfulOperations uint32            `json:"successful_operations"`
	WrittenBytes         uint64            `json:"written_bytes"`
	Errno                int               `json:"errno"`
	Files                []nativeQuotaNode `json:"files"`
}

// nativeQuotaTree retains birth directory identities before the probe runs.
// All deletion addresses are relative to these held directory descriptors.
type nativeQuotaTree struct {
	Root       nativeQuotaNode
	ParentName string
	Parent     nativeQuotaNode
	Leaves     []nativeQuotaNode
}

// nativeQuotaFileFact copies kernel facts, never reconstructing an inode from a name.
func nativeQuotaFileFact(name string, st unix.Stat_t) nativeQuotaNode {
	return nativeQuotaNode{Name: name, Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid, Links: uint64(st.Nlink), Size: st.Size, Blocks: st.Blocks}
}

// sameNativeQuotaDirectory preserves identity and permissions while permitting
// owned file/directory additions and removals to change directory size/link count.
func sameNativeQuotaDirectory(a, b nativeQuotaNode) bool {
	return a.Name == b.Name && a.Device == b.Device && a.Inode == b.Inode && a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID && a.Mode&unix.S_IFMT == unix.S_IFDIR
}

// decodeNativeQuotaProbe requires exactly one bounded JSON result with an exact
// axis and complete inode fields; test status/log substrings never authorize cleanup.
func decodeNativeQuotaProbe(output []byte, axis string) (nativeQuotaProbeResult, error) {
	var result nativeQuotaProbeResult
	if len(output) > 256<<10 {
		return result, errors.New("probe output exceeds bound")
	}
	var raw []byte
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasPrefix(line, nativeQuotaProbePrefix) {
			if raw != nil {
				return result, errors.New("duplicate probe result")
			}
			raw = []byte(strings.TrimPrefix(line, nativeQuotaProbePrefix))
		}
	}
	if len(raw) == 0 {
		return result, errors.New("missing probe result")
	}
	if err := strictjson.Decode(raw, &result); err != nil {
		return nativeQuotaProbeResult{}, err
	}
	if err := requireNativeQuotaJSONFields(raw); err != nil {
		return nativeQuotaProbeResult{}, err
	}
	if err := validateNativeQuotaProbe(result, axis); err != nil {
		return nativeQuotaProbeResult{}, err
	}
	return result, nil
}

// requireNativeQuotaJSONFields rejects null/missing zero fields as well as
// incomplete directory/file nodes; strictjson independently rejects aliases/duplicates.
func requireNativeQuotaJSONFields(raw []byte) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return err
	}
	for _, name := range []string{"schema_version", "axis", "directory", "successful_operations", "written_bytes", "errno", "files"} {
		if len(object[name]) == 0 || strings.TrimSpace(string(object[name])) == "null" {
			return errors.New("incomplete probe result field")
		}
	}
	var files []json.RawMessage
	if err := json.Unmarshal(object["files"], &files); err != nil {
		return err
	}
	for _, encoded := range append(files, object["directory"]) {
		var node map[string]json.RawMessage
		if err := json.Unmarshal(encoded, &node); err != nil {
			return err
		}
		for _, name := range []string{"name", "device", "inode", "mode", "uid", "gid", "links", "size", "blocks"} {
			if len(node[name]) == 0 || strings.TrimSpace(string(node[name])) == "null" {
				return errors.New("incomplete probe inode field")
			}
		}
	}
	return nil
}

// validateNativeQuotaProbe fixes each axis's names and counts before any payload
// is opened; same-prefix and duplicate/foreign inode entries are rejected.
func validateNativeQuotaProbe(result nativeQuotaProbeResult, axis string) error {
	if result.SchemaVersion != 1 || result.Axis != axis || axis != "inodes" && axis != "bytes" || result.Errno != int(unix.EDQUOT) || result.SuccessfulOperations == 0 || result.SuccessfulOperations >= nativeQuotaMaximumFiles || result.Directory.Name != "." || result.Directory.Mode != unix.S_IFDIR|0700 || result.Directory.Device == 0 || result.Directory.Inode == 0 || len(result.Files) == 0 || len(result.Files) > nativeQuotaMaximumFiles {
		return errors.New("invalid quota probe result")
	}
	if axis == "inodes" && (len(result.Files) != int(result.SuccessfulOperations) || result.WrittenBytes != 0) || axis == "bytes" && (len(result.Files) != 1 || result.WrittenBytes == 0 || result.WrittenBytes > uint64(nativeQuotaMaximumFiles*nativeQuotaWriteSize)) {
		return errors.New("probe count differs from axis")
	}
	seen := make(map[uint64]bool)
	for i, file := range result.Files {
		name := "probe-bytes"
		if axis == "inodes" {
			name = fmt.Sprintf("probe-%06d", i)
		}
		if file.Name != name || file.Device != result.Directory.Device || file.Inode == 0 || file.Inode == result.Directory.Inode || seen[file.Inode] || file.Mode != unix.S_IFREG|0600 || file.UID != result.Directory.UID || file.GID != result.Directory.GID || file.Links != 1 || file.Size < 0 || file.Blocks < 0 {
			return errors.New("probe payload is not its exact created inode")
		}
		if axis == "inodes" && (file.Size != 0 || file.Blocks != 0) || axis == "bytes" && (uint64(file.Size) != result.WrittenBytes || file.Blocks == 0) {
			return errors.New("probe payload size differs from axis")
		}
		seen[file.Inode] = true
	}
	return nil
}

// nativeQuotaProjectOnly independently requires project-only accounting and
// enforcement on this dedicated 4 KiB ext4 fixture. Production allows other quota
// types, so its general capability check cannot establish EDQUOT attribution.
func nativeQuotaProjectOnly(root *os.File) (filesystemQuota, error) {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(root.Fd()), &fs); err != nil {
		return filesystemQuota{}, err
	}
	state, err := nativeQuotaABI().readFilesystem(int(root.Fd()))
	if err != nil {
		return filesystemQuota{}, err
	}
	if err := validateNativeQuotaFixtureState(state, fs); err != nil {
		return filesystemQuota{}, err
	}
	return state, nil
}

// validateNativeQuotaFixtureState is the pure acceptance gate for independent
// space/inode margin and exclusive project quota; native readbacks supply both inputs.
func validateNativeQuotaFixtureState(state filesystemQuota, fs unix.Statfs_t) error {
	if fs.Type != unix.EXT4_SUPER_MAGIC || fs.Bsize != 4096 || fs.Bavail < 16384 || fs.Ffree < 2048 {
		return errors.New("native quota fixture lacks its independent free-space/inode margin")
	}
	if state.Flags != quotaProjectBoth {
		return errors.New("native EDQUOT fixture requires only project accounting/enforcement")
	}
	return nil
}

// validateNativeQuotaAttribution compares actual project usage with the observed
// child allocation set, requiring exhaustion of the requested axis and remaining
// headroom on the other axis. Bytes allow one final 64 KiB write plus an ext4 block.
func validateNativeQuotaAttribution(probe nativeQuotaProbeResult, baseline, observed LimitObservation) error {
	if err := validateNativeQuotaProbe(probe, probe.Axis); err != nil {
		return err
	}
	if baseline.Reservation != observed.Reservation || observed.Reservation.Validate() != nil {
		return errors.New("quota observation changed reservation")
	}
	policy := observed.Reservation.Intent.Policy
	if baseline.ChargedInodes != uint64(directoryCount(policy.Scope)) || observed.ChargedInodes != baseline.ChargedInodes+uint64(len(probe.Files)) || observed.ChargedBytes < baseline.ChargedBytes || observed.ChargedBytes > uint64(policy.AllocatedBytes) {
		return errors.New("project charges differ from original directories and created files")
	}
	if probe.Axis == "inodes" {
		if observed.ChargedInodes != uint64(policy.Inodes) || observed.ChargedBytes >= uint64(policy.AllocatedBytes) {
			return errors.New("inode probe did not exhaust inodes with byte headroom")
		}
	} else {
		if observed.ChargedInodes >= uint64(policy.Inodes) || observed.ChargedBytes <= baseline.ChargedBytes || uint64(policy.AllocatedBytes)-observed.ChargedBytes > nativeQuotaWriteSize+4096 || probe.WrittenBytes < uint64(probe.SuccessfulOperations)*nativeQuotaWriteSize || probe.WrittenBytes > uint64(probe.SuccessfulOperations+1)*nativeQuotaWriteSize || uint64(probe.Files[0].Blocks)*512 > observed.ChargedBytes {
			return errors.New("byte probe did not exhaust bytes with inode headroom")
		}
	}
	return nil
}

// captureNativeQuotaTree samples held originals once, then compares all named
// parent/leaf nodes before the child may mutate its one private payload directory.
func captureNativeQuotaTree(root *os.File, name string, parent *os.File, leaves []*os.File) (nativeQuotaTree, error) {
	var tree nativeQuotaTree
	if name == "." || filepath.Base(name) != name || name == "" {
		return tree, errors.New("invalid original parent name")
	}
	tree.ParentName = name
	files := append([]*os.File{root, parent}, leaves...)
	for i, file := range files {
		var st unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &st); err != nil {
			return nativeQuotaTree{}, err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return nativeQuotaTree{}, errors.New("original is not a directory")
		}
		fact := nativeQuotaFileFact(".", st)
		switch i {
		case 0:
			tree.Root = fact
		case 1:
			tree.Parent = fact
		default:
			tree.Leaves = append(tree.Leaves, fact)
		}
	}
	if err := verifyNativeQuotaTree(tree, root, parent, leaves); err != nil {
		return nativeQuotaTree{}, err
	}
	return tree, nil
}

// verifyNativeQuotaDirectory checks both retained and relative named identities;
// an equal pathname, mode or UID never substitutes for the original inode.
func verifyNativeQuotaDirectory(file *os.File, original nativeQuotaNode, parent *os.File, name string) error {
	var held, named unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Fstatat(int(parent.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameNativeQuotaDirectory(nativeQuotaFileFact(".", held), original) || !sameNativeQuotaDirectory(nativeQuotaFileFact(".", named), original) {
		return errors.New("original held/named quota directory changed")
	}
	return nil
}

// verifyNativeQuotaTree checks exactly the still-retained leaf prefix; callers
// remove in reverse order and never replace a missing node with a newly opened one.
func verifyNativeQuotaTree(tree nativeQuotaTree, root, parent *os.File, leaves []*os.File) error {
	if len(leaves) > len(tree.Leaves) {
		return errors.New("unexpected quota directory prefix")
	}
	if err := verifyNativeQuotaDirectory(root, tree.Root, root, "."); err != nil {
		return err
	}
	if err := verifyNativeQuotaDirectory(parent, tree.Parent, root, tree.ParentName); err != nil {
		return err
	}
	for i, leaf := range leaves {
		if err := verifyNativeQuotaDirectory(leaf, tree.Leaves[i], parent, filepath.Base(leaf.Name())); err != nil {
			return err
		}
	}
	return nil
}

// nativeQuotaNames reads a bounded independent directory stream and reports
// close failures; it never follows the caller's pathname or shares its offset.
func nativeQuotaNames(directory *os.File) (names []string, resultErr error) {
	fd, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "native-quota-enumeration")
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	names, err = file.Readdirnames(nativeQuotaMaximumFiles + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > nativeQuotaMaximumFiles {
		return nil, errors.New("quota payload exceeds fixed count")
	}
	sort.Strings(names)
	return names, nil
}

// verifyNativeQuotaNames rejects every unexpected name before unlink, including
// a foreign same-UID regular file with the previously accepted probe- prefix.
func verifyNativeQuotaNames(directory *os.File, expected []nativeQuotaNode) error {
	names, err := nativeQuotaNames(directory)
	if err != nil {
		return err
	}
	want := make([]string, len(expected))
	for i, node := range expected {
		want[i] = node.Name
	}
	sort.Strings(want)
	if len(names) != len(want) {
		return errors.New("quota payload name set changed")
	}
	for i := range names {
		if names[i] != want[i] {
			return errors.New("quota payload includes a foreign name")
		}
	}
	return nil
}

// verifyNativeQuotaPayload requires exact child-reported facts through both held
// and named descriptors immediately before each relative unlink.
func verifyNativeQuotaPayload(directory, file *os.File, original nativeQuotaNode) error {
	var held, named unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Fstatat(int(directory.Fd()), original.Name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if nativeQuotaFileFact(original.Name, held) != original || nativeQuotaFileFact(original.Name, named) != original {
		return errors.New("quota payload original inode or attributes changed")
	}
	return nil
}

// removeNativeQuotaPayload holds the complete validated file set before its first
// unlink, rechecks remaining names and originals per effect, and closes every own
// FD even on failure. The caller must have reaped its only writer beforehand.
func removeNativeQuotaPayload(tree nativeQuotaTree, root, parent *os.File, leaves []*os.File, probe nativeQuotaProbeResult, verify func() error) (resultErr error) {
	if len(leaves) == 0 || len(leaves) != len(tree.Leaves) || verify == nil {
		return errors.New("missing payload cleanup originals")
	}
	if err := validateNativeQuotaProbe(probe, probe.Axis); err != nil {
		return err
	}
	if !sameNativeQuotaDirectory(probe.Directory, tree.Leaves[0]) {
		return errors.New("probe directory differs from original")
	}
	if err := errors.Join(verify(), verifyNativeQuotaTree(tree, root, parent, leaves), verifyNativeQuotaNames(leaves[0], probe.Files)); err != nil {
		return err
	}
	for _, leaf := range leaves[1:] {
		if err := verifyNativeQuotaNames(leaf, nil); err != nil {
			return err
		}
	}
	var held []*os.File
	defer func() {
		for _, file := range held {
			if file != nil {
				resultErr = errors.Join(resultErr, file.Close())
			}
		}
	}()
	for _, original := range probe.Files {
		fd, err := unix.Openat(int(leaves[0].Fd()), original.Name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		file := os.NewFile(uintptr(fd), original.Name)
		held = append(held, file)
		if err := verifyNativeQuotaPayload(leaves[0], file, original); err != nil {
			return err
		}
	}
	for i, original := range probe.Files {
		if err := errors.Join(verify(), verifyNativeQuotaTree(tree, root, parent, leaves), verifyNativeQuotaNames(leaves[0], probe.Files[i:]), verifyNativeQuotaPayload(leaves[0], held[i], original)); err != nil {
			return err
		}
		if err := unix.Unlinkat(int(leaves[0].Fd()), original.Name, 0); err != nil {
			return err
		}
		closeErr := held[i].Close()
		held[i] = nil
		if closeErr != nil {
			return closeErr
		}
	}
	return errors.Join(leaves[0].Sync(), verify(), verifyNativeQuotaTree(tree, root, parent, leaves), verifyNativeQuotaNames(leaves[0], nil))
}

// removeNativeQuotaDirectories requires exact empty original directories and uses
// only parent-relative rmdir. It leaves borrowed FDs open for the caller's checked
// Close, and proves each removed name absent before advancing the reverse prefix.
func removeNativeQuotaDirectories(tree nativeQuotaTree, root, parent *os.File, leaves []*os.File, verify func() error) error {
	if verify == nil || len(leaves) != len(tree.Leaves) {
		return errors.New("missing directory cleanup originals")
	}
	if err := errors.Join(verify(), verifyNativeQuotaTree(tree, root, parent, leaves)); err != nil {
		return err
	}
	for _, leaf := range leaves {
		if err := verifyNativeQuotaNames(leaf, nil); err != nil {
			return err
		}
	}
	for i := len(leaves) - 1; i >= 0; i-- {
		if err := errors.Join(verify(), verifyNativeQuotaTree(tree, root, parent, leaves[:i+1]), verifyNativeQuotaNames(leaves[i], nil)); err != nil {
			return err
		}
		name := filepath.Base(leaves[i].Name())
		if err := unix.Unlinkat(int(parent.Fd()), name, unix.AT_REMOVEDIR); err != nil {
			return err
		}
		var absent unix.Stat_t
		if err := unix.Fstatat(int(parent.Fd()), name, &absent, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return errors.Join(errors.New("removed quota leaf is not absent"), err)
		}
	}
	if err := errors.Join(parent.Sync(), verify(), verifyNativeQuotaTree(tree, root, parent, nil), verifyNativeQuotaNames(parent, nil)); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(root.Fd()), tree.ParentName, unix.AT_REMOVEDIR); err != nil {
		return err
	}
	var absent unix.Stat_t
	if err := unix.Fstatat(int(root.Fd()), tree.ParentName, &absent, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errors.Join(errors.New("removed quota parent is not absent"), err)
	}
	return errors.Join(root.Sync(), verify())
}
