//go:build linux && amd64 && mydocker_rootful

package workspace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

const workspaceRootfulScope = "M5-workspace-ext4-source-backend-v1"
const workspaceRootfulPayload = "workspace non-root durable bytes\x00\xff\nsecond line\n"

// workspaceRootfulRun retains independently hashed raw evidence and never
// removes its run root, including when a correctness assertion fails.
type workspaceRootfulRun struct {
	environment workspaceRootfulEnvironment
	files       map[string]string
}

// workspaceRootfulRawIdentity retains kernel output before projecting the
// persisted UUID/inode/generation contract; no supplied digest stands in for ioctl.
type workspaceRootfulRawIdentity struct {
	Stat           unix.Stat_t       `json:"fstat"`
	Statx          unix.Statx_t      `json:"statx"`
	Statfs         unix.Statfs_t     `json:"fstatfs"`
	UUIDHeaderHex  string            `json:"uuid_header_hex"`
	UUIDPayloadHex string            `json:"uuid_payload_hex"`
	GenerationHex  string            `json:"inode_generation_hex"`
	Projection     directoryIdentity `json:"projection"`
}

// workspaceRootfulFixture composes the real source backend with durable
// Workspace intent; its parent Sandbox is explicitly a metadata-only fixture.
type workspaceRootfulFixture struct {
	run                            *workspaceRootfulRun
	name, path, storage, statePath string
	backend                        *FileStore
	metadata                       *state.FileStore
	coordinator                    *lifecycle.Coordinator
	request                        Request
	create                         lifecycle.WorkspaceCreateRequest
	created                        lifecycle.WorkspaceResult
	source                         ownership.WorkspaceSourceAuthority
}

// TestRootfulM5WorkspaceSourceAcceptance runs only after the exact disposable
// KVM and fresh ext4 paths pass read-only preflight. It proves source backend
// correctness, not public API, Sandbox kernel resources, attachment, pin or reboot.
func TestRootfulM5WorkspaceSourceAcceptance(t *testing.T) {
	environment, raw := preflightWorkspaceRootful(t)
	if err := os.Mkdir(environment.RunRoot, 0700); err != nil {
		t.Fatal(err)
	}
	run := &workspaceRootfulRun{environment: environment, files: make(map[string]string)}
	t.Logf("M5 workspace source evidence root (retained): %s", environment.RunRoot)
	run.json(t, "environment.json", environment)
	for name, payload := range raw {
		run.write(t, name, payload)
	}
	scenarios := []struct {
		name string
		run  func(*testing.T, *workspaceRootfulRun)
	}{
		{"identity_nonroot_content_reopen", runWorkspaceRootfulContent},
		{"foreign_rename_symlink_rejected", runWorkspaceRootfulForeign},
		{"delete_authority_reopen_replay", runWorkspaceRootfulDeletion},
	}
	passed := make([]string, 0, len(scenarios))
	for _, scenario := range scenarios {
		if !t.Run(scenario.name, func(t *testing.T) { scenario.run(t, run) }) {
			return
		}
		passed = append(passed, scenario.name)
	}
	run.json(t, "summary.json", struct {
		SchemaVersion int                         `json:"schema_version"`
		Scope         string                      `json:"scope"`
		Passed        []string                    `json:"passed_scenarios"`
		Excluded      []string                    `json:"excluded"`
		Environment   workspaceRootfulEnvironment `json:"environment"`
	}{1, workspaceRootfulScope, passed, []string{"public-api", "sandbox-kernel-resources", "attachment", "namespace-pin", "mount", "reboot", "hostile-disk-bounds", "performance"}, environment})
	names := make([]string, 0, len(run.files))
	for name := range run.files {
		names = append(names, name)
	}
	sort.Strings(names)
	var manifest strings.Builder
	for _, name := range names {
		fmt.Fprintf(&manifest, "%s  %s\n", run.files[name], name)
	}
	run.write(t, "evidence-files.sha256", []byte(manifest.String()))
}

// preflightWorkspaceRootful performs every privileged safety check read-only:
// exact opt-ins, QEMU DMI UUID, private marker root, absent run path, real ext4
// identity and PreflightSystem. No chown, mkdir, flock or child runs before return.
func preflightWorkspaceRootful(t *testing.T) (workspaceRootfulEnvironment, map[string][]byte) {
	t.Helper()
	environment, enabled, err := loadWorkspaceRootfulEnvironment(os.LookupEnv)
	if err != nil {
		t.Fatalf("workspace safety gate before mutation: %v", err)
	}
	if !enabled {
		t.Skip("workspace ext4 suite requires the documented disposable KVM opt-ins")
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("workspace rootful suite requires UID/GID 0")
	}
	raw := make(map[string][]byte)
	for name, path := range map[string]string{
		"dmi-vendor.raw": "/sys/class/dmi/id/sys_vendor", "dmi-product.raw": "/sys/class/dmi/id/product_name", "dmi-uuid.raw": "/sys/class/dmi/id/product_uuid",
		"boot-id.raw": "/proc/sys/kernel/random/boot_id", "mountinfo.before.raw": "/proc/self/mountinfo", "kernel.raw": "/proc/version", "os-release.raw": "/etc/os-release",
	} {
		payload, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read-only VM identity %s: %v", path, err)
		}
		raw[name] = payload
	}
	if strings.TrimSpace(string(raw["dmi-vendor.raw"])) != "QEMU" || !strings.HasPrefix(strings.TrimSpace(string(raw["dmi-product.raw"])), "Standard PC") || strings.ToLower(strings.TrimSpace(string(raw["dmi-uuid.raw"]))) != environment.VMUUID {
		t.Fatal("read-only DMI evidence differs from the explicitly selected QEMU VM")
	}
	if strings.TrimSpace(string(raw["boot-id.raw"])) == "" {
		t.Fatal("empty VM boot identity")
	}
	root, err := openAbsoluteDirectory(environment.WorkRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Fatalf("close read-only preflight root before mutation: %v", err)
		}
	}()
	var rootStat unix.Stat_t
	if err := unix.Fstat(int(root.Fd()), &rootStat); err != nil || rootStat.Uid != 0 || rootStat.Gid != 0 || rootStat.Mode != unix.S_IFDIR|0700 {
		t.Fatalf("private root ownership before mutation: %+v %v", rootStat, err)
	}
	markerFD, err := unix.Openat(int(root.Fd()), workspaceRootfulMarkerName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	marker := os.NewFile(uintptr(markerFD), workspaceRootfulMarkerName)
	var markerStat unix.Stat_t
	if err := unix.Fstat(markerFD, &markerStat); err != nil || markerStat.Uid != 0 || markerStat.Gid != 0 || markerStat.Mode != unix.S_IFREG|0600 || markerStat.Nlink != 1 || markerStat.Size != int64(len(workspaceRootfulMarkerText)) {
		_ = marker.Close()
		t.Fatalf("private marker identity before mutation: %+v %v", markerStat, err)
	}
	markerBytes, readErr := io.ReadAll(io.LimitReader(marker, int64(len(workspaceRootfulMarkerText)+1)))
	if err := errors.Join(readErr, marker.Close()); err != nil || string(markerBytes) != workspaceRootfulMarkerText {
		t.Fatalf("exact disposable marker before mutation: %v", err)
	}
	raw["disposable-marker.raw"] = markerBytes
	var fresh unix.Stat_t
	if err := unix.Fstatat(int(root.Fd()), filepath.Base(environment.RunRoot), &fresh, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("run root is not genuinely absent before mutation: %v", err)
	}
	identity := readWorkspaceRootfulIdentity(t, root)
	raw["work-root-identity.json"] = marshalWorkspaceRootful(t, identity)
	config := isolation.DefaultPreflightConfig()
	config.CgroupRoot = environment.CgroupRoot
	config.ForPrivilegedTest, config.AllowPrivilegedTest, config.DisposableEnvironment = true, true, true
	report, err := isolation.PreflightSystem(context.Background(), config)
	if err != nil || !report.Rootful || !report.CgroupV2 || !report.Pidfd || !report.PrivilegedTestAllowed {
		t.Fatalf("read-only PreflightSystem before mutation: %+v %v", report, err)
	}
	cgroup, err := openAbsoluteDirectory(environment.CgroupRoot)
	if err != nil {
		t.Fatal(err)
	}
	var cgroupStat unix.Stat_t
	if err := unix.Fstat(int(cgroup.Fd()), &cgroupStat); err != nil || cgroupStat.Uid != 0 || cgroupStat.Mode&0022 != 0 {
		_ = cgroup.Close()
		t.Fatalf("dedicated cgroup ownership: %v", err)
	}
	entries, err := cgroup.ReadDir(-1)
	if err := errors.Join(err, cgroup.Close()); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			t.Fatal("dedicated cgroup root has children")
		}
	}
	members, err := os.ReadFile(filepath.Join(environment.CgroupRoot, "cgroup.procs"))
	if err != nil || strings.TrimSpace(string(members)) != "" {
		t.Fatalf("dedicated cgroup root has members: %v", err)
	}
	raw["preflight.json"] = marshalWorkspaceRootful(t, report)
	raw["cgroup.procs.before.raw"] = members
	namedRoot, err := openAbsoluteDirectory(environment.WorkRoot)
	if err != nil {
		t.Fatal(err)
	}
	namedIdentity := readWorkspaceRootfulIdentity(t, namedRoot)
	if err := namedRoot.Close(); err != nil || namedIdentity.Projection != identity.Projection {
		t.Fatalf("work root changed during preflight: %v", err)
	}
	if err := unix.Fstatat(int(root.Fd()), filepath.Base(environment.RunRoot), &fresh, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("run root appeared during preflight: %v", err)
	}
	return environment, raw
}

// readWorkspaceRootfulIdentity retains independent raw kernel structs and ioctl
// buffers and compares their projection to the production double-read getter.
func readWorkspaceRootfulIdentity(t *testing.T, file *os.File) workspaceRootfulRawIdentity {
	t.Helper()
	var result workspaceRootfulRawIdentity
	fd := int(file.Fd())
	if err := unix.Fstat(fd, &result.Stat); err != nil {
		t.Fatal(err)
	}
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, directoryStatxMask, &result.Statx); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstatfs(fd, &result.Statfs); err != nil {
		t.Fatal(err)
	}
	var header [8]byte
	if err := directoryIdentityIoctl(fd, 0x8008662c, header[:]); err != nil {
		t.Fatal(err)
	}
	var uuid [24]byte
	binary.LittleEndian.PutUint32(uuid[:4], 16)
	if err := directoryIdentityIoctl(fd, 0x8008662c, uuid[:]); err != nil {
		t.Fatal(err)
	}
	var generation [4]byte
	if err := directoryIdentityIoctl(fd, 0x80086603, generation[:]); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(header[:4]) != 16 || binary.LittleEndian.Uint32(header[4:]) != 0 || binary.LittleEndian.Uint32(uuid[:4]) != 16 || binary.LittleEndian.Uint32(uuid[4:8]) != 0 || result.Statfs.Type != unix.EXT4_SUPER_MAGIC {
		t.Fatal("independent ext4 UUID ABI readback differs")
	}
	result.UUIDHeaderHex, result.UUIDPayloadHex, result.GenerationHex = hex.EncodeToString(header[:]), hex.EncodeToString(uuid[:]), hex.EncodeToString(generation[:])
	result.Projection = directoryIdentity{FilesystemUUID: hex.EncodeToString(uuid[8:]), Stable: ownership.WorkspaceDirectoryIdentity{Inode: result.Stat.Ino, Generation: binary.LittleEndian.Uint32(generation[:])}, Device: uint64(result.Stat.Dev), MountID: result.Statx.Mnt_id, UID: result.Stat.Uid, GID: result.Stat.Gid, Mode: result.Stat.Mode}
	production, err := readDirectoryIdentity(file)
	if err != nil || result.Projection != production {
		t.Fatalf("raw kernel identity differs from production projection: %+v %+v %v", result.Projection, production, err)
	}
	return result
}

// marshalWorkspaceRootful encodes retained observations without substituting a
// successful test status for the underlying structs or bytes.
func marshalWorkspaceRootful(t *testing.T, value any) []byte {
	t.Helper()
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(payload, '\n')
}

// write publishes each evidence file exactly once, syncs bytes and its parent,
// and records the hash only after successful close; failed runs remain inspectable.
func (run *workspaceRootfulRun) write(t *testing.T, name string, payload []byte) {
	t.Helper()
	path := filepath.Join(run.environment.RunRoot, name)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, writeErr := file.Write(payload)
	if n != len(payload) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
	parent, err := openAbsoluteDirectory(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(parent.Sync(), parent.Close()); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	run.files[name] = hex.EncodeToString(sum[:])
}

// json retains a complete structured observation through the same exclusive
// durable evidence publication used for raw bytes.
func (run *workspaceRootfulRun) json(t *testing.T, name string, value any) {
	t.Helper()
	run.write(t, name, marshalWorkspaceRootful(t, value))
}

// newWorkspaceRootfulFixture seeds only a labelled parent metadata resource,
// then obtains actual persisted Workspace create identity and ext4 source evidence.
func newWorkspaceRootfulFixture(t *testing.T, run *workspaceRootfulRun, name string) *workspaceRootfulFixture {
	t.Helper()
	f := &workspaceRootfulFixture{run: run, name: name, path: filepath.Join(run.environment.RunRoot, name)}
	f.storage, f.statePath = filepath.Join(f.path, "sources"), filepath.Join(f.path, "state.json")
	for _, path := range []string{f.path, f.storage} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	f.open(t)
	t.Cleanup(func() {
		if err := errors.Join(f.backend.Close(), f.metadata.Close()); err != nil {
			t.Errorf("close retained workspace fixture: %v", err)
		}
	})
	sandbox, err := domain.NewSandbox(domain.SandboxID("sandbox-"+name), domain.SandboxSpec{Hostname: name, Network: domain.NetworkIntent{Mode: domain.NetworkModeNone}, Labels: map[string]string{"test-scope": "metadata-only-no-kernel-sandbox"}})
	if err != nil {
		t.Fatal(err)
	}
	sandbox.Status.Phase, sandbox.Status.ObservedGeneration = domain.SandboxReady, domain.InitialGeneration
	if err := f.metadata.Update(context.Background(), func(tx state.Tx) error { _, err := tx.PutSandbox(state.NewSandboxRecord(sandbox), 0); return err }); err != nil {
		t.Fatal(err)
	}
	f.create = lifecycle.WorkspaceCreateRequest{OperationID: operation.OperationID("create-" + name), WorkspaceID: domain.WorkspaceID("workspace-" + name), Spec: domain.WorkspaceSpec{SandboxID: sandbox.ID, UID: 1000, GID: 1001}}
	begin, err := f.coordinator.BeginWorkspaceCreate(context.Background(), f.create)
	if err != nil || begin.Workspace == nil || begin.Resolution != operation.ResolutionNew {
		t.Fatalf("persist Workspace create: %+v %v", begin, err)
	}
	f.request = sourceRequest(*begin.Workspace)
	run.json(t, name+"/create-begin.json", begin)
	f.stateEvidence(t, "creating")
	f.source, err = f.backend.Prepare(context.Background(), f.request)
	if err != nil {
		t.Fatal(err)
	}
	f.created, err = f.coordinator.ConfirmWorkspaceCreate(context.Background(), lifecycle.WorkspaceConfirmCreateRequest{OperationID: f.create.OperationID, WorkspaceID: f.create.WorkspaceID, Fingerprint: begin.Fingerprint, Source: f.source})
	if err != nil || f.created.Workspace == nil || f.created.Workspace.Workspace.Phase != domain.WorkspaceReady {
		t.Fatalf("confirm actual source: %+v %v", f.created, err)
	}
	run.json(t, name+"/create-confirm.json", f.created)
	f.stateEvidence(t, "ready")
	for _, entry := range []string{"owner.json", "fresh.json", "source.json"} {
		f.copyEvidence(t, entry+".raw", filepath.Join(f.storage, parentName(f.request), entry))
	}
	f.verify(t, "prepared")
	return f
}

// open constructs production stores without injected kernel or sync functions;
// callers invoke it only after the outer privileged safety gate has completed.
func (f *workspaceRootfulFixture) open(t *testing.T) {
	t.Helper()
	metadata, err := state.NewFileStore(f.statePath)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := lifecycle.NewCoordinator(metadata)
	if err != nil {
		t.Fatal(errors.Join(err, metadata.Close()))
	}
	backend, err := NewFileStore(f.storage)
	if err != nil {
		t.Fatal(errors.Join(err, metadata.Close()))
	}
	f.metadata, f.coordinator, f.backend = metadata, coordinator, backend
}

// reopen closes both writer locks before exercising actual on-disk metadata and
// source reconstruction; it never copies the old in-memory store into the new one.
func (f *workspaceRootfulFixture) reopen(t *testing.T) {
	t.Helper()
	if err := errors.Join(f.backend.Close(), f.metadata.Close()); err != nil {
		t.Fatal(err)
	}
	f.open(t)
}

// copyEvidence snapshots exact control or payload bytes into an independent
// retained file before deletion can remove the backend-owned original.
func (f *workspaceRootfulFixture) copyEvidence(t *testing.T, name, source string) {
	t.Helper()
	payload, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	f.run.write(t, f.name+"/"+name, payload)
}

// stateEvidence preserves the actual durable schema envelope at a named boundary.
func (f *workspaceRootfulFixture) stateEvidence(t *testing.T, phase string) {
	t.Helper()
	f.copyEvidence(t, "state-"+phase+".raw.json", f.statePath)
}

// verify independently reads root, parent and data identities and checks the
// production read-only Inspect/OpenSource contract against retained source authority.
func (f *workspaceRootfulFixture) verify(t *testing.T, phase string) {
	t.Helper()
	if err := f.backend.Inspect(context.Background(), f.request, f.source); err != nil {
		t.Fatal(err)
	}
	identities := make(map[string]workspaceRootfulRawIdentity)
	paths := map[string]string{"root": f.storage, "parent": filepath.Join(f.storage, parentName(f.request)), "data": filepath.Join(f.storage, parentName(f.request), "data")}
	for name, path := range paths {
		file, err := openAbsoluteDirectory(path)
		if err != nil {
			t.Fatal(err)
		}
		identities[name] = readWorkspaceRootfulIdentity(t, file)
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	root, parent, data := identities["root"].Projection, identities["parent"].Projection, identities["data"].Projection
	if root.FilesystemUUID != f.source.FilesystemUUID || parent.FilesystemUUID != root.FilesystemUUID || data.FilesystemUUID != root.FilesystemUUID || root.Stable != f.source.StorageRoot || parent.Stable != f.source.Parent || data.Stable != f.source.Data || data.UID != f.request.Spec.UID || data.GID != f.request.Spec.GID {
		t.Fatal("independent kernel identities differ from source authority")
	}
	if phase == "prepared" && (root.Mode != unix.S_IFDIR|0700 || parent.Mode != unix.S_IFDIR|0700 || data.Mode != unix.S_IFDIR|0700 || root.UID != 0 || parent.UID != 0) {
		t.Fatal("initial root/parent/data ownership and modes differ")
	}
	opened, err := f.backend.OpenSource(context.Background(), f.request, f.source)
	if err != nil {
		t.Fatal(err)
	}
	got := readWorkspaceRootfulIdentity(t, opened)
	if err := opened.Close(); err != nil || got.Projection != data {
		t.Fatalf("OpenSource points to different data: %v", err)
	}
	f.run.json(t, f.name+"/identities-"+phase+".json", identities)
}

// runWorkspaceRootfulContent proves non-root write access, immutable source
// identity, durable mutable bytes and exact Prepare replay across store reopen.
func runWorkspaceRootfulContent(t *testing.T, run *workspaceRootfulRun) {
	f := newWorkspaceRootfulFixture(t, run, "content")
	data, err := f.backend.OpenSource(context.Background(), f.request, f.source)
	if err != nil {
		t.Fatal(err)
	}
	writeWorkspaceRootfulAsUser(t, f, data)
	if err := data.Close(); err != nil {
		t.Fatal(err)
	}
	f.copyEvidence(t, "payload.before.raw", filepath.Join(f.storage, parentName(f.request), "data", "payload.bin"))
	f.reopen(t)
	replayed, err := f.backend.Prepare(context.Background(), f.request)
	if err != nil || replayed != f.source {
		t.Fatalf("Prepare replay differs: %+v %v", replayed, err)
	}
	created, err := f.coordinator.BeginWorkspaceCreate(context.Background(), f.create)
	if err != nil || created.Resolution != operation.ResolutionReplay || created.Workspace == nil || !reflect.DeepEqual(created.Workspace, f.created.Workspace) {
		t.Fatalf("durable create replay differs: %+v %v", created, err)
	}
	f.run.json(t, f.name+"/create-replay.json", created)
	f.verify(t, "reopened")
	for _, entry := range []string{"owner.json", "fresh.json", "source.json"} {
		before, err := os.ReadFile(filepath.Join(f.path, entry+".raw"))
		if err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(filepath.Join(f.storage, parentName(f.request), entry))
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("Prepare rewrote immutable control bytes %s: %v", entry, err)
		}
		f.run.write(t, f.name+"/"+entry+".reopened.raw", after)
	}
	payload, err := os.ReadFile(filepath.Join(f.storage, parentName(f.request), "data", "payload.bin"))
	if err != nil || string(payload) != workspaceRootfulPayload {
		t.Fatalf("mutable contents changed after reopen: %q %v", payload, err)
	}
	f.run.write(t, f.name+"/payload.after.raw", payload)
	f.delete(t, false)
}

// writeWorkspaceRootfulAsUser uses a fixed self-test helper and an already
// verified directory FD; credentials are dropped only in the disposable child.
func writeWorkspaceRootfulAsUser(t *testing.T, f *workspaceRootfulFixture, data *os.File) {
	t.Helper()
	executable, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := executable.Close(); err != nil {
			t.Errorf("close helper executable: %v", err)
		}
	}()
	digest, err := ownership.EvidenceDigest(readWorkspaceRootfulIdentity(t, data).Projection)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/proc/self/fd/4", "-test.run=^TestRootfulWorkspaceContentWriter$", "-test.v")
	command.Dir = "/"
	command.ExtraFiles = []*os.File{data, executable}
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1001, Groups: []uint32{}}}
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "MYDOCKER_WORKSPACE_HELPER_") {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env, "MYDOCKER_WORKSPACE_HELPER_MODE=write-v1", "MYDOCKER_WORKSPACE_HELPER_IDENTITY="+digest, "MYDOCKER_WORKSPACE_HELPER_PARENT="+strconv.Itoa(os.Getpid()))
	output, err := command.CombinedOutput()
	f.run.write(t, f.name+"/writer.stdout-stderr.raw", output)
	if err != nil {
		t.Fatalf("non-root content writer: %v: %s", err, output)
	}
	const prefix = "M5_WORKSPACE_WRITER_FACTS "
	var facts []byte
	for _, line := range bytes.Split(output, []byte{'\n'}) {
		if bytes.HasPrefix(line, []byte(prefix)) {
			if facts != nil {
				t.Fatal("duplicate non-root writer facts")
			}
			facts = line[len(prefix):]
		}
	}
	var observed struct {
		UID           int    `json:"uid"`
		GID           int    `json:"gid"`
		Groups        []int  `json:"groups"`
		PayloadSHA256 string `json:"payload_sha256"`
	}
	if err := json.Unmarshal(facts, &observed); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(workspaceRootfulPayload))
	if observed.UID != 1000 || observed.GID != 1001 || len(observed.Groups) != 0 || observed.PayloadSHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("non-root writer identity/content differs: %+v", observed)
	}
}

// TestRootfulWorkspaceContentWriter is a fixed unprivileged child entry point;
// it requires inherited exact source FD identity and the live parent PID. It
// cannot run with root credentials or select arbitrary writable host paths.
func TestRootfulWorkspaceContentWriter(t *testing.T) {
	if os.Getenv("MYDOCKER_WORKSPACE_HELPER_MODE") == "" {
		t.Skip("internal fixed content helper only")
	}
	if _, enabled, err := loadWorkspaceRootfulEnvironment(os.LookupEnv); err != nil || !enabled {
		t.Fatalf("missing inherited disposable gate: %v", err)
	}
	parent, err := strconv.Atoi(os.Getenv("MYDOCKER_WORKSPACE_HELPER_PARENT"))
	if err != nil || parent <= 1 || os.Getppid() != parent || os.Getenv("MYDOCKER_WORKSPACE_HELPER_MODE") != "write-v1" || os.Geteuid() != 1000 || os.Getegid() != 1001 {
		t.Fatal("fixed helper invocation or credentials differ")
	}
	groups, err := os.Getgroups()
	if err != nil || len(groups) != 0 {
		t.Fatal("fixed helper retained supplementary groups")
	}
	data := os.NewFile(3, "verified-workspace-source")
	defer func() {
		if err := data.Close(); err != nil {
			t.Errorf("close helper source descriptor: %v", err)
		}
	}()
	identity := readWorkspaceRootfulIdentity(t, data).Projection
	digest, err := ownership.EvidenceDigest(identity)
	if err != nil || digest != os.Getenv("MYDOCKER_WORKSPACE_HELPER_IDENTITY") || identity.UID != 1000 || identity.GID != 1001 {
		t.Fatal("inherited source identity differs")
	}
	fd, err := unix.Openat(3, "payload.bin", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "payload.bin")
	n, writeErr := file.Write([]byte(workspaceRootfulPayload))
	if n != len(workspaceRootfulPayload) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, file.Sync(), file.Close(), data.Sync()); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(workspaceRootfulPayload))
	facts := struct {
		UID           int    `json:"uid"`
		GID           int    `json:"gid"`
		Groups        []int  `json:"groups"`
		PayloadSHA256 string `json:"payload_sha256"`
	}{os.Geteuid(), os.Getegid(), groups, hex.EncodeToString(sum[:])}
	payload, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("M5_WORKSPACE_WRITER_FACTS %s\n", payload)
}

// runWorkspaceRootfulForeign performs real named-directory replacement and
// symlink substitution, verifies all backend entry points refuse foreign data,
// and restores only the test's still-identical original directory for deletion.
func runWorkspaceRootfulForeign(t *testing.T, run *workspaceRootfulRun) {
	f := newWorkspaceRootfulFixture(t, run, "foreign")
	dataPath := filepath.Join(f.storage, parentName(f.request), "data")
	originalPath, foreignPath := filepath.Join(f.path, "retained-original"), filepath.Join(f.path, "retained-foreign")
	if err := os.WriteFile(filepath.Join(dataPath, "original.bin"), []byte("original-owned-by-test"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(foreignPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(foreignPath, 1000, 1001); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(foreignPath, "foreign.bin"), []byte("foreign-must-survive"), 0600); err != nil {
		t.Fatal(err)
	}
	foreignInfo, err := os.Lstat(foreignPath)
	if err != nil {
		t.Fatal(err)
	}
	deleting := f.beginDelete(t)
	for _, kind := range []string{"rename", "symlink"} {
		if err := os.Rename(dataPath, originalPath); err != nil {
			t.Fatal(err)
		}
		if kind == "rename" {
			err = os.Rename(foreignPath, dataPath)
		} else {
			err = os.Symlink(foreignPath, dataPath)
		}
		if err != nil {
			t.Fatal(err)
		}
		f.foreignEvidence(t, kind, dataPath, originalPath, foreignPath)
		rejected := make(map[string]string)
		if source, err := f.backend.Prepare(context.Background(), f.request); err == nil {
			t.Fatalf("foreign Prepare accepted usable authority: %+v %v", source, err)
		} else {
			rejected["prepare"] = err.Error()
		}
		if err := f.backend.Inspect(context.Background(), f.request, f.source); err == nil {
			t.Fatal("foreign Inspect accepted")
		} else {
			rejected["inspect"] = err.Error()
		}
		if opened, err := f.backend.OpenSource(context.Background(), f.request, f.source); err == nil || opened != nil {
			if opened != nil {
				_ = opened.Close()
			}
			t.Fatalf("foreign OpenSource accepted: %v", err)
		} else {
			rejected["open_source"] = err.Error()
		}
		if proof, err := f.backend.Remove(context.Background(), f.request, &f.source, *deleting.DeleteAuthority); err == nil || proof != (ownership.WorkspaceSourceAbsenceProof{}) {
			t.Fatalf("foreign Remove accepted proof: %+v %v", proof, err)
		} else {
			rejected["remove"] = err.Error()
		}
		run.json(t, f.name+"/rejected-"+kind+".json", rejected)
		if payload, err := os.ReadFile(filepath.Join(originalPath, "original.bin")); err != nil || string(payload) != "original-owned-by-test" {
			t.Fatalf("original bytes changed: %v", err)
		}
		currentForeign := foreignPath
		if kind == "rename" {
			currentForeign = dataPath
		}
		currentInfo, err := os.Lstat(currentForeign)
		if err != nil || !os.SameFile(foreignInfo, currentInfo) {
			t.Fatalf("foreign identity changed; refusing fixture restore: %v", err)
		}
		if payload, err := os.ReadFile(filepath.Join(currentForeign, "foreign.bin")); err != nil || string(payload) != "foreign-must-survive" {
			t.Fatalf("foreign bytes changed: %v", err)
		}
		if kind == "rename" {
			err = os.Rename(dataPath, foreignPath)
		} else {
			link, readErr := os.Readlink(dataPath)
			if readErr != nil || link != foreignPath {
				t.Fatalf("foreign link identity changed: %v", readErr)
			}
			err = os.Remove(dataPath)
		}
		if err != nil {
			t.Fatal(err)
		}
		original, err := openAbsoluteDirectory(originalPath)
		if err != nil {
			t.Fatal(err)
		}
		identity := readWorkspaceRootfulIdentity(t, original)
		if err := original.Close(); err != nil || identity.Projection.Stable != f.source.Data {
			t.Fatalf("original identity changed; refusing restore: %v", err)
		}
		if err := os.Rename(originalPath, dataPath); err != nil {
			t.Fatal(err)
		}
		f.verify(t, "restored-"+kind)
	}
	f.copyEvidence(t, "foreign-preserved.raw", filepath.Join(foreignPath, "foreign.bin"))
	f.delete(t, true)
}

// foreignEvidence captures raw named stat, retained original and foreign ext4
// identities before rejection, allowing host verification of actual substitutions.
func (f *workspaceRootfulFixture) foreignEvidence(t *testing.T, kind, dataPath, originalPath, foreignPath string) {
	t.Helper()
	facts := struct {
		Kind          string                      `json:"kind"`
		Named         unix.Stat_t                 `json:"named_lstat"`
		Link          string                      `json:"symlink_target"`
		Original      workspaceRootfulRawIdentity `json:"original"`
		Foreign       workspaceRootfulRawIdentity `json:"foreign"`
		OriginalBytes []byte                      `json:"original_bytes"`
		ForeignBytes  []byte                      `json:"foreign_bytes"`
	}{Kind: kind}
	if err := unix.Lstat(dataPath, &facts.Named); err != nil {
		t.Fatal(err)
	}
	currentForeign := dataPath
	if kind == "symlink" {
		var err error
		facts.Link, err = os.Readlink(dataPath)
		if err != nil || facts.Link != foreignPath {
			t.Fatalf("read actual foreign link: %v", err)
		}
		currentForeign = foreignPath
	}
	for path, destination := range map[string]*workspaceRootfulRawIdentity{originalPath: &facts.Original, currentForeign: &facts.Foreign} {
		file, err := openAbsoluteDirectory(path)
		if err != nil {
			t.Fatal(err)
		}
		*destination = readWorkspaceRootfulIdentity(t, file)
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if facts.Original.Projection.Stable != f.source.Data || facts.Foreign.Projection.Stable == f.source.Data {
		t.Fatal("foreign substitution did not preserve distinct original and replacement inode identities")
	}
	var err error
	facts.OriginalBytes, err = os.ReadFile(filepath.Join(originalPath, "original.bin"))
	if err != nil {
		t.Fatal(err)
	}
	facts.ForeignBytes, err = os.ReadFile(filepath.Join(currentForeign, "foreign.bin"))
	if err != nil {
		t.Fatal(err)
	}
	f.run.json(t, f.name+"/mutation-"+kind+".json", facts)
}

// runWorkspaceRootfulDeletion creates more than one directory-entry batch and
// proves the production journal supports exact absence after both stores reopen.
func runWorkspaceRootfulDeletion(t *testing.T, run *workspaceRootfulRun) {
	f := newWorkspaceRootfulFixture(t, run, "deletion")
	dataPath := filepath.Join(f.storage, parentName(f.request), "data")
	for index := 0; index < 300; index++ {
		if err := os.WriteFile(filepath.Join(dataPath, fmt.Sprintf("file-%03d", index)), []byte(strconv.Itoa(index)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/unrelated-host-path-must-never-be-followed", filepath.Join(dataPath, "dangling-link")); err != nil {
		t.Fatal(err)
	}
	data, err := f.backend.OpenSource(context.Background(), f.request, f.source)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(data.Sync(), data.Close()); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dataPath)
	if err != nil || len(entries) != 301 {
		t.Fatalf("multi-batch delete fixture incomplete: %d %v", len(entries), err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	run.json(t, f.name+"/contents-before-delete.json", names)
	f.delete(t, true)
}

// beginDelete obtains the actual coordinator's lease-free persisted fence;
// neither the suite nor the source backend fabricates a state revision or hash.
func (f *workspaceRootfulFixture) beginDelete(t *testing.T) lifecycle.WorkspaceResult {
	t.Helper()
	deleting, err := f.coordinator.BeginWorkspaceDelete(context.Background(), lifecycle.WorkspaceDeleteRequest{OperationID: operation.OperationID("delete-" + f.name), WorkspaceID: f.request.WorkspaceID})
	if err != nil || deleting.DeleteAuthority == nil || deleting.Workspace == nil || deleting.Workspace.Workspace.Phase != domain.WorkspaceDeleting {
		t.Fatalf("durable delete fence: %+v %v", deleting, err)
	}
	return deleting
}

// delete reopens both stores before cleanup when requested, preserves the
// journal/proof before metadata completion, then checks backend and operation
// replay after another reopen and rejects recreation under the old create owner.
func (f *workspaceRootfulFixture) delete(t *testing.T, reopenBefore bool) {
	t.Helper()
	deleting := f.beginDelete(t)
	f.run.json(t, f.name+"/delete-begin.json", deleting)
	f.stateEvidence(t, "deleting")
	if reopenBefore {
		f.reopen(t)
		resumed := f.beginDelete(t)
		if resumed.Resolution != operation.ResolutionResume || *resumed.DeleteAuthority != *deleting.DeleteAuthority || resumed.Fingerprint != deleting.Fingerprint {
			t.Fatal("delete fence changed across reopen")
		}
		f.run.json(t, f.name+"/delete-resume.json", resumed)
	}
	proof, err := f.backend.Remove(context.Background(), f.request, &f.source, *deleting.DeleteAuthority)
	if err != nil || proof.Validate() != nil || proof.Authority != *deleting.DeleteAuthority {
		t.Fatalf("source deletion: %+v %v", proof, err)
	}
	f.run.json(t, f.name+"/absence-proof.json", proof)
	f.copyEvidence(t, "delete-journal.before.raw.json", filepath.Join(f.storage, deletionName(f.request)))
	if _, err := os.Lstat(filepath.Join(f.storage, parentName(f.request))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source parent remains: %v", err)
	}
	f.reopen(t)
	resumed := f.beginDelete(t)
	if resumed.Resolution != operation.ResolutionResume || *resumed.DeleteAuthority != proof.Authority {
		t.Fatal("pre-confirm delete fence lost after source removal/reopen")
	}
	again, err := f.backend.Remove(context.Background(), f.request, &f.source, proof.Authority)
	if err != nil || again != proof {
		t.Fatalf("backend replay changed absence: %+v %v", again, err)
	}
	f.run.json(t, f.name+"/absence-proof-replay.json", again)
	confirmed, err := f.coordinator.ConfirmWorkspaceDelete(context.Background(), lifecycle.WorkspaceConfirmDeleteRequest{Fingerprint: deleting.Fingerprint, Proof: again})
	if err != nil || !confirmed.Removed {
		t.Fatalf("confirm exact source absence: %+v %v", confirmed, err)
	}
	f.run.json(t, f.name+"/delete-confirm.json", confirmed)
	f.stateEvidence(t, "removed")
	f.reopen(t)
	terminal, err := f.coordinator.BeginWorkspaceDelete(context.Background(), lifecycle.WorkspaceDeleteRequest{OperationID: proof.Authority.DeleteOperationID, WorkspaceID: f.request.WorkspaceID})
	if err != nil || terminal.Resolution != operation.ResolutionReplay || !terminal.Removed {
		t.Fatalf("terminal delete replay: %+v %v", terminal, err)
	}
	f.run.json(t, f.name+"/delete-terminal-replay.json", terminal)
	if _, err := f.coordinator.GetWorkspace(context.Background(), f.request.WorkspaceID); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("Workspace metadata remains: %v", err)
	}
	if recreated, err := f.backend.Prepare(context.Background(), f.request); err == nil || recreated != (ownership.WorkspaceSourceAuthority{}) {
		t.Fatalf("old create owner revived: %+v %v", recreated, err)
	}
	f.copyEvidence(t, "delete-journal.after.raw.json", filepath.Join(f.storage, deletionName(f.request)))
	before, err := os.ReadFile(filepath.Join(f.path, "delete-journal.before.raw.json"))
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(f.path, "delete-journal.after.raw.json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("retained delete journal changed: %v", err)
	}
	entries, err := os.ReadDir(f.storage)
	if err != nil || len(entries) != 1 || entries[0].Name() != deletionName(f.request) || !entries[0].Type().IsRegular() {
		t.Fatalf("unexpected source storage residue: %+v %v", entries, err)
	}
	f.run.json(t, f.name+"/storage-final.json", []string{entries[0].Name()})
}
