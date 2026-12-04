//go:build linux && amd64 && mydocker_rootful

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	imagepkg "mydocker/internal/image"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
	"mydocker/internal/workspace"
	clientapi "mydocker/pkg/client"
)

const rootfulM5WorkspaceScope = "M5-workspace-attachment-v1-increment"

// rootfulM5WorkspaceIdentity retains both kernel mount identifiers; neither a
// pathname nor a recycled legacy mount ID is accepted as unique mount evidence.
type rootfulM5WorkspaceIdentity struct {
	Device        uint64 `json:"device"`
	Inode         uint64 `json:"inode"`
	MountID       uint64 `json:"mount_id"`
	UniqueMountID uint64 `json:"unique_mount_id"`
	Mode          uint32 `json:"mode"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
}

// rootfulM5WorkspaceEnvironment binds the fixed roots and actual guest identity
// before any test-created asset, daemon, namespace or workload exists.
type rootfulM5WorkspaceEnvironment struct {
	WorkRoot      string                     `json:"work_root"`
	RunRoot       string                     `json:"run_root"`
	CgroupRoot    string                     `json:"cgroup_root"`
	SourceRoot    string                     `json:"source_root"`
	PinRoot       string                     `json:"pin_root"`
	VMUUID        string                     `json:"vm_uuid"`
	Candidate     string                     `json:"declared_candidate_commit"`
	RunID         string                     `json:"run_id"`
	EnvironmentID string                     `json:"environment_id"`
	BootID        string                     `json:"boot_id"`
	DMIVendor     string                     `json:"dmi_vendor"`
	DMIProduct    string                     `json:"dmi_product"`
	DMIUUID       string                     `json:"dmi_uuid"`
	Source        rootfulM5WorkspaceIdentity `json:"source"`
	Pin           rootfulM5WorkspaceIdentity `json:"pin"`
	MountInfo     string                     `json:"mountinfo"`
}

// rootfulM5WorkspaceFacts is emitted by the fixed trusted non-root probe only
// after exact binary readback and, for RO, actual EROFS syscall results.
type rootfulM5WorkspaceFacts struct {
	Mode          string                               `json:"mode"`
	UID           uint32                               `json:"uid"`
	GID           uint32                               `json:"gid"`
	Groups        []int                                `json:"groups"`
	Namespace     ownership.WorkspaceNamespaceIdentity `json:"namespace"`
	Root          rootfulM5WorkspaceIdentity           `json:"root"`
	Workspace     rootfulM5WorkspaceIdentity           `json:"workspace"`
	MountInfo     string                               `json:"mountinfo"`
	Payload       []byte                               `json:"payload"`
	PayloadSHA256 string                               `json:"payload_sha256"`
	UpperIsolated bool                                 `json:"upper_isolated"`
	Denials       map[string]int                       `json:"denials"`
}

// rootfulM5WorkspaceSnapshot is selected from one checksummed atomic v12
// FileStore read; original raw bytes are retained separately for host verification.
type rootfulM5WorkspaceSnapshot struct {
	Sandboxes  []state.SandboxRecord
	Pairs      []state.ContainerAttemptRecord
	Workspaces []state.WorkspaceRecord
	Leases     []state.WorkspaceAttachmentRecord
}

// rootfulM5WorkspaceEvidence combines independent ACK, kernel, state and
// backend journal observations, without granting these reports mutation authority.
type rootfulM5WorkspaceEvidence struct {
	Runtime       rootfulM5DevptsEvidence         `json:"runtime"`
	Lease         state.WorkspaceAttachmentRecord `json:"lease"`
	Backend       map[string]json.RawMessage      `json:"backend"`
	Pin           rootfulM5WorkspaceIdentity      `json:"pin"`
	HostMountInfo string                          `json:"host_mountinfo"`
}

// TestRootfulM5WorkspaceAcceptance executes only in the explicit disposable VM.
// It verifies one source and two exclusive attachments, not hostile-code readiness,
// reboot recovery, performance, PTY or completion of the full M5 milestone.
func TestRootfulM5WorkspaceAcceptance(t *testing.T) {
	env, manager := preflightRootfulM5(t)
	identity := preflightRootfulM5Workspace(t, env)
	if err := os.Mkdir(identity.RunRoot, 0700); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(identity.RunRoot, "environment.json"), identity)
	probe := compileRootfulM5WorkspaceProbe(t, identity.RunRoot)
	layout := writeRootfulM5WorkspaceLayout(t, identity.RunRoot, probe)
	h := newRootfulM4BDaemonHarnessFor(t, env, identity.RunRoot, layout.Root, rootfulM4BLayoutID, "r5w", "i5w", "workspace")
	h.config.workspaceRoot, h.config.workspacePinRoot = identity.SourceRoot, identity.PinRoot
	h.args = append(h.args, "--workspace-root", identity.SourceRoot, "--workspace-pin-root", identity.PinRoot)
	h.requestTimeout = rootfulM5RequestTimeout
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	t.Cleanup(func() {
		stop, done := context.WithTimeout(context.Background(), time.Minute)
		defer done()
		if err := h.Stop(stop); err != nil {
			t.Errorf("stop Workspace acceptance daemon: %v", err)
		}
	})
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	imported, err := h.Client().ImportImage(ctx, "op-m5w-import", v1.ImportImageRequest{LayoutID: string(rootfulM4BLayoutID), Reference: "example.test/mydocker/m5:workspace"})
	if err != nil || imported.Image.Digest != layout.ManifestDigest {
		t.Fatalf("import Workspace fixture: %+v %v", imported, err)
	}
	if _, err := h.Client().CreateSandbox(ctx, "op-m5w-create-sandbox", v1.CreateSandboxRequest{SandboxID: "sandbox-m5w", Spec: v1.SandboxSpec{Hostname: "m5w", Network: v1.NetworkIntent{Mode: "none"}}}); err != nil {
		t.Fatal(err)
	}
	created, err := h.Client().CreateWorkspace(ctx, "op-m5w-create-workspace", "sandbox-m5w", v1.CreateWorkspaceRequest{WorkspaceID: "workspace-m5w", Spec: v1.WorkspaceSpec{UID: 65532, GID: 65532}})
	if err != nil || created.Workspace.Phase != "ready" {
		t.Fatalf("create Workspace: %+v %v", created, err)
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(identity.RunRoot, "workspace-created.json"), created)
	snapshot := captureRootfulM5WorkspaceState(t, h, identity.RunRoot, "source-ready")
	if len(snapshot.Workspaces) != 1 || snapshot.Workspaces[0].Source == nil {
		t.Fatal("missing exact ready source")
	}
	source := *snapshot.Workspaces[0].Source
	for _, record := range []struct{ original, artifact string }{{"owner.json", "source-owner.json"}, {"source.json", "source-prepared.json"}} {
		raw, _, err := readRootfulM5HistoryFile(filepath.Join(identity.SourceRoot, "object-"+source.Owner.Token, record.original))
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5WorkspaceBytes(t, filepath.Join(identity.RunRoot, record.artifact), raw)
	}
	var rw, ro rootfulM5WorkspaceEvidence
	if !t.Run("rw_persistence_and_daemon_reopen", func(t *testing.T) {
		rw = runRootfulM5WorkspaceAttempt(t, ctx, h, manager, identity, layout, source, "rw", nil)
		if err := h.Stop(ctx); err != nil {
			t.Fatal(err)
		}
		store, err := workspace.NewFileStore(identity.SourceRoot)
		if err != nil {
			t.Fatal(err)
		}
		request := workspace.Request{WorkspaceID: source.WorkspaceID, Spec: domain.WorkspaceSpec{SandboxID: "sandbox-m5w", UID: 65532, GID: 65532}, Owner: source.Owner, Fingerprint: snapshot.Workspaces[0].Fingerprint}
		inspectErr := store.Inspect(ctx, request, source)
		closeErr := store.Close()
		if err := errors.Join(inspectErr, closeErr); err != nil {
			t.Fatal(err)
		}
		assertRootfulM5WorkspaceContent(t, identity.SourceRoot, source)
		payload, err := os.ReadFile(filepath.Join(identity.SourceRoot, "object-"+source.Owner.Token, "data", "payload.bin"))
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5WorkspaceBytes(t, filepath.Join(identity.RunRoot, "source-content.raw"), payload)
		writeRootfulM5WorkspaceJSON(t, filepath.Join(identity.RunRoot, "source-reopened.json"), source)
		if err := h.Start(ctx); err != nil {
			t.Fatal(err)
		}
		captureRootfulM5WorkspaceState(t, h, identity.RunRoot, "source-reopened")
	}) {
		return
	}
	if !t.Run("next_attempt_readonly_and_reopen", func(t *testing.T) {
		ro = runRootfulM5WorkspaceAttempt(t, ctx, h, manager, identity, layout, source, "ro", &rw)
	}) {
		return
	}
	if !t.Run("exact_final_cleanup", func(t *testing.T) {
		finishRootfulM5Workspace(t, ctx, h, manager, identity, source, []rootfulM5WorkspaceEvidence{rw, ro})
	}) {
		return
	}
}

// preflightRootfulM5Workspace validates actual VM and prepared filesystem roots;
// it never fixes permissions, creates roots or changes any mount propagation.
func preflightRootfulM5Workspace(t *testing.T, env rootfulTestEnvironment) rootfulM5WorkspaceEnvironment {
	t.Helper()
	v := rootfulM5WorkspaceEnvironment{WorkRoot: env.WorkRoot, CgroupRoot: env.CgroupRoot, SourceRoot: os.Getenv("MYDOCKER_ROOTFUL_WORKSPACE_ROOT"), PinRoot: os.Getenv("MYDOCKER_ROOTFUL_WORKSPACE_PIN_ROOT"), VMUUID: os.Getenv("MYDOCKER_WORKSPACE_VM_UUID"), Candidate: os.Getenv("MYDOCKER_WORKSPACE_CANDIDATE_COMMIT"), RunID: os.Getenv("MYDOCKER_WORKSPACE_RUN_ID"), EnvironmentID: os.Getenv("MYDOCKER_WORKSPACE_ENVIRONMENT_ID")}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(v.VMUUID) || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(v.Candidate) {
		t.Fatal("explicit canonical VM UUID and candidate commit required")
	}
	for _, id := range []string{v.RunID, v.EnvironmentID} {
		if !regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,127}$`).MatchString(id) {
			t.Fatal("explicit canonical run/environment IDs required")
		}
	}
	v.RunRoot = filepath.Join(env.WorkRoot, "m5wa-run-"+v.RunID)
	if len(filepath.Join(v.RunRoot, "workspace", "socket", "api.sock")) >= 108 {
		t.Fatal("run ID exceeds the real UDS path limit")
	}
	for _, p := range []string{v.RunRoot, filepath.Join(env.WorkRoot, "r5w"), filepath.Join(env.WorkRoot, "i5w")} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("fresh authority %s is not absent: %v", p, err)
		}
	}
	if v.SourceRoot == v.PinRoot {
		t.Fatal("source and pin roots must be disjoint")
	}
	for _, p := range []string{v.SourceRoot, v.PinRoot} {
		if filepath.Clean(p) != p || filepath.Dir(p) != env.WorkRoot || p == env.Rootfs || p == env.Shim || p == v.RunRoot || p == filepath.Join(env.WorkRoot, "r5w") || p == filepath.Join(env.WorkRoot, "i5w") {
			t.Fatal("Workspace roots must be separate direct children of the marked work root")
		}
		if err := requireNoSymlinkTraversal(p, "Workspace operator root"); err != nil {
			t.Fatal(err)
		}
		if err := requireRootfulM4BDirectoryEmpty(p); err != nil {
			t.Fatal(err)
		}
		id := readRootfulM5WorkspaceIdentity(t, p)
		if id.Mode != unix.S_IFDIR|0700 || id.UID != 0 || id.GID != 0 {
			t.Fatal("Workspace operator roots must be root-owned 0700")
		}
		var fs unix.Statfs_t
		if err := unix.Statfs(p, &fs); err != nil || fs.Type != unix.EXT4_SUPER_MAGIC {
			t.Fatalf("Workspace root must be ext4: %s %v", p, err)
		}
	}
	v.Source = readRootfulM5WorkspaceIdentity(t, v.SourceRoot)
	v.Pin = readRootfulM5WorkspaceIdentity(t, v.PinRoot)
	v.MountInfo = readRootfulM5WorkspaceText(t, "/proc/thread-self/mountinfo")
	mounts := parseRootfulM5WorkspaceMountInfo(t, v.MountInfo)
	sourceMounts := 0
	for _, m := range mounts {
		if m.id == v.Source.MountID {
			sourceMounts++
			if m.device != v.Source.Device || m.fs != "ext4" || !(m.target == "/" || v.SourceRoot == m.target || strings.HasPrefix(v.SourceRoot, m.target+"/")) || !rootfulM5WorkspaceHas(m.options, "rw") {
				t.Fatal("source root statx is not bound to its actual writable ext4 mount")
			}
		}
	}
	if sourceMounts != 1 {
		t.Fatal("source root lacks one exact live mount identity")
	}
	pin := rootfulM5WorkspaceMountAt(t, mounts, v.PinRoot)
	parent := readRootfulM5WorkspaceIdentity(t, env.WorkRoot)
	if pin.id != v.Pin.MountID || pin.fs != "ext4" || len(pin.optional) != 0 || parent.MountID == v.Pin.MountID || !rootfulM5WorkspaceHas(pin.options, "rw") {
		t.Fatal("pin root is not the exact independent private writable ext4 mountpoint")
	}
	for _, m := range mounts {
		if strings.HasPrefix(m.target, v.PinRoot+"/") || strings.HasPrefix(m.target, v.SourceRoot+"/") {
			t.Fatal("Workspace operator roots contain nested mounts")
		}
	}
	readRootfulM5WorkspaceVM(t, &v)
	command := exec.Command("git", "rev-parse", "HEAD")
	actual, err := command.Output()
	if err != nil || strings.TrimSpace(string(actual)) != v.Candidate {
		t.Fatalf("actual source commit differs: %v", err)
	}
	return v
}

// readRootfulM5WorkspaceVM rereads actual DMI and boot identity; env declarations
// cannot substitute for a fresh QEMU/KVM guest and the exact UUID.
func readRootfulM5WorkspaceVM(t *testing.T, v *rootfulM5WorkspaceEnvironment) {
	t.Helper()
	v.DMIVendor = readRootfulM5WorkspaceText(t, "/sys/class/dmi/id/sys_vendor")
	v.DMIProduct = readRootfulM5WorkspaceText(t, "/sys/class/dmi/id/product_name")
	v.DMIUUID = readRootfulM5WorkspaceText(t, "/sys/class/dmi/id/product_uuid")
	v.BootID = strings.TrimSpace(readRootfulM5WorkspaceText(t, "/proc/sys/kernel/random/boot_id"))
	if strings.ToLower(strings.TrimSpace(v.DMIUUID)) != v.VMUUID || !strings.Contains(strings.ToLower(v.DMIVendor), "qemu") || !strings.Contains(strings.ToLower(v.DMIProduct), "standard pc") || !regexp.MustCompile(`^[0-9a-f-]{36}$`).MatchString(v.BootID) {
		t.Fatal("actual KVM DMI/boot identity differs from declared acceptance VM")
	}
}

// readRootfulM5WorkspaceText reads a complete bounded proc/sysfs inventory and
// propagates read/close errors instead of treating partial data as absence.
func readRootfulM5WorkspaceText(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, (16<<20)+1))
	if err := errors.Join(readErr, f.Close()); err != nil || len(raw) == 0 || len(raw) > 16<<20 || raw[len(raw)-1] != '\n' {
		t.Fatalf("incomplete readback %s: %v", path, err)
	}
	return string(raw)
}

// readRootfulM5WorkspaceIdentity compares fstat with two statx mount-ID variants
// on one held O_PATH FD, retaining errors including a failed final close.
func readRootfulM5WorkspaceIdentity(t *testing.T, path string) rootfulM5WorkspaceIdentity {
	t.Helper()
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	var x, u unix.Statx_t
	err = unix.Fstat(fd, &st)
	mask := unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_INO | unix.STATX_MNT_ID
	err = errors.Join(err, unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, mask, &x), unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, 0x4000, &u))
	err = errors.Join(err, unix.Close(fd))
	if err != nil || x.Mask&uint32(mask) != uint32(mask) || u.Mask&0x4000 == 0 || x.Mnt_id == 0 || u.Mnt_id == 0 || x.Ino != st.Ino || unix.Mkdev(x.Dev_major, x.Dev_minor) != uint64(st.Dev) || uint32(x.Mode) != st.Mode || x.Uid != st.Uid || x.Gid != st.Gid {
		t.Fatalf("incomplete or drifting FD identity %s: %v", path, err)
	}
	return rootfulM5WorkspaceIdentity{uint64(st.Dev), st.Ino, x.Mnt_id, u.Mnt_id, st.Mode, st.Uid, st.Gid}
}

// rootfulM5WorkspaceMount retains the complete fields needed to reject stacked,
// propagated, incorrectly sourced or incorrectly restricted attachments.
type rootfulM5WorkspaceMount struct {
	id, parent, device       uint64
	root, target, fs, source string
	options, optional, super []string
}

// parseRootfulM5WorkspaceMountInfo validates full record framing and uniqueness;
// policy is applied separately to the independently expected exact mount.
func parseRootfulM5WorkspaceMountInfo(t *testing.T, raw string) []rootfulM5WorkspaceMount {
	t.Helper()
	if len(raw) == 0 || len(raw) > 16<<20 || !strings.HasSuffix(raw, "\n") {
		t.Fatal("incomplete mountinfo")
	}
	seen := map[uint64]bool{}
	out := []rootfulM5WorkspaceMount{}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		f := strings.Fields(line)
		sep := -1
		for i, s := range f {
			if s == "-" {
				if sep != -1 {
					t.Fatal("multiple mountinfo separators")
				}
				sep = i
			}
		}
		if sep < 6 || len(f) != sep+4 {
			t.Fatal("invalid mountinfo framing")
		}
		id, e := strconv.ParseUint(f[0], 10, 64)
		parent, pe := strconv.ParseUint(f[1], 10, 64)
		dev := strings.Split(f[2], ":")
		if len(dev) != 2 {
			t.Fatal("invalid mount device")
		}
		major, me := strconv.ParseUint(dev[0], 10, 32)
		minor, ne := strconv.ParseUint(dev[1], 10, 32)
		if e != nil || pe != nil || me != nil || ne != nil || id == 0 || parent == 0 || seen[id] {
			t.Fatal("invalid or duplicate mount ID")
		}
		seen[id] = true
		decode := func(s string) string {
			var result strings.Builder
			for i := 0; i < len(s); i++ {
				if s[i] != '\\' {
					result.WriteByte(s[i])
					continue
				}
				if i+3 >= len(s) {
					t.Fatal("truncated mountinfo escape")
				}
				v, ok := map[string]byte{"040": ' ', "011": '\t', "012": '\n', "134": '\\'}[s[i+1:i+4]]
				if !ok {
					t.Fatal("unknown mountinfo escape")
				}
				result.WriteByte(v)
				i += 3
			}
			return result.String()
		}
		out = append(out, rootfulM5WorkspaceMount{id, parent, unix.Mkdev(uint32(major), uint32(minor)), decode(f[3]), decode(f[4]), f[sep+1], decode(f[sep+2]), strings.Split(f[5], ","), append([]string(nil), f[6:sep]...), strings.Split(f[sep+3], ",")})
	}
	return out
}

// rootfulM5WorkspaceMountAt requires one exact target; a stacked target is an
// error even if one hidden mount would have matched the desired policy.
func rootfulM5WorkspaceMountAt(t *testing.T, mounts []rootfulM5WorkspaceMount, path string) rootfulM5WorkspaceMount {
	t.Helper()
	var result rootfulM5WorkspaceMount
	count := 0
	for _, m := range mounts {
		if m.target == path {
			result = m
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly one mount at %s, got %d", path, count)
	}
	return result
}

// rootfulM5WorkspaceHas performs exact option membership without substring
// matches that could mistake noexec or a value-bearing option for exec.
func rootfulM5WorkspaceHas(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// writeRootfulM5WorkspaceBytes durably retains a new evidence artifact with
// exclusive creation; observations never overwrite earlier phase evidence.
func writeRootfulM5WorkspaceBytes(t *testing.T, path string, raw []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, writeErr := f.Write(raw)
	if n != len(raw) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(d.Sync(), d.Close()); err != nil {
		t.Fatal(err)
	}
}

// writeRootfulM5WorkspaceJSON preserves actual structured observations alongside
// raw authoritative files, using the same exclusive durable artifact policy.
func writeRootfulM5WorkspaceJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceBytes(t, path, append(raw, '\n'))
}

// captureRootfulM5WorkspaceState reads one current checksummed snapshot and
// preserves those exact bytes without opening another FileStore writer.
func captureRootfulM5WorkspaceState(t *testing.T, h *rootfulDaemonHarness, runRoot, label string) rootfulM5WorkspaceSnapshot {
	t.Helper()
	raw, _, err := readRootfulM5HistoryFile(h.config.statePath)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := decodeRootfulCurrentState(raw)
	if err != nil {
		t.Fatal(err)
	}
	var out rootfulM5WorkspaceSnapshot
	for _, field := range []struct {
		name string
		dst  any
	}{{"sandboxes", &out.Sandboxes}, {"container_attempts", &out.Pairs}, {"workspaces", &out.Workspaces}, {"workspace_attachments", &out.Leases}} {
		if err := strictjson.Decode(fields[field.name], field.dst); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range out.Workspaces {
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range out.Leases {
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	writeRootfulM5WorkspaceBytes(t, filepath.Join(runRoot, label+"-state.json"), raw)
	return out
}

// runRootfulM5WorkspaceAttempt exercises public lifecycle, exact replay and a
// daemon reopen, then proves the Attempt inverse leaves the persistent source.
func runRootfulM5WorkspaceAttempt(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, manager *cgroupv2.Manager, env rootfulM5WorkspaceEnvironment, layout rootfulM4BLayout, source ownership.WorkspaceSourceAuthority, mode string, previous *rootfulM5WorkspaceEvidence) rootfulM5WorkspaceEvidence {
	t.Helper()
	item := &rootfulM5DevptsAttempt{sandbox: "sandbox-m5w", container: "container-m5w-" + mode, attempt: "attempt-m5w-" + mode, ops: rootfulScenarioOperations("m5w-" + mode)}
	item.ops.createSandbox = "op-m5w-create-sandbox"
	item.request = v1.CreateContainerRequest{ContainerID: item.container, AttemptID: item.attempt, ImageDigest: layout.ManifestDigest, Process: v1.ProcessSpec{Argv: []string{rootfulM4BProbePath, mode}, WorkingDirectory: "/", Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}, Workspace: &v1.WorkspaceAttachmentSpec{WorkspaceID: "workspace-m5w", Mode: mode}}
	created, err := h.Client().CreateContainer(ctx, item.ops.createContainer, item.sandbox, item.request)
	if err != nil || created.Container.Status.Phase != "created" || !reflect.DeepEqual(created.Container.Spec.Workspace, item.request.Workspace) {
		t.Fatalf("create exact Workspace Attempt: %+v %v", created, err)
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(env.RunRoot, mode+"-created.json"), created)
	evidence := captureRootfulM5WorkspaceEvidence(t, ctx, h, item, env, source, "created")
	if previous != nil {
		// The earlier Attempt has no surviving namespace references. Its freed
		// inode may be reused; independence is bound to the new owner and effects.
		if evidence.Lease.Source != previous.Lease.Source || evidence.Lease.Owner == previous.Lease.Owner || evidence.Pin.UniqueMountID == previous.Pin.UniqueMountID || evidence.Runtime.Bundle.RootFS.Path == previous.Runtime.Bundle.RootFS.Path || evidence.Runtime.Bundle.RootFS.SnapshotKey == previous.Runtime.Bundle.RootFS.SnapshotKey {
			t.Fatal("next Attempt did not retain source while acquiring independent rootfs authority")
		}
		if err := h.Stop(ctx); err != nil {
			t.Fatal(err)
		}
		if err := h.Start(ctx); err != nil {
			t.Fatal(err)
		}
		after := captureRootfulM5WorkspaceEvidence(t, ctx, h, item, env, source, "reopened")
		assertRootfulM5WorkspaceSameEvidence(t, evidence, after)
	}
	started, err := startM5Container(ctx, h.Client().StartContainer, item.ops.startContainer, item.container, t.Logf)
	if err != nil || started.Container.Status.Phase != "running" {
		t.Fatalf("start Workspace probe: %+v %v", started, err)
	}
	logs := waitRootfulM5WorkspaceFacts(t, ctx, h.Client(), item.container, item.attempt)
	facts := parseRootfulM5WorkspaceFacts(t, logs, mode, evidence)
	writeRootfulM5WorkspaceJSON(t, filepath.Join(env.RunRoot, mode+"-probe.json"), facts)
	writeRootfulM5WorkspaceBytes(t, filepath.Join(env.RunRoot, mode+"-stdout.raw"), logs)
	assertRootfulM5WorkspaceContent(t, env.SourceRoot, source)
	replayed, err := h.Client().CreateContainer(ctx, item.ops.createContainer, item.sandbox, item.request)
	if err != nil || !reflect.DeepEqual(replayed, created) {
		t.Fatalf("exact Create replay changed response: %v", err)
	}
	if _, err := startM5Container(ctx, h.Client().StartContainer, item.ops.startContainer, item.container, t.Logf); err != nil {
		t.Fatal(err)
	}
	after := captureRootfulM5WorkspaceEvidence(t, ctx, h, item, env, source, "replay")
	assertRootfulM5WorkspaceSameEvidence(t, evidence, after)
	if mode == "rw" {
		if err := h.Stop(ctx); err != nil {
			t.Fatal(err)
		}
		if err := h.Start(ctx); err != nil {
			t.Fatal(err)
		}
		after = captureRootfulM5WorkspaceEvidence(t, ctx, h, item, env, source, "reopened")
		assertRootfulM5WorkspaceSameEvidence(t, evidence, after)
	}
	observed, err := h.Client().GetContainer(ctx, item.container)
	if err != nil || observed.Container.Status.Phase != "running" {
		t.Fatalf("reopen lost live Attempt: %+v %v", observed, err)
	}
	if actual := collectRootfulLogs(t, h.Client(), item.container, item.attempt); !bytes.Equal(logs, actual) {
		t.Fatal("replay or reopen reran the fixed probe or changed its raw output")
	}
	policy := v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}
	killed, err := killM5Container(ctx, h.Client().KillContainer, h.Client().WaitContainer, item.ops.killContainer, item.container, item.attempt, policy, t.Logf)
	if err != nil || killed.Container.Status.Phase != "stopped" || killed.Container.Status.Outcome.Presence != "captured" || killed.Container.Status.Outcome.Signal != "SIGTERM" {
		t.Fatalf("kill Workspace workload: %+v %v", killed, err)
	}
	waited, err := h.Client().WaitContainer(ctx, item.container, item.attempt, 10000)
	if err != nil || !waited.Satisfied {
		t.Fatalf("exact Attempt wait: %+v %v", waited, err)
	}
	complete, err := h.Client().GetLogCompletion(ctx, item.container, item.attempt)
	if err != nil || complete.State != v1.LogCompletionComplete || complete.Completion == nil || complete.Completion.StdoutBytes != uint64(len(logs)) || complete.Completion.StderrBytes != 0 {
		t.Fatalf("Workspace raw output lacks exact completion: %+v %v", complete, err)
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(env.RunRoot, mode+"-wait.json"), waited)
	writeRootfulM5WorkspaceJSON(t, filepath.Join(env.RunRoot, mode+"-completion.json"), complete)
	captureRootfulM5WorkspaceLogs(t, ctx, h, item, env.RunRoot, logs, complete)
	if _, err := h.Client().DeleteContainer(ctx, item.ops.deleteContainer, item.container); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Client().DeleteContainer(ctx, item.ops.deleteContainer, item.container); err != nil {
		t.Fatalf("exact Delete replay: %v", err)
	}
	if _, err := h.Client().GetContainer(ctx, item.container); clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Fatalf("deleted Container remains: %v", err)
	}
	snapshot := captureRootfulM5WorkspaceState(t, h, env.RunRoot, mode+"-deleted")
	var released *state.WorkspaceAttachmentRecord
	for i := range snapshot.Leases {
		if snapshot.Leases[i].AttemptID == domain.AttemptID(item.attempt) {
			released = &snapshot.Leases[i]
		}
	}
	if len(snapshot.Pairs) != 0 || released == nil || released.State != state.WorkspaceLeaseReleased || released.Release == nil || released.Kernel == nil || released.Kernel.MountAbsent == nil || released.Kernel.PinAbsent == nil || released.Source != source {
		t.Fatal("delete lacks independently checkpointed mount/pin absence and released lease")
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(env.RunRoot, mode+"-cleanup.json"), map[string]any{"lease": released, "backend": readRootfulM5WorkspaceBackend(t, env.PinRoot, *released, true)})
	if err := requireRootfulM5ProcessAbsent("/proc", evidence.Runtime.Processes[0]); err != nil {
		t.Fatal(err)
	}
	if err := requireRootfulM5NamespacesUnreferenced(ctx, "/proc", evidence.Runtime.Namespaces[:2]); err != nil {
		t.Fatal(err)
	}
	attemptPath, err := manager.AttemptPath(domain.SandboxID(item.sandbox), domain.AttemptID(item.attempt))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{attemptPath, filepath.Join(env.PinRoot, evidence.Lease.Kernel.PinIntent.PinKey), evidence.Runtime.Bundle.RootFS.Path, filepath.Join(h.config.imageRoot, "snapshots", rootfulM4BOpaquePathKey(evidence.Runtime.Bundle.RootFS.SnapshotKey)), filepath.Join(h.config.runtimeRoot, "bundles", "published", rootfulM4BOpaquePathKey(item.attempt))} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("retired Attempt resource remains at %s: %v", p, err)
		}
	}
	assertRootfulM5WorkspaceNoChildMounts(t, env)
	ready, err := h.Client().GetWorkspace(ctx, "workspace-m5w")
	if err != nil || ready.Workspace.Phase != "ready" {
		t.Fatalf("Attempt deletion removed persistent Workspace: %+v %v", ready, err)
	}
	assertRootfulM5WorkspaceContent(t, env.SourceRoot, source)
	assertRootfulOperationEvents(t, h.Client(), []string{item.ops.createContainer, item.ops.startContainer, item.ops.killContainer, item.ops.deleteContainer})
	t.Logf("M5_WORKSPACE_ATTEMPT %s %s", mode, mustRootfulM5JSON(t, facts))
	return evidence
}

// waitRootfulM5WorkspaceFacts uses the ordinary-tested public paging observer
// under one deadline before parsing facts or restarting the daemon.
func waitRootfulM5WorkspaceFacts(t *testing.T, parent context.Context, client *clientapi.Client, containerID, attemptID string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, rootfulM5RequestTimeout)
	defer cancel()
	payload, err := readWorkspaceFacts(ctx, client, containerID, attemptID)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// assertRootfulM5WorkspaceSameEvidence compares immutable effects through replay
// and reopen while allowing ordinary lifecycle revision/state progression.
func assertRootfulM5WorkspaceSameEvidence(t *testing.T, before, after rootfulM5WorkspaceEvidence) {
	t.Helper()
	if !reflect.DeepEqual(before.Runtime, after.Runtime) || before.Pin != after.Pin || !reflect.DeepEqual(before.Backend, after.Backend) || !reflect.DeepEqual(before.Lease.Binding(), after.Lease.Binding()) || !reflect.DeepEqual(before.Lease.Pin, after.Lease.Pin) || !reflect.DeepEqual(before.Lease.Mount, after.Lease.Mount) || !reflect.DeepEqual(before.Lease.Kernel, after.Lease.Kernel) {
		t.Fatal("replay/reopen changed immutable workspace mount, pin, ACK or owner authority")
	}
}

// assertRootfulM5WorkspaceContent independently reads source bytes from its
// trusted recorded owner path; payload content never authorizes source deletion.
func assertRootfulM5WorkspaceContent(t *testing.T, root string, source ownership.WorkspaceSourceAuthority) {
	t.Helper()
	path := filepath.Join(root, "object-"+source.Owner.Token, "data", "payload.bin")
	if err := requireNoSymlinkTraversal(path, "Workspace source payload"); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	info, statErr := f.Stat()
	raw, readErr := io.ReadAll(io.LimitReader(f, 8194))
	closeErr := f.Close()
	if err := errors.Join(statErr, readErr, closeErr); err != nil || !info.Mode().IsRegular() || !bytes.Equal(raw, rootfulM5WorkspacePayload()) {
		t.Fatalf("persistent source byte readback differs: %v", err)
	}
}

// rootfulM5WorkspacePayload independently defines the binary fixture including
// NUL and non-UTF8 bytes; string transcoding cannot pass its equality check.
func rootfulM5WorkspacePayload() []byte {
	out := make([]byte, 8193)
	for i := range out {
		out[i] = byte(i*31 + 7)
	}
	return out
}

// rootfulM5WorkspaceBackendRecord mirrors the private append-only wire solely
// for independent hash and real-effect binding checks; it cannot create receipts.
type rootfulM5WorkspaceBackendRecord struct {
	Schema      uint32                                `json:"schema_version"`
	Phase       string                                `json:"phase"`
	Pin         provider.WorkspacePinRequest          `json:"pin"`
	Root        rootfulM5WorkspaceBackendIdentity     `json:"root"`
	Previous    string                                `json:"previous"`
	Cgroup      *provider.WorkspaceCgroupIdentity     `json:"cgroup,omitempty"`
	Leaf        *rootfulM5WorkspaceBackendIdentity    `json:"leaf,omitempty"`
	Tree        *rootfulM5WorkspaceBackendIdentity    `json:"tree,omitempty"`
	Mount       *provider.WorkspaceMountRequest       `json:"mount,omitempty"`
	Receipt     *ownership.Receipt                    `json:"receipt,omitempty"`
	Cleanup     *provider.WorkspaceCleanupRequest     `json:"cleanup,omitempty"`
	MountAbsent *ownership.WorkspaceMountAbsenceProof `json:"mount_absent,omitempty"`
	PinAbsent   *ownership.WorkspacePinAbsenceProof   `json:"pin_absent,omitempty"`
	Checksum    string                                `json:"checksum"`
}

// readRootfulM5WorkspaceBackend preserves every required raw phase and verifies
// checksums, provenance, prior-phase links and the state's independent receipts.
func readRootfulM5WorkspaceBackend(t *testing.T, root string, lease state.WorkspaceAttachmentRecord, cleanup bool) map[string]json.RawMessage {
	t.Helper()
	if lease.Kernel == nil || lease.Kernel.PinIntent == nil || lease.Pin == nil || lease.Mount == nil {
		t.Fatal("attached lease lacks kernel authority")
	}
	phases := []string{"pin-prepared", "pin", "mount-prepared", "mount"}
	if cleanup {
		phases = append(phases, "cleanup", "mount-absent", "pin-absent")
	}
	rawRecords := map[string]json.RawMessage{}
	records := map[string]rootfulM5WorkspaceBackendRecord{}
	for _, phase := range phases {
		raw, _, err := readRootfulM5HistoryFile(filepath.Join(root, lease.Kernel.PinIntent.PinKey+"."+phase+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var r rootfulM5WorkspaceBackendRecord
		if err := strictjson.Decode(raw, &r); err != nil {
			t.Fatal(err)
		}
		assertRootfulM5WorkspaceRawFields(t, raw, r)
		original := r.Checksum
		r.Checksum = ""
		canonical, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(canonical)
		r.Checksum = original
		if original != hex.EncodeToString(hash[:]) || r.Schema != 1 || r.Phase != phase || r.Pin.Intent != *lease.Kernel.PinIntent || !reflect.DeepEqual(r.Pin.Plan.Binding, lease.Binding()) {
			t.Fatal("backend raw phase checksum/authority differs")
		}
		if err := r.Pin.Validate(); err != nil {
			t.Fatal(err)
		}
		prior := map[string]string{"pin": "pin-prepared", "mount-prepared": "pin-prepared", "mount": "mount-prepared", "mount-absent": "cleanup", "pin-absent": "mount-absent"}[phase]
		if prior == "" && r.Previous != "" || prior != "" && r.Previous != records[prior].Checksum {
			t.Fatal("backend durable phase chain differs")
		}
		records[phase] = r
		rawRecords[phase] = append(json.RawMessage(nil), raw...)
	}
	p, m := records["pin-prepared"], records["mount-prepared"]
	if p.Tree == nil || p.Leaf == nil || p.Cgroup == nil || p.Cgroup.Validate() != nil || p.Tree.Device != lease.Kernel.PinIntent.TargetMountNamespace.Device || p.Tree.Inode != lease.Kernel.PinIntent.TargetMountNamespace.Inode || p.Tree.Magic != unix.NSFS_MAGIC || p.Tree.UniqueMountID == 0 || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(p.Root.UUID) || p.Root.Magic != unix.EXT4_SUPER_MAGIC {
		t.Fatal("pin preparation lacks actual namespace/cgroup/filesystem realization")
	}
	if m.Tree == nil || m.Mount == nil || m.Mount.Validate() != nil || m.Mount.Intent != *lease.Kernel.MountIntent || validateRootfulM5WorkspaceDetachedTree(*m.Tree, lease.Source) != nil {
		t.Fatal("mount preparation lacks actual source/rootfs realization")
	}
	for _, pair := range []struct {
		phase, prepared string
		receipt         *ownership.Receipt
	}{{"pin", "pin-prepared", lease.Pin}, {"mount", "mount-prepared", lease.Mount}} {
		r := records[pair.phase]
		digest, err := ownership.EvidenceDigest(records[pair.prepared])
		if err != nil || r.Receipt == nil || !provider.SameWorkspaceKernelReceipt(*r.Receipt, *pair.receipt) || digest != pair.receipt.EvidenceSHA256 {
			t.Fatalf("backend component differs from durable %s receipt: %v", pair.phase, err)
		}
	}
	if cleanup {
		c, a, b := records["cleanup"], records["mount-absent"], records["pin-absent"]
		if c.Cleanup == nil || c.Cleanup.Validate() != nil || a.MountAbsent == nil || b.PinAbsent == nil || !reflect.DeepEqual(a.MountAbsent, lease.Kernel.MountAbsent) || !reflect.DeepEqual(b.PinAbsent, lease.Kernel.PinAbsent) || a.MountAbsent.Method != ownership.WorkspaceMountNamespaceReadback || b.PinAbsent.Method != "inventory_readback" {
			t.Fatal("cleanup lacks same-boot actual mount-before-pin absence evidence")
		}
	}
	return rawRecords
}

// assertRootfulM5WorkspaceRawFields compares the complete semantic JSON shape
// with the typed wire, rejecting omitted/null zero-valued observations.
func assertRootfulM5WorkspaceRawFields(t *testing.T, raw []byte, value any) {
	t.Helper()
	canonical, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	for _, p := range []struct {
		raw []byte
		dst *any
	}{{raw, &a}, {canonical, &b}} {
		d := json.NewDecoder(bytes.NewReader(p.raw))
		d.UseNumber()
		if err := d.Decode(p.dst); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("raw observation omitted or nullified required fields")
	}
}

// captureRootfulM5WorkspaceEvidence joins real pin kernel readback to the raw
// backend phases and actual init ACK, and closes all borrowed handles before return.
func captureRootfulM5WorkspaceEvidence(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, item *rootfulM5DevptsAttempt, env rootfulM5WorkspaceEnvironment, source ownership.WorkspaceSourceAuthority, label string) rootfulM5WorkspaceEvidence {
	t.Helper()
	prefix := item.request.Workspace.Mode + "-" + label
	s := captureRootfulM5WorkspaceState(t, h, env.RunRoot, prefix)
	if len(s.Pairs) != 1 || len(s.Sandboxes) != 1 || len(s.Workspaces) != 1 || s.Workspaces[0].Source == nil || *s.Workspaces[0].Source != source {
		t.Fatal("unexpected live state graph")
	}
	pair, sandbox := s.Pairs[0], s.Sandboxes[0]
	if string(pair.ContainerAttempt.Container.ID) != item.container || string(pair.ContainerAttempt.Attempt.ID) != item.attempt || string(sandbox.Sandbox.ID) != item.sandbox || pair.CreateBinding == nil {
		t.Fatal("state exact Attempt/create binding missing")
	}
	if err := pair.ContainerAttempt.Validate(); err != nil {
		t.Fatal(err)
	}
	binding, err := state.NewContainerCreateBinding(pair.ContainerAttempt, operation.OperationID(item.ops.createContainer), pair.CreateBinding.RequestFingerprint)
	if err != nil || binding != *pair.CreateBinding {
		t.Fatalf("immutable create binding mismatch: %v", err)
	}
	spec := pair.ContainerAttempt.Container.Spec
	if spec.Workspace == nil || string(spec.Workspace.WorkspaceID) != "workspace-m5w" || string(spec.Workspace.Mode) != item.request.Workspace.Mode || spec.ImageDigest != item.request.ImageDigest || spec.RootfsView != nil || !reflect.DeepEqual(spec.Process.Security, rootfulM5DomainSecurity(item.request.Process.Security)) {
		t.Fatal("public immutable Workspace/image/security intent was dropped")
	}
	var lease *state.WorkspaceAttachmentRecord
	for i := range s.Leases {
		if s.Leases[i].AttemptID == domain.AttemptID(item.attempt) {
			if lease != nil {
				t.Fatal("duplicate lease")
			}
			lease = &s.Leases[i]
		}
	}
	if lease == nil || lease.State != state.WorkspaceLeaseAttached || lease.Source != source || lease.Kernel == nil || lease.Kernel.MountIntent == nil {
		t.Fatal("Created lacks exact attached lease")
	}
	out := rootfulM5WorkspaceEvidence{Lease: lease.Clone(), Backend: readRootfulM5WorkspaceBackend(t, env.PinRoot, *lease, false)}
	out.Runtime = captureRootfulM5WorkspaceRuntime(t, ctx, h, item, pair, sandbox, *lease, label)
	var prepared rootfulM5WorkspaceBackendRecord
	if err := strictjson.Decode(out.Backend["mount-prepared"], &prepared); err != nil || !reflect.DeepEqual(prepared.Mount.Evidence, *out.Runtime.ACK.Workspace) {
		t.Fatalf("actual ACK was dropped or replaced before mount: %v", err)
	}
	pinPath := filepath.Join(env.PinRoot, lease.Kernel.PinIntent.PinKey)
	out.Pin = readRootfulM5WorkspaceIdentity(t, pinPath)
	var p rootfulM5WorkspaceBackendRecord
	if err := strictjson.Decode(out.Backend["pin-prepared"], &p); err != nil {
		t.Fatal(err)
	}
	if p.Root.Device != env.Pin.Device || p.Root.Inode != env.Pin.Inode || p.Root.MountID != env.Pin.MountID || p.Root.UniqueMountID != env.Pin.UniqueMountID || p.Root.Mode != env.Pin.Mode || p.Root.UID != env.Pin.UID || p.Root.GID != env.Pin.GID {
		t.Fatal("backend prepared root differs from exact preflight operator pin mount")
	}
	if out.Pin.Device != p.Tree.Device || out.Pin.Inode != p.Tree.Inode || out.Pin.MountID != p.Tree.MountID || out.Pin.UniqueMountID != p.Tree.UniqueMountID {
		t.Fatal("actual nsfs pin identity differs from pre-move realization")
	}
	out.HostMountInfo = readRootfulM5WorkspaceText(t, "/proc/thread-self/mountinfo")
	m := rootfulM5WorkspaceMountAt(t, parseRootfulM5WorkspaceMountInfo(t, out.HostMountInfo), pinPath)
	if m.id != out.Pin.MountID || m.device != out.Pin.Device || m.fs != "nsfs" || len(m.optional) != 0 || m.root != "mnt:["+strconv.FormatUint(out.Pin.Inode, 10)+"]" || !rootfulM5WorkspaceHas(m.options, "rw") || rootfulM5WorkspaceHas(m.options, "ro") {
		t.Fatal("actual private pin mountinfo differs")
	}
	for _, option := range []string{"nodev", "nosuid", "noexec"} {
		if !rootfulM5WorkspaceHas(m.options, option) {
			t.Fatal("pin restrictions missing")
		}
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(env.RunRoot, prefix+"-evidence.json"), out)
	if label == "created" {
		raw, _, err := readRootfulM5HistoryFile(filepath.Join(h.config.runtimeRoot, "bundles", "published", rootfulM4BOpaquePathKey(item.attempt), "bundle.json"))
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5WorkspaceBytes(t, filepath.Join(env.RunRoot, item.request.Workspace.Mode+"-bundle.json"), raw)
	}
	return out
}

// parseRootfulM5WorkspaceFacts independently verifies exact source bytes and
// actual kernel restrictions, including all five RO failures being EROFS.
func parseRootfulM5WorkspaceFacts(t *testing.T, logs []byte, mode string, e rootfulM5WorkspaceEvidence) rootfulM5WorkspaceFacts {
	t.Helper()
	if bytes.Count(logs, []byte(rootfulM5WorkspaceMarker)) != 1 || !bytes.HasPrefix(logs, []byte(rootfulM5WorkspaceMarker)) || !bytes.HasSuffix(logs, []byte{'\n'}) {
		t.Fatal("probe lacks one complete raw facts record")
	}
	raw := bytes.TrimSuffix(logs[len(rootfulM5WorkspaceMarker):], []byte{'\n'})
	var f rootfulM5WorkspaceFacts
	if err := strictjson.Decode(raw, &f); err != nil {
		t.Fatal(err)
	}
	assertRootfulM5WorkspaceRawFields(t, raw, f)
	hash := sha256.Sum256(rootfulM5WorkspacePayload())
	if f.Mode != mode || f.UID != 65532 || f.GID != 65532 || f.Groups == nil || len(f.Groups) != 0 || f.Namespace != e.Lease.Kernel.PinIntent.TargetMountNamespace || !f.UpperIsolated || !bytes.Equal(f.Payload, rootfulM5WorkspacePayload()) || f.PayloadSHA256 != hex.EncodeToString(hash[:]) {
		t.Fatal("non-root ownership, namespace, private upper or binary persistence proof differs")
	}
	root := e.Runtime.ACK.Workspace.Root
	if f.Root.Device != unix.Mkdev(root.DeviceMajor, root.DeviceMinor) || f.Root.Inode != root.Inode || f.Root.MountID != root.MountID || f.Root.Mode != root.Mode || f.Root.UID != root.UID || f.Root.GID != root.GID || f.Root.UniqueMountID == 0 {
		t.Fatal("probe root does not match independent pre-attachment ACK")
	}
	var prepared rootfulM5WorkspaceBackendRecord
	if err := strictjson.Decode(e.Backend["mount-prepared"], &prepared); err != nil {
		t.Fatal(err)
	}
	actual := f.Workspace
	tree := prepared.Tree
	if actual.Device != tree.Device || actual.Inode != tree.Inode || actual.MountID != tree.MountID || actual.UniqueMountID != tree.UniqueMountID || actual.Mode != tree.Mode || actual.UID != tree.UID || actual.GID != tree.GID {
		t.Fatal("probe target differs from actual detached source realization")
	}
	mounts := parseRootfulM5WorkspaceMountInfo(t, f.MountInfo)
	m := rootfulM5WorkspaceMountAt(t, mounts, "/workspace")
	if m.id != actual.MountID || m.device != actual.Device || m.fs != "ext4" || len(m.optional) != 0 || !rootfulM5WorkspaceHas(m.options, mode) || rootfulM5WorkspaceHas(m.options, map[string]string{"rw": "ro", "ro": "rw"}[mode]) {
		t.Fatal("actual Workspace mount mode/source/propagation differs")
	}
	rootMount := rootfulM5WorkspaceMountAt(t, mounts, "/")
	if rootMount.id != f.Root.MountID || rootMount.device != f.Root.Device || rootMount.fs != "overlay" || len(rootMount.optional) != 0 || m.parent != rootMount.id {
		t.Fatal("Workspace is not a direct private attachment in the independently observed overlay root")
	}
	for _, option := range []string{"nodev", "nosuid"} {
		if !rootfulM5WorkspaceHas(m.options, option) {
			t.Fatal("Workspace mandatory mount restrictions missing")
		}
	}
	for _, entry := range mounts {
		if strings.HasPrefix(entry.target, "/workspace/") {
			t.Fatal("Workspace contains unexpected nested mounts")
		}
	}
	if mode == "rw" {
		if f.Denials == nil || len(f.Denials) != 0 {
			t.Fatal("RW reported invented denials")
		}
	} else {
		if len(f.Denials) != 5 {
			t.Fatal("RO did not execute every mutation syscall")
		}
		for _, name := range []string{"open_write", "truncate", "rename", "link", "create"} {
			if f.Denials[name] != int(unix.EROFS) {
				t.Fatalf("RO %s was not actual EROFS", name)
			}
		}
	}
	return f
}

// captureRootfulM5WorkspaceLogs retains actual public pages after verified
// completion and checks their final cursor, sequences and bytes against the seal.
func captureRootfulM5WorkspaceLogs(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, item *rootfulM5DevptsAttempt, root string, expected []byte, complete v1.LogCompletionResponse) {
	t.Helper()
	pages := []v1.LogListResponse{}
	cursor := v1.LogCursor("")
	var stdout, stderr []byte
	var outSeq, errSeq uint64
	for len(pages) < 4096 {
		page, err := readWorkspaceLogPage(ctx, h.Client(), item.container, item.attempt, cursor)
		if err != nil {
			t.Fatal(err)
		}
		pages = append(pages, page)
		for _, frame := range page.Frames {
			switch frame.Stream {
			case "stdout":
				outSeq++
				if frame.Sequence != outSeq {
					t.Fatal("stdout sequence gap")
				}
				stdout = append(stdout, frame.Payload...)
			case "stderr":
				errSeq++
				if frame.Sequence != errSeq {
					t.Fatal("stderr sequence gap")
				}
				stderr = append(stderr, frame.Payload...)
			default:
				t.Fatal("unknown raw stream")
			}
		}
		cursor = page.NextCursor
		if !page.HasMore {
			if cursor != complete.Completion.FinalCursor || outSeq != complete.Completion.StdoutSequence || errSeq != complete.Completion.StderrSequence || uint64(len(stdout)) != complete.Completion.StdoutBytes || uint64(len(stderr)) != complete.Completion.StderrBytes || !bytes.Equal(stdout, expected) || len(stderr) != 0 {
				t.Fatal("public log pages differ from exact completion or fixed probe stdout")
			}
			writeRootfulM5WorkspaceJSON(t, filepath.Join(root, item.request.Workspace.Mode+"-pages.json"), pages)
			writeRootfulM5WorkspaceBytes(t, filepath.Join(root, item.request.Workspace.Mode+"-stderr.raw"), stderr)
			return
		}
	}
	t.Fatal("fixed probe log pages exceed bounded inventory")
}

// assertRootfulM5WorkspaceNoChildMounts checks every mount at or below the full
// marked work root after inverse; only the exact prepared pin-root mount may remain.
func assertRootfulM5WorkspaceNoChildMounts(t *testing.T, env rootfulM5WorkspaceEnvironment) {
	t.Helper()
	mounts := parseRootfulM5WorkspaceMountInfo(t, readRootfulM5WorkspaceText(t, "/proc/thread-self/mountinfo"))
	for _, m := range mounts {
		if (m.target == env.WorkRoot || strings.HasPrefix(m.target, env.WorkRoot+"/")) && m.target != env.PinRoot {
			t.Fatalf("unexpected mount remains under the complete work root at %s", m.target)
		}
	}
	m := rootfulM5WorkspaceMountAt(t, mounts, env.PinRoot)
	baseline := rootfulM5WorkspaceMountAt(t, parseRootfulM5WorkspaceMountInfo(t, env.MountInfo), env.PinRoot)
	if !reflect.DeepEqual(m, baseline) || m.id != env.Pin.MountID || m.fs != "ext4" || len(m.optional) != 0 || readRootfulM5WorkspaceIdentity(t, env.PinRoot) != env.Pin || readRootfulM5WorkspaceIdentity(t, env.SourceRoot) != env.Source {
		t.Fatal("operator roots changed during Workspace lifecycle")
	}
}

// finishRootfulM5Workspace deletes persistent data only through its public
// operation, then verifies retained history, all inverses and a final daemon reopen.
func finishRootfulM5Workspace(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, manager *cgroupv2.Manager, env rootfulM5WorkspaceEnvironment, source ownership.WorkspaceSourceAuthority, attempts []rootfulM5WorkspaceEvidence) {
	t.Helper()
	deleted, err := h.Client().DeleteWorkspace(ctx, "op-m5w-delete-workspace", "workspace-m5w")
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(env.RunRoot, "workspace-deleted.json"), deleted)
	if _, err := h.Client().DeleteWorkspace(ctx, "op-m5w-delete-workspace", "workspace-m5w"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Client().GetWorkspace(ctx, "workspace-m5w"); clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Fatalf("deleted Workspace remains: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(env.SourceRoot, "object-"+source.Owner.Token)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted source still exists: %v", err)
	}
	entries, err := os.ReadDir(env.SourceRoot)
	if err != nil || len(entries) != 1 || entries[0].Name() != "delete-"+source.Owner.Token+".json" {
		t.Fatalf("source final inventory is not the exact retained deletion journal: %v", err)
	}
	deleteRaw, _, err := readRootfulM5HistoryFile(filepath.Join(env.SourceRoot, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceBytes(t, filepath.Join(env.RunRoot, "source-delete-journal.json"), deleteRaw)
	if _, err := h.Client().StopSandbox(ctx, "op-m5w-stop-sandbox", "sandbox-m5w"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Client().DeleteSandbox(ctx, "op-m5w-delete-sandbox", "sandbox-m5w"); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.Start(ctx); err != nil {
		t.Fatalf("reopen after all public inverses: %v", err)
	}
	if _, err := h.Client().DeleteWorkspace(ctx, "op-m5w-delete-workspace", "workspace-m5w"); err != nil {
		t.Fatalf("deleted source replay after reopen: %v", err)
	}
	listed, err := h.Client().ListSandboxes(ctx)
	if err != nil || len(listed.Sandboxes) != 0 {
		t.Fatalf("final public Sandbox inventory: %+v %v", listed, err)
	}
	s := captureRootfulM5WorkspaceState(t, h, env.RunRoot, "final")
	if len(s.Sandboxes) != 0 || len(s.Pairs) != 0 || len(s.Workspaces) != 0 || len(s.Leases) != 2 {
		t.Fatal("final state did not retain exactly two released leases and no active resource")
	}
	expectedPins := map[string]bool{}
	for _, lease := range s.Leases {
		if lease.State != state.WorkspaceLeaseReleased || lease.Kernel == nil || lease.Kernel.MountAbsent == nil || lease.Kernel.PinAbsent == nil {
			t.Fatal("final state has unreleased kernel effects")
		}
		for _, phase := range []string{"pin-prepared", "pin", "mount-prepared", "mount", "cleanup", "mount-absent", "pin-absent"} {
			expectedPins[lease.Kernel.PinIntent.PinKey+"."+phase+".json"] = true
		}
	}
	entries, err = os.ReadDir(env.PinRoot)
	if err != nil || len(entries) != len(expectedPins) {
		t.Fatalf("pin inventory does not contain exactly fourteen durable histories: %v", err)
	}
	for _, entry := range entries {
		if !expectedPins[entry.Name()] {
			t.Fatalf("foreign or active pin artifact %s", entry.Name())
		}
		if _, _, err := readRootfulM5HistoryFile(filepath.Join(env.PinRoot, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range attempts {
		assertRootfulCgroupsAbsent(t, manager, "sandbox-m5w", string(e.Lease.AttemptID))
		for _, p := range e.Runtime.Processes {
			if err := requireRootfulM5ProcessAbsent("/proc", p); err != nil {
				t.Fatal(err)
			}
		}
		if err := requireRootfulM5NamespacesUnreferenced(ctx, "/proc", e.Runtime.Namespaces); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{filepath.Join(h.config.imageRoot, "snapshots"), filepath.Join(h.config.imageRoot, ".staging"), filepath.Join(h.config.imageRoot, "unpacked", ".staging"), filepath.Join(h.config.runtimeRoot, "mounts", "targets"), filepath.Join(h.config.runtimeRoot, "mounts", "intents"), filepath.Join(h.config.runtimeRoot, "bundles", "published"), filepath.Join(h.config.runtimeRoot, "bundles", "staging")} {
		if err := requireRootfulM4BDirectoryEmpty(p); err != nil {
			t.Fatal(err)
		}
	}
	assertRootfulOperationEvents(t, h.Client(), []string{"op-m5w-import", "op-m5w-create-sandbox", "op-m5w-create-workspace", "op-m5w-delete-workspace", "op-m5w-stop-sandbox", "op-m5w-delete-sandbox"})
	assertRootfulM5WorkspaceNoChildMounts(t, env)
	if err := requireEmptyRootfulCgroupRoot(env.CgroupRoot); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(h.config.socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("daemon socket remained after clean stop: %v", err)
	}
	after := env
	readRootfulM5WorkspaceVM(t, &after)
	if after != env {
		t.Fatal("actual VM/boot identity changed during acceptance")
	}
	after.MountInfo = readRootfulM5WorkspaceText(t, "/proc/thread-self/mountinfo")
	writeRootfulM5WorkspaceJSON(t, filepath.Join(env.RunRoot, "environment-final.json"), after)
	writeRootfulM5WorkspaceJSON(t, filepath.Join(env.RunRoot, "summary.json"), map[string]any{"scope": rootfulM5WorkspaceScope, "workspace_count": 1, "attempt_count": 2, "scenario_names": []string{"rw_persistence_and_daemon_reopen", "next_attempt_readonly_and_reopen", "exact_final_cleanup"}, "m5_complete": false, "hostile_workload_ready": false, "performance_claim": false, "reboot_verified": false, "fault_matrix_verified": false, "source": source, "released_leases": s.Leases})
	t.Log("M5_WORKSPACE_FINAL_CLEAN " + rootfulM5WorkspaceScope)
}

// compileRootfulM5WorkspaceProbe builds only fixed trusted source; the resulting
// test asset is executed later solely by the opted-in image-backed Attempt.
func compileRootfulM5WorkspaceProbe(t *testing.T, root string) string {
	t.Helper()
	source := filepath.Join(root, "m5-workspace-probe.go")
	binary := filepath.Join(root, "m5-workspace-probe")
	writeRootfulM5WorkspaceBytes(t, source, []byte(rootfulM5WorkspaceProbeSource))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-buildid=", "-o", binary, source)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "CGO_ENABLED=") && !strings.HasPrefix(entry, "GOTOOLCHAIN=") {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("compile fixed Workspace probe: %v: %s", err, output)
	}
	if err := os.Chmod(binary, 0755); err != nil {
		t.Fatal(err)
	}
	if err := requireRootOwnedRegular(binary, true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	a, b := sha256.Sum256([]byte(rootfulM5WorkspaceProbeSource)), sha256.Sum256(raw)
	writeRootfulM5WorkspaceJSON(t, filepath.Join(root, "probe-hashes.json"), map[string]string{"source_sha256": hex.EncodeToString(a[:]), "binary_sha256": hex.EncodeToString(b[:])})
	return binary
}

// writeRootfulM5WorkspaceLayout creates a deterministic static probe image with
// a writable /tmp upper test directory and no OCI USER override or host source path.
func writeRootfulM5WorkspaceLayout(t *testing.T, root, probe string) rootfulM4BLayout {
	t.Helper()
	layoutRoot := filepath.Join(root, "workspace-layout")
	blobRoot := filepath.Join(layoutRoot, "blobs", "sha256")
	for _, path := range []string{layoutRoot, filepath.Join(layoutRoot, "blobs"), blobRoot} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	binary, err := os.ReadFile(probe)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range []struct {
		name string
		mode int64
		kind byte
		body []byte
	}{{"bin", 0755, tar.TypeDir, nil}, {"etc", 0755, tar.TypeDir, nil}, {"tmp", 0777, tar.TypeDir, nil}, {strings.TrimPrefix(rootfulM4BProbePath, "/"), 0755, tar.TypeReg, binary}, {"etc/resolv.conf", 0644, tar.TypeReg, []byte("# managed Workspace fixture\n")}} {
		if err := tw.WriteHeader(&tar.Header{Name: entry.name, Mode: entry.mode, Typeflag: entry.kind, Size: int64(len(entry.body)), Uid: 0, Gid: 0, ModTime: time.Unix(1, 0).UTC()}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	diff := rootfulM4BDigest(buf.Bytes())
	layer := writeRootfulM4BBlob(t, blobRoot, imagepkg.MediaTypeLayerTar, buf.Bytes())
	configRaw, err := json.Marshal(imagepkg.Config{Architecture: "amd64", OS: "linux", RootFS: imagepkg.ConfigRootFS{Type: "layers", DiffIDs: []string{diff}}, Process: imagepkg.ConfigProcess{Entrypoint: []string{rootfulM4BProbePath}, WorkingDir: "/"}})
	if err != nil {
		t.Fatal(err)
	}
	config := writeRootfulM4BBlob(t, blobRoot, imagepkg.MediaTypeImageConfig, configRaw)
	manifestRaw, err := json.Marshal(imagepkg.Manifest{SchemaVersion: 2, MediaType: imagepkg.MediaTypeImageManifest, Config: config, Layers: []imagepkg.Descriptor{layer}})
	if err != nil {
		t.Fatal(err)
	}
	manifest := writeRootfulM4BBlob(t, blobRoot, imagepkg.MediaTypeImageManifest, manifestRaw)
	index, err := json.Marshal(imagepkg.Index{SchemaVersion: 2, Manifests: []imagepkg.Descriptor{manifest}})
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceBytes(t, filepath.Join(layoutRoot, "index.json"), index)
	writeRootfulM5WorkspaceBytes(t, filepath.Join(layoutRoot, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`))
	return rootfulM4BLayout{Root: layoutRoot, ManifestDigest: manifest.Digest, DiffID: diff}
}

// rootfulM5WorkspaceProbeSource is an inert test asset until the public Start.
// It performs no host setup, namespace entry, mount mutation or process discovery.
const rootfulM5WorkspaceProbeSource = `package main
import("bytes";"crypto/sha256";"encoding/hex";"encoding/json";"errors";"fmt";"io";"os";"time";"golang.org/x/sys/unix")
type identity struct {Device uint64 ` + "`json:\"device\"`" + `; Inode uint64 ` + "`json:\"inode\"`" + `;MountID uint64 ` + "`json:\"mount_id\"`" + `;UniqueMountID uint64 ` + "`json:\"unique_mount_id\"`" + `;Mode uint32 ` + "`json:\"mode\"`" + `;UID uint32 ` + "`json:\"uid\"`" + `;GID uint32 ` + "`json:\"gid\"`" + `}
type namespace struct {Device uint64 ` + "`json:\"device\"`" + `;Inode uint64 ` + "`json:\"inode\"`" + `}
type facts struct {Mode string ` + "`json:\"mode\"`" + `;UID uint32 ` + "`json:\"uid\"`" + `;GID uint32 ` + "`json:\"gid\"`" + `;Groups []int ` + "`json:\"groups\"`" + `;Namespace namespace ` + "`json:\"namespace\"`" + `;Root identity ` + "`json:\"root\"`" + `;Workspace identity ` + "`json:\"workspace\"`" + `;MountInfo string ` + "`json:\"mountinfo\"`" + `;Payload []byte ` + "`json:\"payload\"`" + `;PayloadSHA256 string ` + "`json:\"payload_sha256\"`" + `;UpperIsolated bool ` + "`json:\"upper_isolated\"`" + `;Denials map[string]int ` + "`json:\"denials\"`" + `}
// must stops before the success marker on any ambiguous or failed operation.
func must(err error){if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(90)}}
// observe binds both mount-ID variants to the same held path descriptor.
func observe(path string) identity {fd,e:=unix.Open(path,unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW,0);must(e);var s unix.Stat_t;var x,u unix.Statx_t;must(unix.Fstat(fd,&s));mask:=unix.STATX_TYPE|unix.STATX_MODE|unix.STATX_UID|unix.STATX_GID|unix.STATX_INO|unix.STATX_MNT_ID;must(unix.Statx(fd,"",unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW,mask,&x));must(unix.Statx(fd,"",unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW,0x4000,&u));must(unix.Close(fd));if x.Mask&uint32(mask)!=uint32(mask)||u.Mask&0x4000==0||x.Mnt_id==0||u.Mnt_id==0||x.Ino!=s.Ino||unix.Mkdev(x.Dev_major,x.Dev_minor)!=uint64(s.Dev){must(errors.New("incomplete statx"))};return identity{uint64(s.Dev),s.Ino,x.Mnt_id,u.Mnt_id,s.Mode,s.Uid,s.Gid}}
// durable writes a new file, synchronizes it and closes it before publication.
func durable(path string,payload []byte){f,e:=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);must(e);n,e:=f.Write(payload);if n!=len(payload){e=errors.Join(e,io.ErrShortWrite)};must(errors.Join(e,f.Sync(),f.Close()))}
// denied requires the filesystem's EROFS result, not an unrelated permission denial.
func denied(name string,e error,out map[string]int){if !errors.Is(e,unix.EROFS){must(fmt.Errorf("%s expected EROFS, got %v",name,e))};out[name]=int(unix.EROFS)}
// main proves fixed non-root RW durability or RO syscall behavior, then waits
// for public SIGTERM so daemon reopen observes the same live Attempt.
func main(){if len(os.Args)!=2||(os.Args[1]!="rw"&&os.Args[1]!="ro"){must(errors.New("fixed mode required"))};if os.Getuid()!=65532||os.Getgid()!=65532{must(errors.New("wrong numeric identity"))};groups,e:=os.Getgroups();must(e);if len(groups)!=0{must(errors.New("supplementary groups present"))};groups=[]int{};payload:=make([]byte,8193);for i:=range payload{payload[i]=byte(i*31+7)};if _,e:=os.Lstat("/tmp/attempt-only.bin");!errors.Is(e,os.ErrNotExist){must(fmt.Errorf("fresh upper marker exists: %v",e))};denials:=map[string]int{}
if os.Args[1]=="rw"{durable("/workspace/payload.tmp",payload);must(os.Rename("/workspace/payload.tmp","/workspace/payload.bin"));d,e:=os.Open("/workspace");must(e);must(errors.Join(d.Sync(),d.Close()));durable("/tmp/attempt-only.bin",[]byte("rw upper only\n"))}else{before,e:=os.ReadFile("/workspace/payload.bin");must(e);if !bytes.Equal(before,payload){must(errors.New("persistent bytes changed"))};f,e:=os.OpenFile("/workspace/payload.bin",os.O_WRONLY,0);if f!=nil{must(f.Close())};denied("open_write",e,denials);denied("truncate",os.Truncate("/workspace/payload.bin",0),denials);denied("rename",os.Rename("/workspace/payload.bin","/workspace/renamed.bin"),denials);denied("link",os.Link("/workspace/payload.bin","/workspace/linked.bin"),denials);f,e=os.OpenFile("/workspace/new.bin",os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);if f!=nil{must(f.Close())};denied("create",e,denials)}
actual,e:=os.ReadFile("/workspace/payload.bin");must(e);if !bytes.Equal(actual,payload){must(errors.New("final binary payload differs"))};var ns unix.Stat_t;must(unix.Stat("/proc/self/ns/mnt",&ns));mounts,e:=os.ReadFile("/proc/self/mountinfo");must(e);if len(mounts)==0||len(mounts)>16<<20||mounts[len(mounts)-1]!='\n'{must(errors.New("incomplete mountinfo"))};hash:=sha256.Sum256(actual);f:=facts{os.Args[1],uint32(os.Getuid()),uint32(os.Getgid()),groups,namespace{uint64(ns.Dev),ns.Ino},observe("/"),observe("/workspace"),string(mounts),actual,hex.EncodeToString(hash[:]),true,denials};raw,e:=json.Marshal(f);must(e);_,e=os.Stdout.Write(append(append([]byte("M5_WORKSPACE_FACTS "),raw...),'\n'));must(e);for{time.Sleep(time.Second)}}
`

// captureRootfulM5WorkspaceRuntime independently authenticates config, bundle,
// process namespaces and actual ACK v3 against immutable v12 lease authority.
func captureRootfulM5WorkspaceRuntime(t *testing.T, ctx context.Context, harness *rootfulDaemonHarness, item *rootfulM5DevptsAttempt, pair state.ContainerAttemptRecord, sandbox state.SandboxRecord, lease state.WorkspaceAttachmentRecord, label string) rootfulM5DevptsEvidence {
	t.Helper()
	init := rootfulM5DevptsReceipt(t, pair.HostResources, ownership.KindInitProcess)
	keeper := rootfulM5DevptsReceipt(t, sandbox.HostResources, ownership.KindKeeperProcess)
	root := rootfulM5DevptsReceipt(t, pair.HostResources, ownership.KindRootfsMount)
	ownedBundle := rootfulM5DevptsReceipt(t, pair.HostResources, ownership.KindBundle)
	containerOwner, err := ownership.NewOwnerKey(operation.OperationID(item.ops.createContainer), operation.Target{Kind: operation.TargetContainer, ID: item.container}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	sandboxOwner, err := ownership.NewOwnerKey(operation.OperationID(item.ops.createSandbox), operation.Target{Kind: operation.TargetSandbox, ID: item.sandbox}, domain.InitialGeneration)
	if err != nil || keeper.Owner != sandboxOwner || init.Owner != containerOwner || root.Owner != containerOwner || ownedBundle.Owner != containerOwner {
		t.Fatalf("receipt inventory differs from public create owners: %v", err)
	}
	if root.Attributes["attempt_id"] != item.attempt || root.Attributes["sandbox_id"] != item.sandbox ||
		ownedBundle.Attributes["attempt_id"] != item.attempt || ownedBundle.Attributes["image_digest"] != item.request.ImageDigest ||
		root.Attributes["source_id"] != ownedBundle.Attributes["rootfs_source_id"] || root.Attributes["process_evidence"] != init.Attributes["process_evidence"] {
		t.Fatal("rootfs/bundle/init receipts lost exact Attempt, source or image binding")
	}
	result := rootfulM5DevptsEvidence{BundleReceipt: ownedBundle, RootfsReceipt: root}
	for _, receipt := range []ownership.Receipt{init, keeper} {
		ownerRoot := filepath.Join(harness.config.runtimeRoot, "owners", receipt.Owner.Token)
		config, err := shim.LoadRuntimeConfig(filepath.Join(ownerRoot, "shim.json"))
		if err != nil || config.Owner != receipt.Owner {
			t.Fatalf("runtime config owner: %v", err)
		}
		configDigest, err := shim.RuntimeConfigEvidence(config)
		if err != nil || configDigest != config.WrapperEvidence || config.WrapperEvidence != receipt.Attributes["wrapper_evidence_sha256"] {
			t.Fatalf("runtime receipt/config evidence: %v", err)
		}
		launchBytes, _, err := readRootfulM5HistoryFile(filepath.Join(ownerRoot, "launch.json"))
		if err != nil {
			t.Fatal(err)
		}
		launch, err := decodeRootfulM5Launch(launchBytes, config)
		if err != nil {
			t.Fatal(err)
		}
		var retained isolation.ProcessEvidence
		if err := strictjson.Decode([]byte(receipt.Attributes["process_evidence"]), &retained); err != nil || retained != *launch.ProcessEvidence {
			t.Fatalf("persisted process/journal mismatch: %v", err)
		}
		result.Processes = append(result.Processes, retained)
		kinds := []isolation.NamespaceType{isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork}
		if receipt.Kind == ownership.KindInitProcess {
			result.Config = config
			kinds = []isolation.NamespaceType{isolation.NamespacePID, isolation.NamespaceMount}
		}
		namespaces, err := captureRootfulM5Namespaces(ctx, retained, kinds)
		if err != nil {
			t.Fatal(err)
		}
		result.Namespaces = append(result.Namespaces, namespaces...)
	}
	path := filepath.Join(harness.config.runtimeRoot, "bundles", "published", rootfulM4BOpaquePathKey(item.attempt), "bundle.json")
	encodedBundle, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := strictjson.Decode(encodedBundle, &result.Bundle); err != nil {
		t.Fatal(err)
	}
	if err := result.Bundle.Validate(); err != nil {
		t.Fatal(err)
	}
	componentDigest, err := ownership.EvidenceDigest(struct {
		SchemaVersion uint32             `json:"schema_version"`
		Owner         ownership.OwnerKey `json:"owner"`
		Kind          ownership.Kind     `json:"kind"`
		LocalID       string             `json:"local_id"`
		Attributes    map[string]string  `json:"attributes"`
		Component     any                `json:"component"`
	}{ownership.SchemaVersion, ownedBundle.Owner, ownedBundle.Kind, ownedBundle.LocalID, ownedBundle.Attributes, result.Bundle})
	if err != nil || componentDigest != ownedBundle.EvidenceSHA256 {
		t.Fatalf("bundle component/receipt evidence: %v", err)
	}
	binding := lease.Binding()
	digest, err := binding.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	if result.Config.SchemaVersion != 4 || result.Bundle.SchemaVersion != 4 || result.Config.WorkspaceImageDigest != item.request.ImageDigest || result.Config.RootfsView != nil || result.Bundle.RootfsView != nil || result.Config.EffectiveRootfsView != nil || result.Bundle.EffectiveRootfsView != nil || !reflect.DeepEqual(result.Config.Workspace, binding.Clone()) || !reflect.DeepEqual(result.Bundle.Workspace, binding.Clone()) || result.Config.WorkspaceBindingSHA256 != digest || result.Bundle.WorkspaceBindingSHA256 != digest || result.Bundle.Owner.AttemptID != domain.AttemptID(item.attempt) || result.Bundle.ImageDigest != item.request.ImageDigest || !reflect.DeepEqual(result.Config.Process.Security, result.Bundle.Process.Security) || !reflect.DeepEqual(result.Config.Process.Security, pair.ContainerAttempt.Container.Spec.Process.Security) {
		t.Fatal("v4 state/bundle/config Workspace/security/image binding differs")
	}
	result.Request = shim.RootfsRequest{SchemaVersion: shim.WorkspaceRootfsRequestVersion, SourceID: ownedBundle.Attributes["rootfs_source_id"], Source: isolation.RootfsConfig{AllowedRoot: result.Bundle.RootFS.ManagedRoot, Rootfs: result.Bundle.RootFS.Path}, DNS: append([]string(nil), sandbox.Sandbox.Spec.DNS...), PIDNamespaceInode: result.Namespaces[0].Inode, MountNamespaceInode: result.Namespaces[1].Inode, ConfigurationSHA256: root.Attributes["configuration_sha256"], Workspace: binding.Clone(), WorkspaceBindingSHA256: digest, BundleEvidenceSHA256: ownedBundle.EvidenceSHA256}
	if err := result.Request.Validate(); err != nil {
		t.Fatal(err)
	}
	handle, err := isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), result.Processes[0])
	if err != nil {
		t.Fatal(err)
	}
	control := shim.ControlRequest{SchemaVersion: shim.SchemaVersion, RequestID: "workspace-inspect-" + label, Owner: init.Owner, Action: shim.ActionInspect}
	response, peer, callErr := shim.DoControlWithExpectedPeer(ctx, result.Config.ControlSocket, result.Processes[0].PID, control)
	verifyErr := handle.Verify(ctx)
	closeErr := handle.Close()
	if err := errors.Join(callErr, verifyErr, closeErr); err != nil {
		t.Fatal(err)
	}
	if err := response.Validate(); err != nil || response.Error != nil || response.RequestID != control.RequestID || peer != result.Processes[0].PID || response.Observation == nil || response.Observation.Owner != init.Owner || response.Observation.WrapperEvidence != result.Config.WrapperEvidence || response.Observation.Rootfs == nil {
		t.Fatalf("authenticated rootfs inspection: %+v %v", response, err)
	}
	result.ACK = response.Observation.Rootfs.Clone()
	if err := result.ACK.ValidateFor(result.Request); err != nil || result.ACK.EvidenceSHA256 != root.Attributes["launcher_evidence_sha256"] {
		t.Fatalf("reconstructed request/ACK/persisted receipt mismatch: %v", err)
	}
	if result.ACK.Workspace == nil {
		t.Fatal("Workspace ACK lacks actual root/target evidence")
	}
	return result
}
