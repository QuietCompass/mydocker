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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	imagepkg "mydocker/internal/image"
	"mydocker/internal/iobinding"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
)

const publicIOConfigPath = "/opt/m5-public-io/native.json"
const publicIOEvidenceRoot = "/opt/m5-public-io/evidence"

// publicIONativeDisk names only the two independently prepared fixture disks;
// actual stat/sysfs/ext4 facts must agree before those names are used as evidence.
type publicIONativeDisk struct {
	Device         string `json:"device"`
	WholeDevice    string `json:"whole_device"`
	FilesystemUUID string `json:"filesystem_uuid"`
	Serial         string `json:"serial"`
}

// publicIONativeConfig binds the one-shot guest invocation and prebuilt assets.
// Fixed paths are intentionally not caller-selectable runtime capabilities.
type publicIONativeConfig struct {
	Schema        int                `json:"schema"`
	Candidate     string             `json:"candidate_commit"`
	VMUUID        string             `json:"vm_uuid"`
	BootID        string             `json:"boot_id"`
	EnvironmentID string             `json:"environment_id"`
	RunID         string             `json:"run_id"`
	DiskA         publicIONativeDisk `json:"disk_a"`
	DiskB         publicIONativeDisk `json:"disk_b"`
	EvidenceRoot  string             `json:"evidence_root"`
	ProbeSHA256   string             `json:"probe_sha256"`
	ShimSHA256    string             `json:"shim_sha256"`
}

// decodePublicIONativeConfig rejects partial/unknown fixture inputs before
// preflight. It does not authorize execution or consult the local machine.
func decodePublicIONativeConfig(raw []byte) (publicIONativeConfig, error) {
	var value publicIONativeConfig
	if len(raw) > 16384 {
		return value, errors.New("native I/O configuration exceeds bound")
	}
	if err := strictjson.Decode(raw, &value); err != nil {
		return value, err
	}
	if value.Schema != 1 || value.EvidenceRoot != publicIOEvidenceRoot || len(value.Candidate) != 40 || value.EnvironmentID == "" || len(value.EnvironmentID) > 128 || value.RunID == "" || len(value.RunID) > 128 {
		return value, errors.New("incomplete native I/O identity")
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(value.Candidate) {
		return value, errors.New("noncanonical candidate")
	}
	for _, id := range []string{value.RunID, value.EnvironmentID} {
		if !regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,127}$`).MatchString(id) {
			return value, errors.New("noncanonical fixture ID")
		}
	}
	for _, hash := range []string{value.ProbeSHA256, value.ShimSHA256} {
		if len(hash) != 64 {
			return value, errors.New("invalid asset hash")
		}
		if _, err := hex.DecodeString(hash); err != nil {
			return value, err
		}
	}
	for _, uuid := range []string{value.VMUUID, value.BootID, value.DiskA.FilesystemUUID, value.DiskB.FilesystemUUID} {
		if uuid != strings.ToLower(uuid) || len(uuid) != 36 || uuid[8] != '-' || uuid[13] != '-' || uuid[18] != '-' || uuid[23] != '-' {
			return value, errors.New("invalid fixture UUID")
		}
		decoded, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
		if err != nil || bytes.Equal(decoded, make([]byte, 16)) {
			return value, errors.New("invalid fixture UUID bytes")
		}
	}
	if value.DiskA.Device != "/dev/vdb1" || value.DiskA.WholeDevice != "/dev/vdb" || value.DiskB.Device != "/dev/vdc" || value.DiskB.WholeDevice != "/dev/vdc" || value.DiskA.Serial == "" || value.DiskB.Serial == "" || value.DiskA.Serial == value.DiskB.Serial || value.DiskA.FilesystemUUID == value.DiskB.FilesystemUUID {
		return value, errors.New("fixture requires two distinct fixed disks")
	}
	return value, nil
}

// publicIORead retains read/close errors and bounds immutable or kernel input;
// callers choose only fixed paths or names derived from validated originals.
func publicIORead(path string, limit int64) (raw []byte, resultErr error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	raw, err = io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.Join(err, errors.New("native I/O read failed or exceeded bound"))
	}
	return raw, nil
}

// publicIOHash binds exact bytes, not a mutable pathname or a claimed build.
func publicIOHash(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

// publicIOAsset checks a real root-owned regular executable before reading it;
// the guest separately records compilation provenance for the same byte digest.
func publicIOAsset(t *testing.T, path, want string) []byte {
	t.Helper()
	if err := requireNoSymlinkTraversal(path, "I/O asset"); err != nil {
		t.Fatal(err)
	}
	if err := requireRootOwnedRegular(path, true); err != nil {
		t.Fatal(err)
	}
	raw, err := publicIORead(path, 32<<20)
	if err != nil || publicIOHash(raw) != want {
		t.Fatalf("asset binding %s: %v", path, err)
	}
	return raw
}

// publicIONativeEnvironment performs read-only opt-in, guest, asset and disk
// checks before any daemon/storage operation. A declared config is not evidence.
func publicIONativeEnvironment(t *testing.T) (rootfulTestEnvironment, *cgroupv2.Manager, publicIONativeConfig, iobinding.Inventory) {
	t.Helper()
	if value := os.Getenv("MYDOCKER_PUBLIC_IO_NATIVE"); value == "" {
		t.Skip("public I/O native gate is disabled")
	} else if value != "disposable-kvm-public-io-v1" {
		t.Fatal("invalid public I/O opt-in")
	}
	if err := requireNoSymlinkTraversal(publicIOConfigPath, "native I/O config"); err != nil {
		t.Fatal(err)
	}
	if err := requireRootOwnedRegular(publicIOConfigPath, false); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(publicIOConfigPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("native config is not private 0600", err)
	}
	raw, err := publicIORead(publicIOConfigPath, 16384)
	if err != nil || publicIOHash(raw) != os.Getenv("MYDOCKER_PUBLIC_IO_CONFIG_SHA256") {
		t.Fatal("config bytes differ", err)
	}
	config, err := decodePublicIONativeConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	env, manager := preflightRootfulM5(t)
	if env.WorkRoot != "/mio" || env.Rootfs != "/mio/rootfs" || env.Shim != "/mio/bin/mydocker-shim" || env.CgroupRoot != "/sys/fs/cgroup/mydocker-rootful-test-public-io" {
		t.Fatal("native I/O fixture roots differ")
	}
	for path, want := range map[string]string{"/proc/sys/kernel/random/boot_id": config.BootID, "/sys/class/dmi/id/product_uuid": config.VMUUID} {
		actual, err := publicIORead(path, 128)
		if err != nil || strings.TrimSpace(strings.ToLower(string(actual))) != want {
			t.Fatal("guest identity differs", path, err)
		}
	}
	publicIOAsset(t, env.Shim, config.ShimSHA256)
	publicIOAsset(t, "/opt/m5-public-io/assets/io-probe", config.ProbeSHA256)
	if err := requireRootOwnedDirectory(config.EvidenceRoot, true); err != nil {
		t.Fatal(err)
	}
	if err := requireRootOwnedDirectory("/m5-io-b/p", true); err != nil {
		t.Fatal(err)
	}
	if err := requireRootfulM4BDirectoryEmpty("/m5-io-b/p"); err != nil {
		t.Fatal(err)
	}
	mounts := parseRootfulM5WorkspaceMountInfo(t, readRootfulM5WorkspaceText(t, "/proc/thread-self/mountinfo"))
	pin := rootfulM5WorkspaceMountAt(t, mounts, "/m5-io-b/p")
	identity := readRootfulM5WorkspaceIdentity(t, "/m5-io-b/p")
	if pin.id != identity.MountID || pin.fs != "ext4" || len(pin.optional) != 0 || !rootfulM5WorkspaceHas(pin.options, "rw") {
		t.Fatal("pin root lacks exact private ext4 mount")
	}
	for _, mount := range mounts {
		if strings.HasPrefix(mount.target, "/m5-io-b/p/") {
			t.Fatal("pin root contains unexpected submount")
		}
	}

	files := []*os.File{}
	sources := []iobinding.Source{}
	defer func() {
		var closeErr error
		for _, file := range files {
			closeErr = errors.Join(closeErr, file.Close())
		}
		if closeErr != nil {
			t.Fatal("original source FD close failed", closeErr)
		}
	}()
	for index, path := range []string{"/m5-io-a", "/m5-io-b"} {
		file, err := iobinding.OpenPrivateRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
		sources = append(sources, iobinding.Source{ID: []string{"a", "b"}[index], File: file})
	}
	lease, err := iobinding.Capture(context.Background(), sources)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lease.Close(); err != nil {
			t.Fatal("disk observer lease close failed", err)
		}
	}()
	inventory := lease.Inventory()
	if inventory.BootID != config.BootID || len(inventory.Sources) != 2 {
		t.Fatal("disk epoch differs")
	}
	for i, disk := range []publicIONativeDisk{config.DiskA, config.DiskB} {
		observed := inventory.Sources[i]
		var part, whole unix.Stat_t
		if err := unix.Lstat(disk.Device, &part); err != nil {
			t.Fatal(err)
		}
		if err := unix.Lstat(disk.WholeDevice, &whole); err != nil {
			t.Fatal(err)
		}
		if part.Mode&unix.S_IFMT != unix.S_IFBLK || whole.Mode&unix.S_IFMT != unix.S_IFBLK || part.Rdev != observed.Directory.Device || unix.Major(whole.Rdev) != observed.Disk.Device.Major || unix.Minor(whole.Rdev) != observed.Disk.Device.Minor || observed.Directory.FilesystemUUID != strings.ReplaceAll(disk.FilesystemUUID, "-", "") {
			t.Fatal("actual block mapping differs", disk, observed)
		}
		serial, err := publicIORead(filepath.Join(observed.Disk.SysfsPath, "serial"), 128)
		if err != nil || strings.TrimSpace(string(serial)) != disk.Serial {
			t.Fatal("actual disk serial differs", err)
		}
	}
	if err := lease.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	return env, manager, config, inventory
}

// publicIOLayout builds one fixed OCI layer with two non-root writable targets;
// it never uses the prepared-rootfs fallback or makes an arbitrary host bind.
func publicIOLayout(t *testing.T, probe []byte) rootfulM4BLayout {
	t.Helper()
	layoutRoot := "/m5-io-a/layout"
	blobRoot := layoutRoot + "/blobs/sha256"
	for _, path := range []string{layoutRoot, layoutRoot + "/blobs", blobRoot} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	var payload bytes.Buffer
	writer := tar.NewWriter(&payload)
	for _, entry := range []struct {
		name      string
		mode      int64
		uid       int
		body      []byte
		directory bool
	}{{"bin", 0755, 0, nil, true}, {"etc", 0755, 0, nil, true}, {"data", 0700, 65532, nil, true}, {"workspace", 0755, 0, nil, true}, {"bin/io-probe", 0755, 0, probe, false}, {"etc/resolv.conf", 0644, 0, []byte("# replaced by owned DNS\n"), false}} {
		header := &tar.Header{Name: entry.name, Mode: entry.mode, Uid: entry.uid, Gid: entry.uid, ModTime: time.Unix(1, 0).UTC(), Typeflag: tar.TypeReg, Size: int64(len(entry.body))}
		if entry.directory {
			header.Typeflag = tar.TypeDir
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	layer := writeRootfulM4BBlob(t, blobRoot, imagepkg.MediaTypeLayerTar, payload.Bytes())
	diff := rootfulM4BDigest(payload.Bytes())
	configRaw, err := json.Marshal(imagepkg.Config{Architecture: "amd64", OS: "linux", RootFS: imagepkg.ConfigRootFS{Type: "layers", DiffIDs: []string{diff}}, Process: imagepkg.ConfigProcess{Entrypoint: []string{"/bin/io-probe"}, WorkingDir: "/"}})
	if err != nil {
		t.Fatal(err)
	}
	configuration := writeRootfulM4BBlob(t, blobRoot, imagepkg.MediaTypeImageConfig, configRaw)
	manifestRaw, err := json.Marshal(imagepkg.Manifest{SchemaVersion: 2, MediaType: imagepkg.MediaTypeImageManifest, Config: configuration, Layers: []imagepkg.Descriptor{layer}})
	if err != nil {
		t.Fatal(err)
	}
	manifest := writeRootfulM4BBlob(t, blobRoot, imagepkg.MediaTypeImageManifest, manifestRaw)
	index, err := json.Marshal(imagepkg.Index{SchemaVersion: 2, Manifests: []imagepkg.Descriptor{manifest}})
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceBytes(t, layoutRoot+"/index.json", index)
	writeRootfulM5WorkspaceBytes(t, layoutRoot+"/oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	return rootfulM4BLayout{Root: layoutRoot, ManifestDigest: manifest.Digest, DiffID: diff}
}

// publicIOHarness routes every lifecycle call through the production UDS and
// real main wiring with separate image and runtime/Workspace backing disks.
func publicIOHarness(t *testing.T, env rootfulTestEnvironment, layout rootfulM4BLayout) *rootfulDaemonHarness {
	t.Helper()
	for _, path := range []string{"/m5-io-a/i", "/m5-io-b/r", "/m5-io-b/s", "/m5-io-b/w"} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	config := daemonConfig{statePath: "/m5-io-b/s/state.json", runtimeRoot: "/m5-io-b/r", imageRoot: "/m5-io-a/i", workspaceRoot: "/m5-io-b/w", workspacePinRoot: "/m5-io-b/p", socketPath: "/mio/api.sock", cgroupRoot: env.CgroupRoot, shimPath: env.Shim, ociLayouts: map[imagepkg.LayoutID]string{"public-io": layout.Root}, shutdown: 10 * time.Second}
	args := []string{"--state", config.statePath, "--runtime-root", config.runtimeRoot, "--image-root", config.imageRoot, "--workspace-root", config.workspaceRoot, "--workspace-pin-root", config.workspacePinRoot, "--socket", config.socketPath, "--cgroup-root", config.cgroupRoot, "--shim", config.shimPath, "--oci-layout", "public-io=" + layout.Root, "--shutdown-timeout", config.shutdown.String()}
	return &rootfulDaemonHarness{config: config, args: args, requestTimeout: 30 * time.Second}
}

// publicIOIntent reads one checksummed original state snapshot without opening
// another state writer, and validates the pair's actual persisted source graph.
func publicIOIntent(t *testing.T, h *rootfulDaemonHarness, label string) ownership.IOIntent {
	t.Helper()
	snapshot := captureRootfulM5WorkspaceState(t, h, publicIOEvidenceRoot, label)
	if len(snapshot.Pairs) != 1 || snapshot.Pairs[0].IOIntent == nil {
		t.Fatal("missing sole durable I/O intent")
	}
	record := snapshot.Pairs[0]
	if err := record.ContainerAttempt.Validate(); err != nil {
		t.Fatal(err)
	}
	intent := record.IOIntent.Clone()
	if intent.SchemaVersion != 2 || intent.RuntimeJoin == nil {
		t.Fatal("native I/O intent lacks the actual runtime original/host alias join")
	}
	if err := intent.Validate(); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(publicIOEvidenceRoot, label+"-intent.json"), intent)
	return intent
}

// publicIOControls retains the original cgroup FD while raw controls and parsed
// rows are observed, rejecting any inode, mount or policy substitution.
func publicIOControls(t *testing.T, ctx context.Context, manager *cgroupv2.Manager, intent ownership.IOIntent, label string) []cgroupv2.IOStat {
	t.Helper()
	return publicIOControlsAt(t, ctx, manager, intent, publicIOEvidenceRoot, label)
}

// publicIOControlsAt captures all four kernel limits, swap and statistics from
// the exact cgroup FD into the evidence directory of the owning guest scenario.
func publicIOControlsAt(t *testing.T, ctx context.Context, manager *cgroupv2.Manager, intent ownership.IOIntent, evidenceDir, label string) []cgroupv2.IOStat {
	t.Helper()
	path, err := manager.AttemptPath(intent.SandboxID, intent.AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "native-io-original-cgroup")
	defer func() {
		if err := file.Close(); err != nil {
			t.Fatal("original cgroup FD close failed", err)
		}
	}()
	original, err := iobinding.ReadObjectIdentity(file)
	if err != nil {
		t.Fatal(err)
	}
	expected := iobinding.ObjectIdentity{Device: intent.Cgroup.Device, Inode: intent.Cgroup.Inode, MountID: intent.Cgroup.MountID, UniqueMountID: intent.Cgroup.UniqueMountID, Mode: intent.Cgroup.Mode, UID: intent.Cgroup.UID, GID: intent.Cgroup.GID}
	if original != expected {
		t.Fatal("cgroup original differs")
	}
	raw := map[string]string{}
	for _, name := range []string{"io.max", "io.stat", "memory.swap.max", "memory.swap.current", "cgroup.procs"} {
		bytes, err := publicIORead(fmt.Sprintf("/proc/thread-self/fd/%d/%s", fd, name), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		raw[name] = string(bytes)
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(evidenceDir, label+"-controls.json"), raw)
	if raw["memory.swap.max"] != "0\n" || raw["memory.swap.current"] != "0\n" {
		t.Fatal("swap is not disabled")
	}
	rows, err := manager.ReadIOLimits(ctx, intent.SandboxID, intent.AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	devices := map[cgroupv2.IODevice]bool{}
	for _, source := range intent.Sources {
		devices[cgroupv2.IODevice{Major: source.DiskMajor, Minor: source.DiskMinor}] = true
	}
	if len(rows) != 2 || len(devices) != 2 {
		t.Fatal("I/O plan does not cover exactly two whole disks")
	}
	limits := cgroupv2.IOLimits{ReadBytesPerSecond: cgroupv2.ScalarLimit{Value: 1 << 20}, WriteBytesPerSecond: cgroupv2.ScalarLimit{Value: 1 << 20}, ReadIOPS: cgroupv2.ScalarLimit{Value: 64}, WriteIOPS: cgroupv2.ScalarLimit{Value: 64}}
	for _, row := range rows {
		if !devices[row.Device] || row.Limits != limits {
			t.Fatal("four-axis readback differs", row)
		}
		delete(devices, row.Device)
	}
	stats, err := manager.ReadIOStats(ctx, intent.SandboxID, intent.AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	after, err := iobinding.ReadObjectIdentity(file)
	if err != nil || after != original {
		t.Fatal("cgroup changed during observations", err)
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(evidenceDir, label+"-io-stat.json"), stats)
	return stats
}

// publicIOProbeFacts is a typed raw syscall report; the independent controller
// counters and original source inventory remain required before native success.
type publicIOProbeFacts struct {
	Schema int `json:"schema"`
	UID    int `json:"uid"`
	GID    int `json:"gid"`
	Files  []struct {
		Path       string `json:"path"`
		Flags      int    `json:"flags"`
		Device     uint64 `json:"device"`
		Inode      uint64 `json:"inode"`
		WriteBytes int    `json:"write_bytes"`
		WriteCalls int    `json:"write_calls"`
		ReadBytes  int    `json:"read_bytes"`
		ReadCalls  int    `json:"read_calls"`
		DataEqual  bool   `json:"data_equal"`
		Fsync      bool   `json:"fsync"`
		Closed     bool   `json:"closed"`
		Unmapped   bool   `json:"unmapped"`
		Error      string `json:"error"`
	} `json:"files"`
}

// validatePublicIOProbe rejects missing/short/direct-I/O or cleanup facts rather
// than treating a ready marker or zero process status as successful disk work.
func validatePublicIOProbe(raw []byte) (publicIOProbeFacts, error) {
	var facts publicIOProbeFacts
	if err := strictjson.Decode(raw, &facts); err != nil {
		return facts, err
	}
	if err := publicIOProbeMembers(raw); err != nil {
		return facts, err
	}
	if facts.Schema != 1 || facts.UID != 65532 || facts.GID != 65532 || len(facts.Files) != 2 {
		return facts, errors.New("invalid probe scope")
	}
	for i, file := range facts.Files {
		if file.Path != []string{"/data/io.bin", "/workspace/io.bin"}[i] || file.Flags&unix.O_DIRECT == 0 || file.Device == 0 || file.Inode == 0 || file.WriteBytes != 16*4096 || file.ReadBytes != 16*4096 || file.WriteCalls != 16 || file.ReadCalls != 16 || !file.DataEqual || !file.Fsync || !file.Closed || !file.Unmapped || file.Error != "" {
			return facts, errors.New("incomplete direct I/O syscall facts")
		}
	}
	return facts, nil
}

// publicIOProbeMembers requires every raw member, including the explicit empty
// error string, so absent/null fields cannot become successful Go zero values.
func publicIOProbeMembers(raw []byte) error {
	required := func(raw []byte, names []string) (map[string]json.RawMessage, error) {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, err
		}
		if len(fields) != len(names) {
			return nil, errors.New("probe raw member count differs")
		}
		for _, name := range names {
			value, ok := fields[name]
			if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return nil, errors.New("probe raw member missing/null")
			}
		}
		return fields, nil
	}
	fields, err := required(raw, []string{"schema", "uid", "gid", "files"})
	if err != nil {
		return err
	}
	var files []json.RawMessage
	if err := json.Unmarshal(fields["files"], &files); err != nil {
		return err
	}
	for _, file := range files {
		if _, err := required(file, []string{"path", "flags", "device", "inode", "write_bytes", "write_calls", "read_bytes", "read_calls", "data_equal", "fsync", "closed", "unmapped", "error"}); err != nil {
			return err
		}
	}
	return nil
}

// publicIOStatsDelta checks positive block work on each exact planned whole
// disk; it is an attribution/correctness assertion, never a throughput claim.
func publicIOStatsDelta(before, after []cgroupv2.IOStat, disks []cgroupv2.IODevice) error {
	old := map[cgroupv2.IODevice]cgroupv2.IOStat{}
	for _, row := range before {
		if _, ok := old[row.Device]; ok {
			return errors.New("duplicate original I/O stat row")
		}
		old[row.Device] = row
	}
	next := map[cgroupv2.IODevice]cgroupv2.IOStat{}
	for _, row := range after {
		if _, ok := next[row.Device]; ok {
			return errors.New("duplicate final I/O stat row")
		}
		next[row.Device] = row
	}
	if len(disks) != 2 {
		return errors.New("I/O work requires exactly two original disks")
	}
	seen := map[cgroupv2.IODevice]bool{}
	for _, disk := range disks {
		if seen[disk] {
			return errors.New("duplicate original work disk")
		}
		seen[disk] = true
		a, b := old[disk], next[disk]
		if b.ReadBytes < a.ReadBytes || b.WriteBytes < a.WriteBytes || b.ReadIOs < a.ReadIOs || b.WriteIOs < a.WriteIOs || b.ReadBytes-a.ReadBytes < 65536 || b.WriteBytes-a.WriteBytes < 65536 || b.ReadIOs == a.ReadIOs || b.WriteIOs == a.WriteIOs {
			return errors.New("missing per-disk read/write bytes or operations")
		}
	}
	return nil
}

// publicIOEvents reads the durable admission event through both public paging
// decoders and replays its exact Watch cursor before Start opens the workload gate.
func publicIOEvents(t *testing.T, ctx context.Context, h *rootfulDaemonHarness) {
	t.Helper()
	var token v1.ResumeToken
	var pages []v1.EventListResponse
	var admission []v1.Event
	complete := false
	for page := 0; page < 8; page++ {
		result, err := h.Client().Events(ctx, token, 500)
		if err != nil {
			t.Fatal(err)
		}
		pages = append(pages, result)
		for _, event := range result.Events {
			if event.OperationID == "op-io-create" && event.Stage == "admit_io" {
				admission = append(admission, event)
			}
		}
		if !result.HasMore {
			complete = true
			break
		}
		token = result.NextResumeToken
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/create-events.json", pages)
	if !complete || len(admission) != 1 || len(admission[0].Details) != 0 {
		t.Fatal("public admission event missing, repeated or private")
	}
	before := v1.NewResumeToken(admission[0].Sequence - 1)
	first, err := h.Client().WatchEvents(ctx, before, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := h.Client().WatchEvents(ctx, before, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/admission-watch.json", first)
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/admission-watch-replay.json", replay)
	if len(first.Events) != 1 || !reflect.DeepEqual(first.Events[0], admission[0]) || !reflect.DeepEqual(first, replay) {
		t.Fatal("public admission Watch replay differs")
	}
}

// TestNativeManagedOCIIOPublic is disabled by default. It executes the public
// managed OCI lifecycle once in the exact disposable two-disk VM, retaining raw
// source/control/API evidence. It does not certify a hostile reference domain,
// whole-cgroup persistent I/O coverage, a performance limit or full M5 completion.
func TestNativeManagedOCIIOPublic(t *testing.T) {
	env, manager, config, inventory := publicIONativeEnvironment(t)
	completed := false
	defer func() {
		writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/result.json", map[string]any{"schema": 1, "gate": "public-managed-oci-io-v1", "candidate_commit": config.Candidate, "boot_id": config.BootID, "vm_uuid": config.VMUUID, "passed": completed && !t.Failed(), "scope": "public lifecycle and two-disk four-axis exact controls with bounded O_DIRECT work", "closed_reference_domain": false, "full_m5_complete": false})
	}()
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/environment.json", config)
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/disks-before.json", inventory)
	probe := publicIOAsset(t, "/opt/m5-public-io/assets/io-probe", config.ProbeSHA256)
	layout := publicIOLayout(t, probe)
	h := publicIOHarness(t, env, layout)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := h.Stop(stop); err != nil {
			t.Error(err)
		}
	}()
	defer func() {
		if t.Failed() {
			publicIOFailureOriginals(t, h, config)
		}
	}()
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	imported, err := h.Client().ImportImage(ctx, "op-io-import", v1.ImportImageRequest{LayoutID: "public-io", Reference: "example.test/mydocker/public:io"})
	if err != nil || imported.Image.Digest != layout.ManifestDigest {
		t.Fatal("OCI import differs", err)
	}
	policy := &v1.IOPolicy{Profile: "managed-oci-io-v1", ReadBytesPerSecond: v1.IOScalar{Value: 1 << 20}, WriteBytesPerSecond: v1.IOScalar{Value: 1 << 20}, ReadIOPS: v1.IOScalar{Value: 64}, WriteIOPS: v1.IOScalar{Value: 64}}
	sandbox, err := h.Client().CreateSandbox(ctx, "op-io-sandbox", v1.CreateSandboxRequest{SandboxID: "io-sandbox", Spec: v1.SandboxSpec{Hostname: "io", Network: v1.NetworkIntent{Mode: "none"}, Resources: v1.Resources{Limits: v1.ResourceLimits{IO: policy}}}})
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/sandbox.json", sandbox)
	workspace, err := h.Client().CreateWorkspace(ctx, "op-io-workspace", "io-sandbox", v1.CreateWorkspaceRequest{WorkspaceID: "io-workspace", Spec: v1.WorkspaceSpec{UID: 65532, GID: 65532}})
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/workspace.json", workspace)
	request := v1.CreateContainerRequest{ContainerID: "io-container", AttemptID: "io-attempt", ImageDigest: layout.ManifestDigest, Process: v1.ProcessSpec{Argv: []string{"/bin/io-probe"}, WorkingDirectory: "/", Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}, RootfsView: &v1.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}, Workspace: &v1.WorkspaceAttachmentSpec{WorkspaceID: "io-workspace", Mode: "rw"}}
	created, err := h.Client().CreateContainer(ctx, "op-io-create", "io-sandbox", request)
	if err != nil || created.Container.Status.Phase != "created" {
		t.Fatal("public Create", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/created.json", created)
	publicIOEvents(t, ctx, h)
	intent := publicIOIntent(t, h, "created")
	before := publicIOControls(t, ctx, manager, intent, "created")
	for _, source := range intent.Sources {
		index := 0
		if source.Role == "runtime" || source.Role == "workspace" {
			index = 1
		}
		expected := inventory.Sources[index]
		if source.FilesystemUUID != expected.Directory.FilesystemUUID || source.DiskMajor != expected.Disk.Device.Major || source.DiskMinor != expected.Disk.Device.Minor || source.DiskSequence != expected.Disk.DiskSequence {
			t.Fatal("actual role backed by unexpected disk", source)
		}
	}
	if len(intent.Sources) != 5 {
		t.Fatal("complete lower/runtime/upper/work/Workspace sources missing")
	}
	replay, err := h.Client().CreateContainer(ctx, "op-io-create", "io-sandbox", request)
	if err != nil || !reflect.DeepEqual(replay, created) {
		t.Fatal("Create replay differs", err)
	}
	started, err := h.Client().StartContainer(ctx, "op-io-start", "io-container")
	if err != nil || started.Container.Status.Phase != "running" {
		t.Fatal("public Start", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/started.json", started)
	waitRootfulLogMarker(t, h.Client(), "io-container", "io-attempt", "MYDOCKER_PUBLIC_IO=", 30*time.Second)
	logs := collectRootfulLogs(t, h.Client(), "io-container", "io-attempt")
	writeRootfulM5WorkspaceBytes(t, publicIOEvidenceRoot+"/probe.stdout", logs)
	lines := strings.Split(strings.TrimSpace(string(logs)), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "MYDOCKER_PUBLIC_IO=") {
		t.Fatal("unexpected probe output")
	}
	facts, err := validatePublicIOProbe([]byte(strings.TrimPrefix(lines[0], "MYDOCKER_PUBLIC_IO=")))
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/probe.json", facts)
	after := publicIOControls(t, ctx, manager, intent, "running")
	disks := []cgroupv2.IODevice{inventory.Sources[0].Disk.Device, inventory.Sources[1].Disk.Device}
	if err := publicIOStatsDelta(before, after, disks); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	observed, err := h.Client().GetContainer(ctx, "io-container")
	if err != nil || observed.Container.Status.Phase != "running" || !reflect.DeepEqual(observed.Container.Spec.Limits.IO, policy) {
		t.Fatal("public reopen/Inspect differs", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/reopened.json", observed)
	if !reflect.DeepEqual(publicIOIntent(t, h, "reopened"), intent) {
		t.Fatal("reopen replaced durable original sources")
	}
	publicIOControls(t, ctx, manager, intent, "reopened")
	for {
		terminal, err := h.Client().WaitContainer(ctx, "io-container", "io-attempt", 10000)
		if err != nil {
			t.Fatal(err)
		}
		if terminal.Container.Status.Phase == "stopped" {
			if terminal.Container.Status.Outcome.ExitCode == nil || *terminal.Container.Status.Outcome.ExitCode != 0 {
				t.Fatal("probe terminal status differs")
			}
			writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/terminal.json", terminal)
			break
		}
		if err := ctx.Err(); err != nil {
			t.Fatal(err)
		}
	}
	publicIOControls(t, ctx, manager, intent, "terminal")
	deleted, err := h.Client().DeleteContainer(ctx, "op-io-delete", "io-container")
	if err != nil {
		t.Fatal("public Delete", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/deleted.json", deleted)
	id := cgroupv2.IOControlIdentity{Device: intent.Cgroup.Device, Inode: intent.Cgroup.Inode, MountID: intent.Cgroup.MountID, UniqueMountID: intent.Cgroup.UniqueMountID, Mode: intent.Cgroup.Mode, UID: intent.Cgroup.UID, GID: intent.Cgroup.GID}
	present, err := manager.ObserveOriginalIO(ctx, domain.SandboxID("io-sandbox"), domain.AttemptID("io-attempt"), intent.BootID, id)
	if err != nil || present {
		t.Fatal("original cgroup remains or unknown", err)
	}
	if _, err := h.Client().DeleteWorkspace(ctx, "op-io-delete-workspace", "io-workspace"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Client().StopSandbox(ctx, "op-io-stop-sandbox", "io-sandbox"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Client().DeleteSandbox(ctx, "op-io-delete-sandbox", "io-sandbox"); err != nil {
		t.Fatal(err)
	}
	assertRootfulCgroupsAbsent(t, manager, "io-sandbox", "io-attempt")
	finalRaw, err := publicIORead(h.config.statePath, 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := decodeRootfulCurrentState(finalRaw)
	if err != nil {
		t.Fatal(err)
	}
	var operations []state.OperationRecord
	if err := strictjson.Decode(fields["operations"], &operations); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, operation := range operations {
		if string(operation.Operation.ID) == "op-io-create" {
			found = true
			if operation.IOIntent == nil || !reflect.DeepEqual(*operation.IOIntent, intent) {
				t.Fatal("Delete lost historical I/O intent")
			}
		}
	}
	if !found {
		t.Fatal("original create history missing")
	}
	writeRootfulM5WorkspaceBytes(t, publicIOEvidenceRoot+"/deleted-state.json", finalRaw)
	completed = true
}
