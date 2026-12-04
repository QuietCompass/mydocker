//go:build linux && amd64 && mydocker_rootful

package main

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/executor"
	imagepkg "mydocker/internal/image"
	"mydocker/internal/security"
	"mydocker/internal/strictjson"
)

const executorEvidence = "/m5e/evidence"

// publicExecutorSpoolChild is the command-tree directory in the fixed image
// contract. The stream reader opens this same child of the original host leaf.
const publicExecutorSpoolChild = "application"

type publicExecutorGuest struct {
	Schema            int    `json:"schema"`
	Candidate         string `json:"candidate"`
	VMUUID            string `json:"vm_uuid"`
	BootID            string `json:"boot_id"`
	Plain             string `json:"plain"`
	Quota             string `json:"quota"`
	ExecutorSHA256    string `json:"executor_sha256"`
	ShimSHA256        string `json:"shim_sha256"`
	ParserPath        string `json:"parser_path"`
	ParserSHA256      string `json:"parser_sha256"`
	InterpreterPath   string `json:"interpreter_path"`
	InterpreterSHA256 string `json:"interpreter_sha256"`
	LibcPath          string `json:"libc_path"`
	LibcSHA256        string `json:"libc_sha256"`
}

// publicExecutorPreflight reads the disposable VM marker, independent kernel
// identifiers, two private dedicated filesystems and pinned ELF bytes before
// the test creates any mount, allocator, process or daemon state.
func publicExecutorPreflight(t *testing.T) (publicExecutorGuest, rootfulTestEnvironment, *cgroupv2.Manager, []byte) {
	t.Helper()
	switch os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_NATIVE") {
	case "":
		t.Skip("disposable public Executor gate disabled")
	case "disposable-kvm-public-executor-v1":
	default:
		t.Fatal("invalid public Executor native opt-in")
	}
	env, manager := preflightRootfulM4BStorage(t, "executor-smoke-runtime", "executor-smoke-image")
	file := "/opt/m5e/fixture.json"
	if err := requireNoSymlinkTraversal(file, "Executor guest manifest"); err != nil {
		t.Fatal(err)
	}
	if err := requireRootOwnedRegular(file, false); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(file)
	if err != nil || st.Mode().Perm()&0077 != 0 {
		t.Fatal("fixture manifest must be root-private", err)
	}
	raw, err := publicIORead(file, 64<<10)
	var config publicExecutorGuest
	if err != nil || strictjson.Decode(raw, &config) != nil || config.Schema != 1 {
		t.Fatal("invalid public Executor fixture manifest", err)
	}
	if id, err := hex.DecodeString(config.Candidate); err != nil || len(id) != 20 || hex.EncodeToString(id) != config.Candidate {
		t.Fatal("invalid candidate revision")
	}
	text := func(path string) string { return strings.TrimSpace(readRootfulM5WorkspaceText(t, path)) }
	if config.VMUUID == "" || config.BootID == "" || strings.ToLower(text("/sys/class/dmi/id/product_uuid")) != config.VMUUID || text("/proc/sys/kernel/random/boot_id") != config.BootID || text("/sys/module/apparmor/parameters/enabled") != "Y" {
		t.Fatal("original VM, boot or AppArmor differs from guest preflight")
	}
	mounts := parseRootfulM5WorkspaceMountInfo(t, readRootfulM5WorkspaceText(t, "/proc/self/mountinfo"))
	root := rootfulM5WorkspaceMountAt(t, mounts, "/")
	plain := rootfulM5WorkspaceMountAt(t, mounts, "/m5e")
	quota := rootfulM5WorkspaceMountAt(t, mounts, "/m5q")
	if root.device == plain.device || root.device == quota.device || plain.device == quota.device || !rootfulM5WorkspaceHas(quota.super, "prjquota") {
		t.Fatal("expected two separate guest ext4 filesystems, with project quota enabled on /m5q")
	}
	for _, m := range []rootfulM5WorkspaceMount{plain, quota} {
		want := config.Plain
		if m.target == "/m5q" {
			want = config.Quota
		}
		info, err := os.Lstat(m.target)
		device := fmt.Sprintf("%d:%d", unix.Major(m.device), unix.Minor(m.device))
		if err != nil || info.Mode().Perm() != 0700 || requireRootOwnedDirectory(m.target, true) != nil || device != want || m.fs != "ext4" || m.root != "/" || len(m.optional) != 0 || !rootfulM5WorkspaceHas(m.options, "rw") || rootfulM5WorkspaceHas(m.options, "noexec") {
			t.Fatal("guest mount differs", m.target, device, err)
		}
		for _, row := range mounts {
			if strings.HasPrefix(row.target, m.target+"/") {
				t.Fatal("guest mount already has children", row.target)
			}
		}
		entries, err := os.ReadDir(m.target)
		if err != nil || (len(entries) != 0 && !(len(entries) == 1 && entries[0].Name() == "lost+found" && entries[0].IsDir())) {
			t.Fatal("guest mount must be fresh", m.target, err)
		}
	}
	for _, asset := range [][2]string{{config.ParserPath, config.ParserSHA256}, {config.InterpreterPath, config.InterpreterSHA256}, {config.LibcPath, config.LibcSHA256}} {
		path, wanted := asset[0], asset[1]
		if path == config.InterpreterPath && path == "/lib64/ld-linux-x86-64.so.2" {
			// The ELF PT_INTERP string is fixed. The guest trust checks also
			// verify the immutable real inode reached through the distro alias.
			path, err = filepath.EvalSymlinks(path)
			if err != nil {
				t.Fatal(err)
			}
		}
		if requireNoSymlinkTraversal(path, "pinned compiler") != nil || requireRootOwnedRegular(path, false) != nil {
			t.Fatal("compiler object is not an original root-owned regular file", path)
		}
		data, err := publicIORead(path, 32<<20)
		if err != nil || publicIOHash(data) != wanted {
			t.Fatal("compiler object digest differs", path, err)
		}
	}
	var e []byte
	for _, asset := range [][2]string{{env.Shim, config.ShimSHA256}, {"/opt/m5e/trusted-executor", config.ExecutorSHA256}} {
		data := publicIOAsset(t, asset[0], asset[1])
		executable, err := elf.NewFile(bytes.NewReader(data))
		if err != nil || executable.Machine != elf.EM_X86_64 || executable.Class != elf.ELFCLASS64 {
			t.Fatal("invalid static Executor/actor binary", asset[0], err)
		}
		for _, p := range executable.Progs {
			if p.Type == elf.PT_INTERP {
				t.Fatal("static Executor/actor binary requires an interpreter", asset[0])
			}
		}
		if asset[0] != env.Shim {
			e = data
		}
	}
	return config, env, manager, e
}

// compiler returns the exact operator-selected toolchain whose actual inode
// contents were hashed by the guest preflight and are checked again by the actor.
func (g publicExecutorGuest) compiler() security.ExecutorAppArmorCompilerSpec {
	return security.ExecutorAppArmorCompilerSpec{ParserPath: g.ParserPath, ParserSHA256: g.ParserSHA256, InterpreterPath: g.InterpreterPath, InterpreterSHA256: g.InterpreterSHA256, LibcPath: g.LibcPath, LibcSHA256: g.LibcSHA256, WorkDirectory: "/m5e/compiler"}
}

// publicExecutorApplicationConfig encodes the image's fixed projected spool
// location, per-Attempt credentials and command policy. Only the dedicated bridge
// role opts into the fixed private control listener.
func publicExecutorApplicationConfig(token [32]byte, maxCommands, maxActive, maxMutations, maxDeadlineMS int, bridge bool) ([]byte, error) {
	config := map[string]any{
		"schema_version":    2,
		"sandbox_id":        "smoke-sandbox",
		"attempt_id":        "smoke-attempt",
		"token":             hex.EncodeToString(token[:]),
		"spool_root":        domain.ExecutorApplicationSpoolPath + "/" + publicExecutorSpoolChild,
		"spool_limit_bytes": 1 << 20,
		"max_commands":      maxCommands,
		"max_active":        maxActive,
		"max_mutations":     maxMutations,
		"base_environment":  []any{},
		"drain_timeout_ms":  2000,
	}
	if bridge {
		config["listen_address"] = publicBridgeListener
	}
	if maxDeadlineMS > 0 {
		config["max_command_deadline_ms"] = maxDeadlineMS
	}
	return json.Marshal(config)
}

// TestPublicExecutorFixtureSpoolContract checks the encoded image config against
// the exact directory the runtime owns, without creating an image or a guest.
func TestPublicExecutorFixtureSpoolContract(t *testing.T) {
	raw, err := publicExecutorApplicationConfig([32]byte{}, 2, 1, 8, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		SpoolRoot    string `json:"spool_root"`
		MaxActive    int    `json:"max_active"`
		MaxMutations int    `json:"max_mutations"`
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	if config.SpoolRoot != "/run/mydocker-executor/spool/application" ||
		filepath.Base(config.SpoolRoot) != publicExecutorSpoolChild || config.MaxActive != 1 || config.MaxMutations != 8 {
		t.Fatal("public application config disagrees with the owned command directory")
	}
}

// publicExecutorLayout builds the complete single-layer OCI layout around
// the unchanged external static application and its read-only image config.
// The application token is freshly generated and is never printed.
func publicExecutorLayout(t *testing.T, binary []byte, scenario string) (rootfulM4BLayout, executor.Artifact, string) {
	t.Helper()
	dir := "/m5e/layout"
	blob := dir + "/blobs/sha256"
	for _, name := range []string{dir, dir + "/blobs", blob} {
		if err := os.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		t.Fatal(err)
	}
	maxCommands, maxActive, maxMutations := 2, 1, 8
	if scenario == "stream-stress" {
		maxCommands, maxMutations = publicStreamRounds, publicStreamRounds*4+2
	}
	if scenario == "interactive" {
		maxActive, maxMutations = 2, 16
	}
	maxDeadlineMS := 0
	if scenario == "command-deadline" {
		maxDeadlineMS = publicCommandDeadlineMaxMS
	}
	app, err := publicExecutorApplicationConfig(token, maxCommands, maxActive, maxMutations, maxDeadlineMS, scenario == "bridge-control")
	if err != nil {
		t.Fatal(err)
	}
	argv := []string{"/bin/trusted-executor", "-runtime-abi", "-config", domain.ExecutorApplicationConfigPath}
	if scenario == "oom" {
		argv = append(argv, "-fixture-memory-sample")
	}
	if scenario == "interactive" {
		argv = append(argv, "-fixture-interactive-session")
	}
	if scenario == "workspace-io" || scenario == "workspace-crossboot-before" {
		argv = append(argv, "-fixture-workspace-io")
	}
	if scenario == "workspace-retry" {
		argv = append(argv, "-fixture-workspace-retry")
	}
	var layer bytes.Buffer
	writer := tar.NewWriter(&layer)
	add := func(name string, mode int64, typ byte, data []byte) {
		t.Helper()
		h := &tar.Header{Name: name, Mode: mode, Typeflag: typ, Size: int64(len(data)), ModTime: time.Unix(1, 0).UTC()}
		if scenario == "workspace-retry" && name == "home/retry" {
			h.Uid, h.Gid = 26000, 26000
		}
		if err := writer.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"bin", "dev", "etc", "proc", "run", "run/mydocker-executor", "run/mydocker-executor/bin"} {
		add(path, 0755, tar.TypeDir, nil)
	}
	for _, path := range []string{"run/mydocker-executor/control", "run/mydocker-executor/control/oldroot", "run/mydocker-executor/spool"} {
		add(path, 0700, tar.TypeDir, nil)
	}
	if scenario == "workspace-retry" {
		add("home", 0755, tar.TypeDir, nil)
		add("home/retry", 0700, tar.TypeDir, nil)
	}
	add("bin/trusted-executor", 0555, tar.TypeReg, binary)
	add("etc/resolv.conf", 0644, tar.TypeReg, []byte("# smoke DNS source\n"))
	if scenario != "setup-retained" {
		add("run/mydocker-executor/bin/executor", 0500, tar.TypeReg, nil)
	}
	add("run/mydocker-executor/application.json", 0444, tar.TypeReg, app)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	l := writeRootfulM4BBlob(t, blob, imagepkg.MediaTypeLayerTar, layer.Bytes())
	diff := rootfulM4BDigest(layer.Bytes())
	write := func(media string, v any) imagepkg.Descriptor {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return writeRootfulM4BBlob(t, blob, media, raw)
	}
	c := write(imagepkg.MediaTypeImageConfig, imagepkg.Config{Architecture: "amd64", OS: "linux", RootFS: imagepkg.ConfigRootFS{Type: "layers", DiffIDs: []string{diff}}, Process: imagepkg.ConfigProcess{Entrypoint: argv, WorkingDir: "/"}})
	manifest := write(imagepkg.MediaTypeImageManifest, imagepkg.Manifest{SchemaVersion: 2, MediaType: imagepkg.MediaTypeImageManifest, Config: c, Layers: []imagepkg.Descriptor{l}})
	writeRootfulM5WorkspaceJSON(t, dir+"/index.json", imagepkg.Index{SchemaVersion: 2, Manifests: []imagepkg.Descriptor{manifest}})
	writeRootfulM5WorkspaceBytes(t, dir+"/oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	approved := executor.Artifact{ID: "smoke-executor", ABI: domain.ExecutorABI, FilterFamily: domain.ExecutorFilterFamily, ImageDigest: manifest.Digest, ExecutableSHA256: publicIOHash(binary), Argv: argv, WorkingDirectory: "/", ApplicationSpool: &domain.ExecutorApplicationSpoolPolicy{Profile: domain.ExecutorApplicationSpoolProfile, ConfigSHA256: publicIOHash(app), EncodedBytes: 1 << 20, MaxCommands: maxCommands, MaxActive: maxActive, MaxMutations: maxMutations}}
	return rootfulM4BLayout{Root: dir, ManifestDigest: manifest.Digest, DiffID: diff}, approved, hex.EncodeToString(token[:])
}
