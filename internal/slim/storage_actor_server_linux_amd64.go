//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/bundle"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/content"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/security"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
	"mydocker/internal/unpack"
	"mydocker/internal/workspace"
)

// StorageActorConfig is administrator configuration for one filesystem-wide
// same-shim owner. It is independent of final RuntimeConfig and cannot be sent
// through a public create request. All managed roots must already exist.
type StorageActorConfig struct {
	SchemaVersion    uint32                                `json:"schema_version"`
	ControllerRoot   string                                `json:"controller_root"`
	RuntimeRoot      string                                `json:"runtime_root"`
	CgroupRoot       string                                `json:"cgroup_root"`
	QuotaRoot        string                                `json:"quota_root"`
	WorkspacePinRoot string                                `json:"workspace_pin_root,omitempty"`
	WorkspaceRoot    string                                `json:"workspace_root,omitempty"`
	SnapshotRoot     string                                `json:"snapshot_root"`
	BundleRoot       string                                `json:"bundle_root"`
	ContentRoot      string                                `json:"content_root"`
	UnpackRoot       string                                `json:"unpack_root"`
	StaticShimPath   string                                `json:"static_shim_path"`
	StaticShimSHA256 string                                `json:"static_shim_sha256"`
	QuotaManager     storagequota.ManagerConfig            `json:"quota_manager"`
	AppArmorCompiler security.ExecutorAppArmorCompilerSpec `json:"apparmor_compiler"`
}

// Validate rejects paths hidden by the newborn's private scratch mount and
// overlapping mutable roots before any allocator, source or PID1 acquisition.
func (config StorageActorConfig) Validate() error {
	if config.SchemaVersion != 1 || !validDigest(config.StaticShimSHA256) || config.QuotaManager.Validate() != nil {
		return errors.New("actor operator identity incomplete")
	}
	paths := []string{config.ControllerRoot, config.RuntimeRoot, config.CgroupRoot, config.QuotaRoot, config.SnapshotRoot, config.BundleRoot, config.ContentRoot, config.UnpackRoot, config.StaticShimPath, config.AppArmorCompiler.ParserPath, config.AppArmorCompiler.InterpreterPath, config.AppArmorCompiler.LibcPath, config.AppArmorCompiler.WorkDirectory}
	if config.WorkspaceRoot != "" {
		if filepath.Dir(config.WorkspaceRoot) != config.QuotaRoot || config.WorkspaceRoot == config.SnapshotRoot {
			return errors.New("actor Workspace must be a distinct direct child of the quota root")
		}
		paths = append(paths, config.WorkspaceRoot)
	}
	if config.WorkspacePinRoot != "" {
		if config.WorkspaceRoot == "" {
			return errors.New("actor Workspace pin root requires its quota source root")
		}
		paths = append(paths, config.WorkspacePinRoot)
	}
	for _, path := range paths {
		if !cleanAbsoluteNonRoot(path) || path == "/tmp" || strings.HasPrefix(path, "/tmp/") || strings.ContainsRune(path, '\x00') {
			return errors.New("actor operator path is unsafe or hidden by scratch")
		}
	}
	if !validDigest(config.AppArmorCompiler.ParserSHA256) || !validDigest(config.AppArmorCompiler.InterpreterSHA256) || !validDigest(config.AppArmorCompiler.LibcSHA256) {
		return errors.New("actor pinned compiler identity incomplete")
	}
	if filepath.Dir(config.SnapshotRoot) != config.QuotaRoot {
		return errors.New("actor snapshot root must be a direct dedicated quota child")
	}
	mutable := []string{config.ControllerRoot, config.RuntimeRoot, config.QuotaRoot, config.BundleRoot, config.ContentRoot, config.UnpackRoot, config.AppArmorCompiler.WorkDirectory}
	if config.WorkspacePinRoot != "" {
		mutable = append(mutable, config.WorkspacePinRoot)
	}
	for i, path := range mutable {
		for j, other := range mutable {
			if i != j && (path == other || strings.HasPrefix(path, other+"/")) {
				return errors.New("actor operator roots overlap")
			}
		}
	}
	return nil
}

// LoadStorageActorConfig reads a root-only regular canonical operator file,
// not a lifecycle RuntimeConfig. Unknown keys, path replacement, changed bytes
// or Close uncertainty invalidate the whole result before runtime effects.
func LoadStorageActorConfig(path, expectedSHA256 string) (config StorageActorConfig, resultErr error) {
	if !cleanAbsoluteNonRoot(path) || !validDigest(expectedSHA256) {
		return config, errors.New("actor config original path/digest missing")
	}
	parent, err := openQuotaPinRoot(filepath.Dir(path))
	if err != nil {
		return config, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, parent.Close())
		if resultErr != nil {
			config = StorageActorConfig{}
		}
	}()
	fd, err := unix.Openat(int(parent.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return config, err
	}
	file := os.NewFile(uintptr(fd), "storage-actor-operator-config")
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			config = StorageActorConfig{}
		}
	}()
	before, err := readStorageActorFile(file)
	if err != nil {
		return config, err
	}
	beforeMount, err := readQuotaPinIdentity(file)
	if err != nil {
		return config, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return config, err
	}
	if before.Mode != unix.S_IFREG|0600 || before.UID != 0 || before.GID != 0 || st.Nlink != 1 || before.Size <= 0 || before.Size > 64<<10 {
		return config, errors.New("actor operator file unsafe")
	}
	raw, err := io.ReadAll(io.NewSectionReader(file, 0, 64<<10+1))
	if err != nil || int64(len(raw)) != before.Size {
		return config, errors.Join(io.ErrUnexpectedEOF, err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != expectedSHA256 {
		return config, errors.New("actor operator file digest differs")
	}
	if err := strictjson.Decode(raw, &config); err != nil {
		return config, err
	}
	canonical, err := json.Marshal(config)
	if err != nil || !bytes.Equal(canonical, raw) {
		return config, errors.Join(errors.New("actor operator file is not canonical"), err)
	}
	after, err := readStorageActorFile(file)
	if err != nil || after != before {
		return config, errors.Join(errors.New("actor operator file changed"), err)
	}
	afterMount, err := readQuotaPinIdentity(file)
	if err != nil || afterMount != beforeMount {
		return config, errors.Join(errors.New("actor operator file mount original changed"), err)
	}
	if err := verifyStorageActorNamedFile(parent, filepath.Base(path), beforeMount, st); err != nil {
		return config, err
	}
	return config, config.Validate()
}

// storageActorServer owns every live Attempt and the single global allocator
// and Snapshot creator. Its routing mutex never remains held across a blocking
// source continuation, child exchange or daemon socket response.
type storageActorServer struct {
	mu                   sync.Mutex
	ctx                  context.Context
	config               StorageActorConfig
	controller           *os.File
	controllerID         quotaPinIdentity
	pins, socketNode     *os.File
	pinsID               quotaPinIdentity
	fresh                storageActorFreshInventory
	staticShim, aaParent *os.File
	compiler             *security.ExecutorAppArmorCompiler
	manager              *storagequota.Manager
	workspaceFiles       *workspace.FileStore
	workspaceSources     *workspace.UnattachedQuotaSources
	workspaceAttachments *workspace.AttachmentStore
	content              *content.FileStore
	snapshotter          *snapshot.FileSnapshotter
	builder              *bundle.Builder
	cgroups              *cgroupv2.Manager
	journal              *storageActorJournal
	attempts             map[string]*storageActorAttempt
	acquiring            *storageActorAttempt
	listener             *net.UnixListener
	unknown              error
}

// RunStorageActor is the real same-shim filesystem-owner role. The daemon may
// start it only with fresh operator roots; reconnect uses OpenStorageActorClient
// against the still-live incarnation. This role never reconstructs old history.
func RunStorageActor(ctx context.Context, configurationPath, configurationSHA256 string) error {
	config, err := LoadStorageActorConfig(configurationPath, configurationSHA256)
	if err != nil {
		return err
	}
	server, err := newStorageActorServer(ctx, config)
	if err != nil {
		return errors.Join(err, server.closeBeforeAttempts())
	}
	err = server.serve()
	server.mu.Lock()
	hasAttempts := len(server.attempts) != 0
	server.unknown = errors.Join(server.unknown, err)
	server.mu.Unlock()
	if hasAttempts {
		// A process-level exit loses capabilities and is durably Unknown. It is
		// never translated into removed mounts, retired projects or clean absence.
		return errors.Join(err, server.journal.append(context.Background(), nil, "actor-unknown", struct {
			Reason string `json:"reason"`
		}{"actor service ended with original Attempt owners"}))
	}
	return errors.Join(err, server.closeBeforeAttempts())
}

// newStorageActorServer takes the controller flock before opening the actual
// filesystem Manager, then creates one fresh creator and journal. Partial
// results are retained for exact close accounting; no per-Attempt Manager opens.
func newStorageActorServer(ctx context.Context, config StorageActorConfig) (server *storageActorServer, resultErr error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || os.Getegid() != 0 || config.Validate() != nil {
		return nil, errors.New("actor requires root and complete operator configuration")
	}
	server = &storageActorServer{ctx: ctx, config: config, attempts: map[string]*storageActorAttempt{}}
	defer func() {
		if resultErr != nil {
			server.unknown = errors.Join(server.unknown, resultErr)
		}
	}()
	var err error
	server.controller, err = openQuotaPinRoot(config.ControllerRoot)
	if err != nil {
		return server, err
	}
	server.controllerID, err = readQuotaPinIdentity(server.controller)
	if err != nil || !storageActorArtifactDirectory(server.controllerID) || server.controllerID.Magic != unix.EXT4_SUPER_MAGIC {
		return server, errors.Join(errors.New("actor controller must be private plain ext4"), err)
	}
	if err := unix.Flock(int(server.controller.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return server, err
	}
	for _, path := range []string{filepath.Join(config.ControllerRoot, "journal"), config.SnapshotRoot, config.BundleRoot} {
		if err := requireStorageActorEmptyDirectory(path); err != nil {
			return server, err
		}
	}
	server.pins, err = openStorageActorSpoolChild(server.controller, "pins", true)
	if err != nil {
		return server, err
	}
	server.pinsID, err = readQuotaPinIdentity(server.pins)
	if err != nil {
		return server, err
	}
	if err := server.verifyEmptyPins(); err != nil {
		return server, err
	}
	server.staticShim, err = openStorageActorStatic(config.StaticShimPath, config.StaticShimSHA256)
	if err != nil {
		return server, err
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return server, err
	}
	selfID, readErr := readStorageActorFile(self)
	staticID, staticErr := readStorageActorFile(server.staticShim)
	closeErr := self.Close()
	if readErr != nil || staticErr != nil || closeErr != nil || selfID != staticID {
		return server, errors.Join(errors.New("actor must execute the original static shim"), readErr, staticErr, closeErr)
	}
	server.cgroups, err = cgroupv2.NewManager(cgroupv2.Config{Root: config.CgroupRoot}, cgroupv2.OSFileSystem{}, cgroupv2.LinuxHostProbe{})
	if err != nil {
		return server, err
	}
	if err := server.cgroups.Preflight(ctx); err != nil {
		return server, err
	}
	server.manager, err = storagequota.OpenManager(ctx, config.QuotaRoot, config.QuotaManager)
	if err != nil {
		return server, err
	}
	if config.WorkspaceRoot != "" {
		server.workspaceFiles, err = workspace.NewFileStore(config.WorkspaceRoot)
		if err != nil {
			return server, err
		}
		server.workspaceSources, err = workspace.OpenActorQuotaSources(ctx, server.workspaceFiles, server.manager)
		if err != nil {
			return server, err
		}
	}
	if config.WorkspacePinRoot != "" {
		server.workspaceAttachments, err = workspace.NewQuotaAttachmentStore(ctx, workspace.AttachmentStoreConfig{PinRoot: config.WorkspacePinRoot, Sources: server.workspaceFiles, Namespaces: server, Quiescence: server}, duplicateWorkspaceActorData)
		if err != nil {
			return server, err
		}
	}
	original, err := server.manager.ObserveOriginal(ctx)
	if err != nil {
		return server, err
	}
	if original.Epoch.Device == server.controllerID.Device {
		return server, errors.New("actor controller shares quota data filesystem")
	}
	allocations, err := server.manager.List(ctx)
	if err != nil {
		return server, err
	}
	server.fresh.Retired, err = storageActorRetiredFingerprint(allocations)
	if err != nil {
		return server, err
	}
	server.content, err = content.OpenFileStore(config.ContentRoot)
	if err != nil {
		return server, err
	}
	chains, err := unpack.OpenFileUnpacker(config.UnpackRoot, server.content)
	if err != nil {
		return server, err
	}
	server.snapshotter, err = snapshot.NewFileSnapshotterWithQuota(config.SnapshotRoot, chains, server.manager)
	if err != nil {
		return server, err
	}
	server.builder, err = bundle.NewBuilder(config.BundleRoot)
	if err != nil {
		return server, err
	}
	server.fresh.Snapshots, err = server.snapshotter.EmptyRecoveryFingerprint(ctx)
	if err != nil {
		return server, err
	}
	server.fresh.Bundles, err = server.builder.EmptyRecoveryFingerprint(ctx)
	if err != nil {
		return server, err
	}
	server.compiler, err = security.NewExecutorAppArmorCompiler(config.AppArmorCompiler)
	if err != nil {
		return server, err
	}
	// Only this fixed kernel policy magic link is followed; no operator or
	// request supplies an alternative AppArmor namespace path.
	fd, err := unix.Open("/sys/kernel/security/apparmor/policy", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return server, err
	}
	server.aaParent = os.NewFile(uintptr(fd), "actor-original-apparmor-parent")
	selfPath, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return server, err
	}
	selfHandle, err := isolation.CaptureProcessHandleExecutable(ctx, isolation.NewSystemOps(), os.Getpid(), selfPath)
	if err != nil {
		return server, err
	}
	evidence, evidenceErr := selfHandle.Evidence()
	closeErr = selfHandle.Close()
	if evidenceErr != nil || closeErr != nil {
		return server, errors.Join(evidenceErr, closeErr)
	}
	namespaces, err := storageActorNamespaceIDs()
	if err != nil {
		return server, err
	}
	incarnation := make([]byte, 32)
	if _, err := rand.Read(incarnation); err != nil {
		return server, err
	}
	origin := storageActorOrigin{SchemaVersion: 1, Incarnation: hex.EncodeToString(incarnation), BootID: evidence.BootID, PID: evidence.PID, StartTicks: evidence.StartTime, PIDNamespace: namespaces["pid"], StaticShim: staticID, StaticShimSHA256: config.StaticShimSHA256, Manager: original}
	server.journal, err = createStorageActorJournal(ctx, filepath.Join(config.ControllerRoot, "journal"), origin, systemQuotaPinOps())
	if err != nil {
		return server, err
	}
	if err := server.journal.append(ctx, nil, "actor-configuration", config); err != nil {
		return server, err
	}
	return server, nil
}

// requireStorageActorEmptyDirectory verifies a precreated private leaf without
// mutating it. Any existing history, symlink or incomplete enumeration rejects
// a new actor instead of guessing whether earlier effects can be recovered.
func requireStorageActorEmptyDirectory(path string) (resultErr error) {
	file, err := openQuotaPinRoot(path)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	id, err := readQuotaPinIdentity(file)
	if err != nil || !storageActorArtifactDirectory(id) {
		return errors.Join(errors.New("actor fresh root unsafe"), err)
	}
	names, err := file.Readdirnames(1)
	if len(names) != 0 || !errors.Is(err, io.EOF) {
		return errors.Join(errors.New("actor fresh root contains prior state"), err)
	}
	return nil
}

// openStorageActorStatic pins the actual administrator-selected static ELF
// without a path search. Hashing leaves its cursor unchanged and every parent
// close is checked before the executable owner is returned.
func openStorageActorStatic(path, digest string) (file *os.File, resultErr error) {
	parent, err := openQuotaPinRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, parent.Close())
		if resultErr != nil && file != nil {
			resultErr = errors.Join(resultErr, file.Close())
			file = nil
		}
	}()
	fd, err := unix.Openat(int(parent.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file = os.NewFile(uintptr(fd), "actor-original-static-shim")
	id, err := readStorageActorFile(file)
	if err != nil {
		return file, err
	}
	if id.Mode&unix.S_IFMT != unix.S_IFREG || id.Mode&0022 != 0 || id.Mode&0111 == 0 || id.Mode&07000 != 0 || id.UID != 0 || id.GID != 0 || id.Size <= 0 || id.Size > 64<<20 {
		return file, errors.New("actor static shim unsafe")
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.NewSectionReader(file, 0, 64<<20+1))
	if err != nil || count != id.Size || hex.EncodeToString(hash.Sum(nil)) != digest {
		return file, errors.Join(errors.New("actor static shim digest differs"), err)
	}
	if err := validateStorageActorStaticShim(file); err != nil {
		return file, err
	}
	after, err := readStorageActorFile(file)
	if err != nil || after != id {
		return file, errors.Join(errors.New("actor static shim changed during read"), err)
	}
	return file, nil
}

// closeBeforeAttempts consumes constructor resources only when no Attempt was
// ever registered. It cannot be used as command-tree or quota release evidence.
func (server *storageActorServer) closeBeforeAttempts() error {
	if server == nil {
		return nil
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.attempts) != 0 {
		return errors.New("actor references require actual per-Attempt cleanup")
	}
	var result error
	if server.listener != nil {
		listener := server.listener
		server.listener = nil
		result = errors.Join(result, listener.Close())
	}
	if server.workspaceAttachments != nil {
		result = errors.Join(result, server.workspaceAttachments.Close())
		server.workspaceAttachments = nil
	}
	if server.workspaceSources != nil {
		result = errors.Join(result, server.workspaceSources.Close())
		server.workspaceSources = nil
	}
	if server.workspaceFiles != nil {
		result = errors.Join(result, server.workspaceFiles.Close())
		server.workspaceFiles = nil
	}
	if server.compiler != nil {
		compiler := server.compiler
		server.compiler = nil
		result = errors.Join(result, compiler.Close())
	}
	if server.builder != nil {
		builder := server.builder
		server.builder = nil
		result = errors.Join(result, builder.Close())
	}
	if server.snapshotter != nil {
		snapshotter := server.snapshotter
		server.snapshotter = nil
		result = errors.Join(result, snapshotter.Close())
	}
	if server.content != nil {
		content := server.content
		server.content = nil
		result = errors.Join(result, content.Close())
	}
	if server.manager != nil {
		manager := server.manager
		server.manager = nil
		result = errors.Join(result, manager.Close())
	}
	if server.journal != nil {
		journal := server.journal
		server.journal = nil
		result = errors.Join(result, journal.close())
	}
	for _, slot := range []**os.File{&server.socketNode, &server.pins, &server.aaParent, &server.staticShim, &server.controller} {
		file := *slot
		*slot = nil
		if file != nil {
			result = errors.Join(result, file.Close())
		}
	}
	server.unknown = errors.Join(server.unknown, result)
	return server.unknown
}

// serve owns only a fresh private Unix endpoint. Socket disconnects end that
// response, not the actor-lifetime original producer; old endpoint files are
// never removed or adopted as authority.
func (server *storageActorServer) serve() error {
	if server == nil || server.journal == nil {
		return errors.New("actor service unavailable")
	}
	path := filepath.Join(server.config.ControllerRoot, "actor.sock")
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("actor endpoint already exists or is unknown"), err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	listener.SetUnlinkOnClose(false)
	server.listener = listener
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	server.socketNode, err = openStorageActorSocketNode(server.controller)
	if err != nil {
		return err
	}
	if _, err := server.verifyRecoveryEndpoint(); err != nil {
		return err
	}
	if err := server.controller.Sync(); err != nil {
		return err
	}
	var connections sync.WaitGroup
	defer connections.Wait()
	stop := context.AfterFunc(server.ctx, func() { _ = listener.SetDeadline(time.Now()) })
	defer stop()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return errors.Join(err, server.ctx.Err())
		}
		connections.Add(1)
		go func(connection *net.UnixConn) {
			defer connections.Done()
			server.serveConnection(connection)
		}(conn)
	}
}

// serveConnection authenticates the root daemon before parsing one bounded
// canonical request. Handler effects use the actor lifetime; no transport error
// can trigger a replacement child, reservation or source callback.
func (server *storageActorServer) serveConnection(conn *net.UnixConn) {
	defer func() {
		if err := conn.Close(); err != nil {
			server.mu.Lock()
			server.unknown = errors.Join(server.unknown, err)
			server.mu.Unlock()
			_ = server.journal.append(context.Background(), nil, "actor-transport-unknown", struct {
				Error string `json:"error"`
			}{err.Error()})
		}
	}()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	var peer *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) { peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || peerErr != nil || peer == nil || peer.Uid != 0 || peer.Gid != 0 {
		return
	}
	frame, err := readStorageActorFrame(conn)
	if err != nil {
		return
	}
	if frame.SchemaVersion != 1 || frame.Sequence != 0 || frame.Binding != server.journal.origin.Incarnation || frame.Failure != "" {
		return
	}
	var request storageActorRPCRequest
	if err := strictjson.Decode(frame.Payload, &request); err != nil {
		return
	}
	canonical, err := json.Marshal(request)
	if err != nil || !bytes.Equal(canonical, frame.Payload) || !validDigest(request.Nonce) {
		return
	}
	var value any
	if frame.Action == "admit-io" {
		value, err = server.dispatchActorIO(frame.Action, request.Body, request.Nonce, func(intent ownership.IOIntent) error {
			return storageActorIOCommit(conn, frame.Binding, request.Nonce, intent)
		})
	} else {
		value, err = server.dispatchResponse(frame.Action, request.Body, request.Nonce)
	}
	response := storageActorFrame{SchemaVersion: 1, Binding: frame.Binding, Action: frame.Action + "-result"}
	if err != nil {
		response.Failure = err.Error()
	} else {
		response.Payload, err = json.Marshal(value)
		if err != nil {
			response.Failure = err.Error()
			response.Payload = nil
		}
	}
	_ = writeStorageActorFrame(conn, response)
}

// dispatchResponse routes lifecycle controls and typed stage responses to
// their original owners, retaining each response contract across the socket.
func (server *storageActorServer) dispatchResponse(action string, raw json.RawMessage, nonce string) (any, error) {
	if strings.HasPrefix(action, "workspace-lease-") {
		return server.workspaceAttachmentResponse(action, raw, nonce)
	}
	if strings.HasPrefix(action, "workspace-source-") {
		return server.workspaceSourceResponse(action, raw, nonce)
	}
	if action == storageActorObserveWorkspaceRoot {
		return server.observeWorkspaceRootfs(raw, nonce)
	}
	if action == "verify-io" {
		return server.dispatchActorIO(action, raw, nonce, nil)
	}
	if action == actorWorkspaceIOMounts || action == "observe-io-cgroup" || action == "remove-io-cgroup" {
		return server.dispatchIOCgroup(action, raw, nonce)
	}
	if action == "remove-resource" || action == actorRemoveOriginalCgroup {
		var request providerapi.ExecutorCleanupRequest
		if err := strictjson.Decode(raw, &request); err != nil {
			return nil, err
		}
		digest, err := request.EvidenceDigest()
		if err != nil {
			return nil, err
		}
		attempt, err := server.lookupReference(request.Reference)
		if err != nil {
			return nil, err
		}
		if action != storageActorCleanupAction(request.Resource.Receipt.Kind) {
			return nil, errors.New("Executor cleanup action differs from resource owner")
		}
		var result providerapi.CleanupObservation
		if action == actorRemoveOriginalCgroup {
			result, err = attempt.removeOriginalCgroup(server.ctx, server, request)
		} else {
			result, err = attempt.removeResource(server.ctx, server, request)
		}
		if err != nil {
			return nil, err
		}
		return storageActorCleanupResponse{Nonce: nonce, RequestSHA256: digest, Observation: result}, nil
	}
	if action == actorObserve || action == actorRelease || action == actorSignal {
		return server.dispatchAction(action, raw, nonce)
	}
	if action == actorConfigurationIdentity {
		return server.configurationIdentity(raw, nonce)
	}
	if action == "bundle" {
		var request providerapi.ExecutorBundleRequest
		if err := strictjson.Decode(raw, &request); err != nil {
			return nil, err
		}
		attempt, err := server.lookupReference(request.Reference)
		if err != nil {
			return nil, err
		}
		result, err := attempt.ensureBundle(server.ctx, server, request)
		if err != nil {
			return nil, err
		}
		return storageActorBundleRPCResponse{Nonce: nonce, Result: result}, nil
	}
	if action == "recovery-owned" {
		return server.captureOwnedRecovery(raw, nonce)
	}
	if action == "recovery-snapshot" {
		return server.captureRecoveryResponse(raw, nonce)
	}
	if action == "cancel-acquisition" {
		var request providerapi.ExecutorCancelRequest
		if err := strictjson.Decode(raw, &request); err != nil {
			return nil, err
		}
		observed, err := server.cancelAcquisition(request)
		if err != nil {
			return nil, err
		}
		return storageActorCancelResponse{Nonce: nonce, Observation: observed}, nil
	}
	if action == "inspect-resource" {
		return server.inspectResourceResponse(raw, nonce)
	}
	if action == "confirm-cgroup" {
		var request storageActorAttachmentRequest
		if err := strictjson.Decode(raw, &request); err != nil {
			return nil, err
		}
		attempt, err := server.lookupReference(request.Reference)
		if err != nil {
			return nil, err
		}
		observation, err := attempt.confirmCgroup(server.ctx, request)
		if err != nil {
			return nil, err
		}
		return storageActorAttachmentResponse{Nonce: nonce, Observation: observation}, nil
	}
	receipt, err := server.dispatchReceipt(action, raw)
	if err != nil {
		return nil, err
	}
	return storageActorRPCResponse{Nonce: nonce, Receipt: receipt}, nil
}

// dispatchReceipt routes only actual implemented effects. Unsupported stages
// return an explicit error and cannot fall back to legacy host-mount providers.
func (server *storageActorServer) dispatchReceipt(action string, raw json.RawMessage) (ownership.Receipt, error) {
	switch action {
	case "finalize":
		var request providerapi.ExecutorFinalizeRequest
		if err := strictjson.Decode(raw, &request); err != nil {
			return ownership.Receipt{}, err
		}
		attempt, err := server.lookupReference(request.Reference)
		if err != nil {
			return ownership.Receipt{}, err
		}
		return attempt.finalize(server.ctx, server, request)
	case "newborn":
		var request providerapi.ExecutorNewbornRequest
		if err := strictjson.Decode(raw, &request); err != nil {
			return ownership.Receipt{}, err
		}
		attempt, err := server.ensureOriginalAttempt(request)
		if err != nil {
			return ownership.Receipt{}, err
		}
		return attempt.awaitNewborn(server.ctx)
	case "reference":
		var request storageActorReferenceRequest
		if err := strictjson.Decode(raw, &request); err != nil {
			return ownership.Receipt{}, err
		}
		digest, err := request.Birth.EvidenceDigest()
		if err != nil {
			return ownership.Receipt{}, err
		}
		reference := providerapi.ExecutorActorReference{SchemaVersion: 1, Incarnation: server.journal.origin.Incarnation, Owner: request.Birth.Owner, SandboxID: request.Birth.SandboxID, AttemptID: request.Birth.AttemptID, BirthSHA256: digest}
		attempt, err := server.lookupReference(reference)
		if err != nil {
			return ownership.Receipt{}, err
		}
		original, err := attempt.readNewborn(server.ctx, true)
		if err != nil {
			return ownership.Receipt{}, err
		}
		if err := requireStorageActorReceipt(request.Receipt, original); err != nil {
			return ownership.Receipt{}, err
		}
		return original, nil
	case "namespace":
		var request providerapi.ExecutorNamespaceRequest
		if err := strictjson.Decode(raw, &request); err != nil {
			return ownership.Receipt{}, err
		}
		attempt, err := server.lookupReference(request.Reference)
		if err != nil {
			return ownership.Receipt{}, err
		}
		return attempt.ensureNamespace(server.ctx, request)
	case "pin":
		var request providerapi.ExecutorPinRequest
		if err := strictjson.Decode(raw, &request); err != nil {
			return ownership.Receipt{}, err
		}
		attempt, err := server.lookupReference(request.Reference)
		if err != nil {
			return ownership.Receipt{}, err
		}
		return attempt.ensurePin(server.ctx, filepath.Join(server.config.ControllerRoot, "pins"), request)
	case "snapshot":
		var request providerapi.ExecutorSnapshotRequest
		if err := strictjson.Decode(raw, &request); err != nil {
			return ownership.Receipt{}, err
		}
		return server.ensureSnapshot(request)
	case "overlay":
		var request providerapi.ExecutorOverlayRequest
		if err := strictjson.Decode(raw, &request); err != nil {
			return ownership.Receipt{}, err
		}
		attempt, err := server.lookupReference(request.Reference)
		if err != nil {
			return ownership.Receipt{}, err
		}
		attempt.mu.Lock()
		continuation, unknown := attempt.source, attempt.unknown
		attempt.mu.Unlock()
		if unknown != nil || continuation == nil {
			return ownership.Receipt{}, errors.Join(errors.New("actor original source continuation unavailable"), unknown)
		}
		return continuation.ensureOverlay(server.ctx, request)
	default:
		return ownership.Receipt{}, errors.New("actor stage has no admitted original handler")
	}
}

// ensureOriginalAttempt inserts the immutable live owner before starting its
// producer. A changed retry or another Attempt using the same domain identities
// cannot enter; the global mutex is released before any birth syscall or wait.
func (server *storageActorServer) ensureOriginalAttempt(birth providerapi.ExecutorNewbornRequest) (*storageActorAttempt, error) {
	return server.registerAttempt(birth, true)
}

// registerAttempt serializes a new birth against a cancellation that arrived
// before its first RPC. Cancellation can reserve the identity without a clone.
func (server *storageActorServer) registerAttempt(birth providerapi.ExecutorNewbornRequest, start bool) (*storageActorAttempt, error) {
	if server == nil || server.ctx == nil || server.ctx.Err() != nil {
		return nil, errors.New("actor lifetime ended")
	}
	if err := birth.Validate(); err != nil {
		return nil, err
	}
	digest, err := birth.EvidenceDigest()
	if err != nil {
		return nil, err
	}
	if err := server.verifyOriginalHistory(); err != nil {
		return nil, err
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.unknown != nil {
		return nil, errors.Join(errors.New("actor original owner unknown"), server.unknown)
	}
	if prior := server.attempts[birth.Owner.Token]; prior != nil {
		if prior.reference.BirthSHA256 != digest {
			return nil, errors.New("actor create fingerprint changed")
		}
		return prior, nil
	}
	for _, prior := range server.attempts {
		if prior.birth.AttemptID == birth.AttemptID || prior.birth.Owner.Target == birth.Owner.Target || prior.birth.Owner.OperationID == birth.Owner.OperationID {
			return nil, errors.New("actor create identity conflicts with retained original")
		}
	}
	if len(server.attempts) >= 1024 {
		return nil, errors.New("actor retained original capacity exhausted")
	}
	reference := providerapi.ExecutorActorReference{SchemaVersion: 1, Incarnation: server.journal.origin.Incarnation, Owner: birth.Owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, BirthSHA256: digest}
	attempt := &storageActorAttempt{reference: reference, birth: birth.Clone(), journal: server.journal, runtimeRoot: server.config.RuntimeRoot, namespaces: map[ownership.Kind]ownership.Receipt{}, born: make(chan struct{})}
	server.attempts[birth.Owner.Token] = attempt
	if start {
		go attempt.birthOriginals(server.ctx, server.cgroups, server.aaParent, server.staticShim)
	} else {
		close(attempt.born)
	}
	return attempt, nil
}

// lookupReference returns only the original in-memory incarnation, never an
// owner reconstructed from journal data or a serialized PID/namespace number.
func (server *storageActorServer) lookupReference(reference providerapi.ExecutorActorReference) (*storageActorAttempt, error) {
	if err := server.verifyOriginalHistory(); err != nil {
		return nil, err
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.unknown != nil {
		return nil, errors.Join(errors.New("actor unknown"), server.unknown)
	}
	attempt := server.attempts[reference.Owner.Token]
	if attempt == nil || reference.ValidateFor(server.journal.origin.Incarnation, attempt.birth) != nil {
		return nil, errors.New("actor original reference missing or changed")
	}
	return attempt, nil
}

// verifyOriginalHistory keeps read-only replay subject to the same live
// journal originals as effects. Close or read uncertainty permanently fences
// this actor; no later valid receipt can reactivate its in-memory capabilities.
func (server *storageActorServer) verifyOriginalHistory() error {
	if server == nil {
		return errors.New("actor history unavailable")
	}
	server.mu.Lock()
	journal, unknown, ctx := server.journal, server.unknown, server.ctx
	server.mu.Unlock()
	if unknown != nil {
		return errors.Join(errors.New("actor history is unknown"), unknown)
	}
	if journal == nil || ctx == nil {
		return errors.New("actor retained history missing")
	}
	err := journal.verify(ctx)
	server.mu.Lock()
	defer server.mu.Unlock()
	if err != nil {
		server.unknown = errors.Join(server.unknown, err)
	}
	return server.unknown
}
