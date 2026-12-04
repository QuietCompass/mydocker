// mydockerd is the single-node lifecycle and metadata authority.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/bundle"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/content"
	"mydocker/internal/daemon"
	"mydocker/internal/engine"
	executorpkg "mydocker/internal/executor"
	filesystempkg "mydocker/internal/filesystem"
	imagepkg "mydocker/internal/image"
	"mydocker/internal/isolation"
	mountpkg "mydocker/internal/mount"
	networkpkg "mydocker/internal/network"
	"mydocker/internal/observability"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/server"
	"mydocker/internal/slim"
	"mydocker/internal/snapshot"
	"mydocker/internal/state"
	"mydocker/internal/unpack"
	workspacepkg "mydocker/internal/workspace"
)

const defaultShutdownTimeout = 15 * time.Second
const terminalWatchInterval = 250 * time.Millisecond

var errAPIStoppedUnexpectedly = errors.New("daemon API stopped unexpectedly")
var errAPIShutdownTimeout = errors.New("daemon API shutdown timed out")
var errAPIWaitUnconfirmed = errors.New("daemon API shutdown returned before Wait confirmed serving stopped")
var errBackgroundShutdownTimeout = errors.New("daemon lifecycle supervisor shutdown timed out")

// daemonConfig contains every host ownership boundary needed by production
// composition; path-bearing values are accepted only from daemon startup flags.
type daemonConfig struct {
	statePath                 string
	runtimeRoot               string
	imageRoot                 string
	workspaceRoot             string
	workspacePinRoot          string
	socketPath                string
	cgroupRoot                string
	shimPath                  string
	executorConfigPath        string
	executorActorConfigPath   string
	executorActorConfigSHA256 string
	executorCatalog           *executorpkg.Catalog
	networkConfigPath         string
	networkConfigs            []networkpkg.Config
	preparedRootFS            map[provider.OpaqueID]isolation.RootfsConfig
	ociLayouts                map[imagepkg.LayoutID]string
	shutdown                  time.Duration
}

// preparedRootFSFlags collects repeatable opaque-ID-to-path mappings without
// interpreting them until the complete command configuration is validated.
type preparedRootFSFlags []string

// ociLayoutFlags collects repeatable opaque layout-ID-to-path mappings without exposing host paths in flag diagnostics.
type ociLayoutFlags []string

// String renders only the number of configured entries so flag errors do not
// copy trusted host paths into incidental diagnostics.
func (values *preparedRootFSFlags) String() string {
	if values == nil {
		return "0 entries"
	}
	return fmt.Sprintf("%d entries", len(*values))
}

// Set appends one raw repeatable mapping; parseDaemonConfig later validates
// duplicates, opaque IDs, and clean absolute prepared-rootfs paths together.
func (values *preparedRootFSFlags) Set(value string) error {
	if values == nil {
		return errors.New("prepared-rootfs flag receiver must not be nil")
	}
	*values = append(*values, value)
	return nil
}

// String renders only the number of configured OCI layout entries.
func (values *ociLayoutFlags) String() string {
	if values == nil {
		return "0 entries"
	}
	return fmt.Sprintf("%d entries", len(*values))
}

// Set appends one raw mapping for complete validation after flag parsing.
func (values *ociLayoutFlags) Set(value string) error {
	if values == nil {
		return errors.New("oci-layout flag receiver must not be nil")
	}
	*values = append(*values, value)
	return nil
}

// collectDaemonInfo reads immutable binary metadata using the original v1 Info response schema.
func collectDaemonInfo() v1.InfoResponse {
	buildInfo, ok := debug.ReadBuildInfo()
	return daemonInfoFromBuildInfo(buildInfo, ok)
}

// collectDaemonStorageInfo snapshots path-free provenance for configured managed storage at daemon startup.
func collectDaemonStorageInfo(config daemonConfig) v1.StorageInfoResponse {
	return v1.StorageInfoResponse{ManagedStorage: collectManagedStorageIdentity(config, productionManagedStorageHostReader())}
}

// daemonInfoFromBuildInfo converts one Go build snapshot into the bounded v1 daemon identity contract.
func daemonInfoFromBuildInfo(buildInfo *debug.BuildInfo, available bool) v1.InfoResponse {
	identity := v1.DaemonBuildIdentity{
		Source:            v1.DaemonBuildIdentitySource,
		Unavailable:       true,
		UnavailableReason: v1.DaemonBuildUnavailableBuildInfo,
	}
	if !available || buildInfo == nil {
		return v1.InfoResponse{DaemonBuild: identity}
	}
	identity.GoVersion = buildInfo.GoVersion
	identity.MainPath = buildInfo.Main.Path
	identity.MainVersion = buildInfo.Main.Version
	identity.MainSum = buildInfo.Main.Sum
	for _, setting := range buildInfo.Settings {
		switch setting.Key {
		case "vcs":
			identity.VCS = setting.Value
		case "vcs.revision":
			identity.VCSRevision = setting.Value
		case "vcs.time":
			identity.VCSTime = setting.Value
		case "vcs.modified":
			modified, err := strconv.ParseBool(setting.Value)
			if err == nil {
				identity.VCSModified = &modified
			}
		}
	}
	if !v1.UsableVCSRevision(identity.VCSRevision) {
		identity.UnavailableReason = v1.DaemonBuildUnavailableRevision
		return v1.InfoResponse{DaemonBuild: identity}
	}
	if identity.VCSModified == nil {
		identity.UnavailableReason = v1.DaemonBuildUnavailableModified
		return v1.InfoResponse{DaemonBuild: identity}
	}
	identity.Unavailable = false
	identity.UnavailableReason = ""
	return v1.InfoResponse{DaemonBuild: identity}
}

// daemonRuntime is the ordered startup boundary used by runDaemon; tests
// replace it so no host provider, process, cgroup, or namespace action occurs.
type daemonRuntime interface {
	Preflight(context.Context) error
	Reconcile(context.Context) error
	APIService() server.Service
	Close() error
}

// backgroundRuntime is the optional continuously supervised lifecycle loop exposed by the production engine.
type backgroundRuntime interface {
	RunBackground(context.Context) error
}

// managedServer is the lifecycle subset of the UDS server needed by the
// command; a nil Shutdown result must prove serving and handlers are quiescent.
type managedServer interface {
	Start() error
	Wait() error
	Shutdown(context.Context) error
}

// runtimeFactory opens one daemon runtime without binding the public socket.
type runtimeFactory func(context.Context, daemonConfig) (daemonRuntime, error)

// productionExecutorFactory opens the configured actor before any durable state is opened.
type productionExecutorFactory func(context.Context, daemonConfig) (engine.ExecutorActor, error)

// productionNetworkHostFactory is a composition seam used by the rootful
// fault suite to wrap the real Linux adapter at one deterministic stage. The
// production entry point always supplies defaultProductionNetworkHostFactory.
type productionNetworkHostFactory func(networkpkg.NetworkNamespaceAccess, ...networkpkg.Config) (networkpkg.HostOps, error)

// serverFactory builds an unstarted API endpoint after recovery has completed.
type serverFactory func(server.Config, server.Service) (managedServer, error)

// productionRuntime owns durable state, host providers, the reconciled engine,
// and the API adapter for exactly one daemon process.
type productionRuntime struct {
	store                *state.FileStore
	contentStore         *content.FileStore
	imageService         *imagepkg.Service
	workspaceStore       *workspacepkg.FileStore
	workspaceService     *workspacepkg.Service
	workspaceAttachments *workspacepkg.AttachmentStore
	filesystem           *filesystempkg.Provider
	mounts               *mountpkg.Manager
	bundles              *bundle.Builder
	storageLayout        *storageStartupLayout
	cgroup               cgroupCapabilityInspector
	isolation            isolationCapabilityInspector
	network              networkCapabilityInspector
	engine               *engine.Engine
	service              *daemon.Service
}

// cgroupCapabilityInspector is the read-only portion of the cgroup provider
// used before recovery is allowed to make any host mutation.
type cgroupCapabilityInspector interface {
	InspectCgroupCapabilities(context.Context, provider.CgroupRequirements) (provider.CgroupCapabilities, error)
}

// isolationCapabilityInspector is the read-only portion of the isolation
// provider used to reject unsupported host capabilities before serving.
type isolationCapabilityInspector interface {
	InspectIsolationCapabilities(context.Context, provider.IsolationRequirements) (provider.IsolationCapabilities, error)
}

// networkCapabilityInspector is the read-only portion of the optional M4C
// provider used to reject an unusable bridge host before recovery begins.
type networkCapabilityInspector interface {
	InspectNetworkCapabilities(context.Context, provider.NetworkRequirements) (provider.NetworkCapabilities, error)
}

// networkResourceCleaner is the receipt-bound cleanup portion registered for
// every persisted M4C inverse without exposing host topology to the daemon.
type networkResourceCleaner interface {
	RemoveNetworkResource(context.Context, provider.OwnedReceiptRequest) (provider.CleanupObservation, error)
}

// main installs only process-level termination notifications and delegates all
// startup ordering, recovery, serving, and graceful shutdown to runDaemon.
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := runDaemon(ctx, os.Args[1:], os.Stderr, openProductionRuntime, newProductionServer); err != nil {
		os.Exit(1)
	}
}

// runDaemon parses explicit ownership paths, completes preflight and recovery
// before binding UDS, records private API failure diagnostics, then quiesces
// API and watcher work before closing state.
func runDaemon(ctx context.Context, arguments []string, logOutput io.Writer, openRuntime runtimeFactory, openServer serverFactory) (resultErr error) {
	if ctx == nil {
		return errors.New("mydockerd context must not be nil")
	}
	if logOutput == nil || openRuntime == nil || openServer == nil {
		return errors.New("mydockerd requires log, runtime, and server dependencies")
	}
	logger, err := observability.NewJSONLogger(logOutput, time.Now)
	if err != nil {
		return err
	}
	config, err := parseDaemonConfig(arguments)
	if err != nil {
		logDaemonFailure(logger, "daemon configuration rejected", err)
		return err
	}
	runtime, err := openRuntime(ctx, config)
	if err != nil {
		logDaemonFailure(logger, "daemon runtime open failed", err)
		return err
	}
	runtimeMayClose := true
	defer func() {
		if !runtimeMayClose {
			return
		}
		if closeErr := runtime.Close(); closeErr != nil {
			logDaemonFailure(logger, "daemon runtime close failed", closeErr)
			resultErr = errors.Join(resultErr, closeErr)
		}
	}()
	if err := runtime.Preflight(ctx); err != nil {
		logDaemonFailure(logger, "daemon host preflight failed", err)
		return err
	}
	if err := runtime.Reconcile(ctx); err != nil {
		logDaemonFailure(logger, "daemon recovery failed", err)
		return err
	}
	logDaemonInfo(logger, "daemon recovery completed")
	endpoint, err := openServer(server.Config{
		SocketPath: config.socketPath, SocketMode: 0o660,
		ReportInternalError: func(requestID, operationID string, err error) {
			logDaemonRequestFailure(logger, requestID, operationID, err)
		},
	}, runtime.APIService())
	if err != nil {
		logDaemonFailure(logger, "daemon API construction failed", err)
		return err
	}
	if err := endpoint.Start(); err != nil {
		logDaemonFailure(logger, "daemon API start failed", err)
		return err
	}
	runtimeMayClose = false
	logDaemonInfo(logger, "daemon API serving")
	waitResult := make(chan error, 1)
	go func() {
		waitResult <- endpoint.Wait()
	}()
	backgroundContext, stopBackground := context.WithCancel(context.WithoutCancel(ctx))
	defer stopBackground()
	var backgroundResult <-chan error
	if background, ok := runtime.(backgroundRuntime); ok {
		result := make(chan error, 1)
		backgroundResult = result
		go func() {
			result <- background.RunBackground(backgroundContext)
		}()
	}
	var exitErr error
	select {
	case waitErr := <-waitResult:
		waitResult = nil
		exitErr = endpointExitError(waitErr)
		if exitErr != nil {
			logDaemonFailure(logger, "daemon API stopped unexpectedly", exitErr)
		}
	case <-ctx.Done():
	case backgroundErr := <-backgroundResult:
		backgroundResult = nil
		exitErr = backgroundExitError(backgroundErr)
		if exitErr != nil {
			logDaemonFailure(logger, "daemon lifecycle supervisor stopped", exitErr)
		}
	}
	// Preserve any other result that was already ready when the first select
	// completed; the parent context cannot cancel either independently owned loop.
	if waitResult != nil {
		select {
		case waitErr := <-waitResult:
			waitResult = nil
			if waitErr = endpointExitError(waitErr); waitErr != nil {
				logDaemonFailure(logger, "daemon API stopped unexpectedly", waitErr)
				exitErr = errors.Join(exitErr, waitErr)
			}
		default:
		}
	}
	if backgroundResult != nil {
		select {
		case backgroundErr := <-backgroundResult:
			backgroundResult = nil
			if backgroundErr = backgroundExitError(backgroundErr); backgroundErr != nil {
				logDaemonFailure(logger, "daemon lifecycle supervisor stopped", backgroundErr)
				exitErr = errors.Join(exitErr, backgroundErr)
			}
		default:
		}
	}

	shutdownErr, apiQuiescent := shutdownEndpoint(endpoint, waitResult, config.shutdown)
	waitResult = nil
	if shutdownErr != nil {
		logDaemonFailure(logger, "daemon API shutdown failed", shutdownErr)
	} else {
		logDaemonInfo(logger, "daemon API stopped")
	}
	stopBackground()
	backgroundErr, backgroundQuiescent := joinBackground(backgroundResult, config.shutdown)
	if !expectedBackgroundShutdown(backgroundErr) {
		logDaemonFailure(logger, "daemon lifecycle supervisor shutdown failed", backgroundErr)
		exitErr = errors.Join(exitErr, backgroundErr)
	}
	runtimeMayClose = apiQuiescent && backgroundQuiescent
	return errors.Join(exitErr, shutdownErr)
}

// endpointExitError classifies an endpoint result observed before runDaemon asks it to shut down.
func endpointExitError(waitErr error) error {
	if waitErr == nil {
		return errAPIStoppedUnexpectedly
	}
	return waitErr
}

// shutdownEndpoint gives Shutdown and the already-running Wait call one shared
// bounded drain interval. Quiescence requires both confirmations unless Wait
// was observed before shutdown began.
func shutdownEndpoint(endpoint managedServer, waitResult <-chan error, timeout time.Duration) (error, bool) {
	shutdownContext, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- endpoint.Shutdown(shutdownContext)
	}()
	select {
	case err := <-result:
		if err != nil {
			return err, false
		}
	case <-shutdownContext.Done():
		return errors.Join(errAPIShutdownTimeout, shutdownContext.Err()), false
	}
	if waitResult == nil {
		return nil, true
	}
	select {
	case err := <-waitResult:
		return err, true
	case <-shutdownContext.Done():
		return errors.Join(errAPIShutdownTimeout, errAPIWaitUnconfirmed, shutdownContext.Err()), false
	}
}

// joinBackground waits at most one configured shutdown interval for the
// watcher to finish after cancellation; timeout never proves state is idle.
func joinBackground(result <-chan error, timeout time.Duration) (error, bool) {
	if result == nil {
		return nil, true
	}
	joinContext, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	select {
	case err := <-result:
		return err, true
	case <-joinContext.Done():
		return errors.Join(errBackgroundShutdownTimeout, joinContext.Err()), false
	}
}

// backgroundExitError classifies any watcher result observed before runDaemon requests cancellation.
func backgroundExitError(watcherErr error) error {
	if watcherErr == nil {
		return errors.New("daemon lifecycle supervisor stopped unexpectedly")
	}
	return watcherErr
}

// expectedBackgroundShutdown accepts only nil or the exact cancellation sentinel after an explicit stop request.
func expectedBackgroundShutdown(err error) bool {
	return err == nil || err == context.Canceled
}

// parseDaemonConfig requires every host path on the command line and converts
// prepared-rootfs plus optional strict network inputs into immutable catalogs.
func parseDaemonConfig(arguments []string) (daemonConfig, error) {
	flags := flag.NewFlagSet("mydockerd", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var config daemonConfig
	var prepared preparedRootFSFlags
	var layouts ociLayoutFlags
	flags.StringVar(&config.statePath, "state", "", "absolute durable state file path")
	flags.StringVar(&config.runtimeRoot, "runtime-root", "", "absolute private slim artifact directory")
	flags.StringVar(&config.imageRoot, "image-root", "", "absolute private image content and unpack root")
	flags.StringVar(&config.workspaceRoot, "workspace-root", "", "absolute pre-existing private ext4 Workspace source root")
	flags.StringVar(&config.workspacePinRoot, "workspace-pin-root", "", "absolute pre-existing private ext4 mountpoint for Workspace namespace pins")
	flags.StringVar(&config.socketPath, "socket", "", "absolute public Unix socket path")
	flags.StringVar(&config.cgroupRoot, "cgroup-root", "", "absolute delegated cgroup v2 directory")
	flags.StringVar(&config.shimPath, "shim", "", "absolute mydocker-shim executable path")
	flags.StringVar(&config.executorConfigPath, "executor-config", "", "absolute administrator Executor catalog file for a dedicated node")
	flags.StringVar(&config.executorActorConfigPath, "executor-actor-config", "", "absolute operator configuration of the existing Executor storage actor")
	flags.StringVar(&config.executorActorConfigSHA256, "executor-actor-config-sha256", "", "SHA-256 of the canonical actor operator configuration")
	flags.StringVar(&config.networkConfigPath, "network-config", "", "absolute trusted M4C network catalog file")
	flags.Var(&prepared, "prepared-rootfs", "repeatable opaque-id=/absolute/prepared/rootfs mapping")
	flags.Var(&layouts, "oci-layout", "repeatable opaque-id=/absolute/oci-layout mapping")
	flags.DurationVar(&config.shutdown, "shutdown-timeout", defaultShutdownTimeout, "per-phase graceful shutdown bound")
	if err := flags.Parse(arguments); err != nil {
		return daemonConfig{}, err
	}
	if flags.NArg() != 0 {
		return daemonConfig{}, errors.New("mydockerd does not accept positional arguments")
	}
	paths := []struct {
		name string
		path string
	}{
		{"state", config.statePath}, {"runtime-root", config.runtimeRoot}, {"socket", config.socketPath},
		{"cgroup-root", config.cgroupRoot}, {"shim", config.shimPath},
	}
	for _, configured := range paths {
		if err := validateConfiguredPath(configured.name, configured.path); err != nil {
			return daemonConfig{}, err
		}
	}
	if config.imageRoot != "" {
		if err := validateConfiguredPath("image-root", config.imageRoot); err != nil {
			return daemonConfig{}, err
		}
	} else if len(layouts) != 0 {
		return daemonConfig{}, errors.New("image-root is required when oci-layout sources are configured")
	}
	if config.shutdown <= 0 {
		return daemonConfig{}, errors.New("shutdown-timeout must be greater than zero")
	}
	sources, err := parsePreparedRootFS(prepared)
	if err != nil {
		return daemonConfig{}, err
	}
	if len(sources) == 0 && config.imageRoot == "" {
		return daemonConfig{}, errors.New("at least one --prepared-rootfs mapping or --image-root is required")
	}
	config.preparedRootFS = sources
	configuredLayouts, err := parseOCILayouts(layouts)
	if err != nil {
		return daemonConfig{}, err
	}
	config.ociLayouts = configuredLayouts
	if err := validateWorkspaceConfig(config); err != nil {
		return daemonConfig{}, err
	}
	if err := validateExecutorConfig(config); err != nil {
		return daemonConfig{}, err
	}
	if config.executorConfigPath != "" {
		catalog, err := loadExecutorCatalog(config.executorConfigPath)
		if err != nil {
			return daemonConfig{}, err
		}
		config.executorCatalog = catalog
	}
	if config.networkConfigPath != "" {
		configuredNetworks, loadErr := loadNetworkConfigs(config.networkConfigPath)
		if loadErr != nil {
			return daemonConfig{}, loadErr
		}
		config.networkConfigs = configuredNetworks
	}
	return config, nil
}

// validateConfiguredPath rejects missing, relative, non-canonical, NUL-bearing,
// or filesystem-root values before any production dependency is opened.
func validateConfiguredPath(name, path string) error {
	if path == "" || strings.ContainsRune(path, '\x00') || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(filepath.Separator) {
		return fmt.Errorf("%s must be a clean absolute non-root path", name)
	}
	return nil
}

// parsePreparedRootFS binds each optional opaque API source ID to a clean
// absolute rootfs whose immediate parent becomes its explicit trusted
// ownership root. An empty set is valid when M4B image storage is configured.
func parsePreparedRootFS(values []string) (map[provider.OpaqueID]isolation.RootfsConfig, error) {
	sources := make(map[provider.OpaqueID]isolation.RootfsConfig, len(values))
	for _, value := range values {
		idText, path, found := strings.Cut(value, "=")
		id := provider.OpaqueID(idText)
		if !found || idText == "" || path == "" {
			return nil, errors.New("prepared-rootfs must use opaque-id=/absolute/prepared/rootfs")
		}
		if err := id.Validate(); err != nil {
			return nil, fmt.Errorf("prepared-rootfs ID %q: %w", id, err)
		}
		if filesystempkg.IsManagedSourceID(id) {
			return nil, fmt.Errorf("prepared-rootfs ID %q uses the reserved M4B dynamic source namespace", id)
		}
		if _, duplicate := sources[id]; duplicate {
			return nil, fmt.Errorf("prepared-rootfs ID %q is duplicated", id)
		}
		if err := validateConfiguredPath("prepared-rootfs", path); err != nil {
			return nil, err
		}
		source := isolation.RootfsConfig{AllowedRoot: filepath.Dir(path), Rootfs: path}
		if err := source.Validate(); err != nil {
			return nil, fmt.Errorf("prepared-rootfs ID %q: %w", id, err)
		}
		sources[id] = source
	}
	return sources, nil
}

// parseOCILayouts binds opaque API source IDs to clean absolute roots; filesystem identity is verified when the catalog opens.
func parseOCILayouts(values []string) (map[imagepkg.LayoutID]string, error) {
	sources := make(map[imagepkg.LayoutID]string, len(values))
	for _, value := range values {
		idText, path, found := strings.Cut(value, "=")
		id := imagepkg.LayoutID(idText)
		if !found || idText == "" || path == "" {
			return nil, errors.New("oci-layout must use opaque-id=/absolute/oci-layout")
		}
		if err := id.Validate(); err != nil {
			return nil, fmt.Errorf("oci-layout ID %q: %w", id, err)
		}
		if _, duplicate := sources[id]; duplicate {
			return nil, fmt.Errorf("oci-layout ID %q is duplicated", id)
		}
		if err := validateConfiguredPath("oci-layout", path); err != nil {
			return nil, err
		}
		sources[id] = path
	}
	return sources, nil
}

// openImageRuntime prepares fixed private storage children and constructs the
// complete M4A service plus the verified chain boundary consumed by M4B.
func openImageRuntime(store state.Store, config daemonConfig) (_ *content.FileStore, _ *imagepkg.Service, _ *unpack.FileUnpacker, resultErr error) {
	return openImageRuntimeLayout(store, config, false)
}

// openImageRuntimeLayout selects the already classified whole-layout mode.
// Existing stores are opened without initialization or directory synchronization;
// the caller retains original directory FDs for the later recovery boundary.
func openImageRuntimeLayout(store state.Store, config daemonConfig, existing bool) (_ *content.FileStore, _ *imagepkg.Service, _ *unpack.FileUnpacker, resultErr error) {
	if config.imageRoot == "" {
		return nil, nil, nil, nil
	}
	if store == nil {
		return nil, nil, nil, errors.New("image runtime requires durable state")
	}
	catalog, err := imagepkg.NewStaticCatalog(config.ociLayouts)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open OCI layout catalog: %w", err)
	}
	if !existing {
		if err := ensureImageStorageDirectories(config.imageRoot); err != nil {
			return nil, nil, nil, err
		}
	}
	openContent := content.NewFileStore
	openUnpack := unpack.NewFileUnpacker
	if existing {
		openContent, openUnpack = content.OpenFileStore, unpack.OpenFileUnpacker
	}
	blobs, err := openContent(filepath.Join(config.imageRoot, "content"))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open image content store: %w", err)
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, blobs.Close())
		}
	}()
	chains, err := openUnpack(filepath.Join(config.imageRoot, "unpacked"), blobs)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open image unpacker: %w", err)
	}
	images, err := imagepkg.NewService(store, catalog, blobs, chains)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open image service: %w", err)
	}
	return blobs, images, chains, nil
}

// ensureImageStorageDirectories requires an existing owner-only root and creates only the two fixed M4A children.
func ensureImageStorageDirectories(root string) error {
	if err := validatePrivateDaemonDirectory(root, "image-root"); err != nil {
		return err
	}
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open image-root without following symlinks: %w", err)
	}
	defer unix.Close(rootFD)
	for _, child := range []string{"content", "unpacked"} {
		if err := ensurePrivateDaemonChild(rootFD, child); err != nil {
			return err
		}
	}
	return nil
}

// ensureRuntimeFilesystemDirectories creates only the fixed transient roots
// used by M4B mount intents/targets and realized bundles.
func ensureRuntimeFilesystemDirectories(root string) error {
	if err := validatePrivateDaemonDirectory(root, "runtime-root"); err != nil {
		return err
	}
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open runtime-root without following symlinks: %w", err)
	}
	defer unix.Close(rootFD)
	for _, child := range []string{"mounts", "bundles"} {
		if err := ensurePrivateDaemonChild(rootFD, child); err != nil {
			return err
		}
	}
	return nil
}

// runtimeSourceCatalog routes the reserved M4B source namespace to fresh
// bundle/mount verification while retaining explicitly configured M3 sources.
type runtimeSourceCatalog struct {
	prepared   slim.SourceCatalog
	filesystem *filesystempkg.Provider
}

// Resolve refuses fallback between source namespaces so a missing dynamic
// mount can never be interpreted as a similarly named configured host path.
func (catalog runtimeSourceCatalog) Resolve(ctx context.Context, id provider.OpaqueID) (isolation.RootfsConfig, error) {
	if filesystempkg.IsManagedSourceID(id) {
		if catalog.filesystem == nil {
			return isolation.RootfsConfig{}, errors.New("M4B rootfs source was requested without a filesystem provider")
		}
		return catalog.filesystem.Resolve(ctx, id)
	}
	if catalog.prepared == nil {
		return isolation.RootfsConfig{}, fmt.Errorf("prepared-rootfs ID %q is not configured", id)
	}
	return catalog.prepared.Resolve(ctx, id)
}

// ensurePrivateDaemonChild creates or reopens one literal child beneath a
// retained root descriptor, validates exact ownership, and confirms its parent
// directory entry is durable on every startup attempt.
func ensurePrivateDaemonChild(parentFD int, name string) error {
	return ensurePrivateDaemonChildWithSync(parentFD, name, unix.Fsync)
}

// ensurePrivateDaemonChildWithSync exposes only the parent synchronization
// boundary to unit tests; production callers supply fsync and never bypass it.
func ensurePrivateDaemonChildWithSync(parentFD int, name string, syncParent func(int) error) error {
	if syncParent == nil {
		return errors.New("image child parent synchronizer is nil")
	}
	if err := unix.Mkdirat(parentFD, name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("create image %s directory: %w", name, err)
	}
	childFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open image %s directory: %w", name, err)
	}
	defer unix.Close(childFD)
	var stat unix.Stat_t
	if err := unix.Fstat(childFD, &stat); err != nil {
		return fmt.Errorf("inspect image %s directory: %w", name, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || os.FileMode(stat.Mode).Perm() != 0o700 ||
		stat.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX) != 0 || stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("image %s must be an exact 0700 daemon-owned directory", name)
	}
	if err := syncParent(parentFD); err != nil {
		return fmt.Errorf("synchronize image %s directory entry: %w", name, err)
	}
	return nil
}

// validatePrivateDaemonDirectory rejects symlinks, foreign ownership, and any group/world access at a storage authority boundary.
func validatePrivateDaemonDirectory(path, field string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", field, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s must be an exact 0700 daemon-owned non-symlink directory", field)
	}
	return nil
}

// openProductionRuntime constructs only production implementations, retaining
// the FileStore lock until Close and cleaning it up on any partial wiring error.
func openProductionRuntime(ctx context.Context, config daemonConfig) (_ daemonRuntime, resultErr error) {
	return openProductionRuntimeWithNetworkHostFactory(ctx, config, defaultProductionNetworkHostFactory)
}

// defaultProductionNetworkHostFactory constructs the real rtnetlink/nftables
// adapter without weakening its concrete production constructor.
func defaultProductionNetworkHostFactory(namespaceAccess networkpkg.NetworkNamespaceAccess, configs ...networkpkg.Config) (networkpkg.HostOps, error) {
	return networkpkg.NewLinuxHostOps(namespaceAccess, configs...)
}

// openProductionRuntimeWithNetworkHostFactory retains the complete production
// composition while allowing a test-only HostOps wrapper to inject a bounded
// late-stage failure after earlier real host effects have been checkpointed.
// Existing state and storage remain without initialization or Sync until recovery
// discovery succeeds. The explicitly admitted fresh layout still initializes.
func openProductionRuntimeWithNetworkHostFactory(ctx context.Context, config daemonConfig, newNetworkHost productionNetworkHostFactory) (daemonRuntime, error) {
	return openProductionRuntimeWithFactories(ctx, config, newNetworkHost, openProductionExecutor)
}

// openProductionRuntimeWithFactories keeps a single production composition. Tests
// may decorate the authenticated actor before it is shared by the engine and recovery.
func openProductionRuntimeWithFactories(ctx context.Context, config daemonConfig, newNetworkHost productionNetworkHostFactory, newActor productionExecutorFactory) (_ daemonRuntime, resultErr error) {
	if ctx == nil {
		return nil, errors.New("production runtime context must not be nil")
	}
	if newNetworkHost == nil {
		return nil, errors.New("production network HostOps factory must not be nil")
	}
	if newActor == nil {
		return nil, errors.New("production Executor actor factory must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if config.executorConfigPath != "" && config.executorCatalog == nil {
		return nil, errors.New("executor-config was not decoded before production startup")
	}
	actor, err := newActor(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("open original Executor actor: %w", err)
	}
	store, err := state.OpenFileStoreForStartup(ctx, config.statePath)
	if err != nil {
		return nil, fmt.Errorf("open durable state: %w", err)
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, store.Close())
		}
	}()
	if err := engine.ValidateExecutorActorStartup(ctx, store, config.executorCatalog, actor); err != nil {
		return nil, fmt.Errorf("Executor startup: %w", err)
	}
	if err := requireImageStartupConfiguration(ctx, store, config.imageRoot != ""); err != nil {
		return nil, err
	}
	if err := requireWorkspaceStartupConfiguration(ctx, store, config.workspaceRoot != "" && config.workspacePinRoot != ""); err != nil {
		return nil, err
	}
	storageLayout, err := discoverStorageStartupLayout(ctx, store, config)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, storageLayout.Close())
		}
	}()
	existingStorage := storageLayout != nil && storageLayout.existing
	if storageLayout != nil && !existingStorage {
		if err := storageLayout.requireFreshEmpty(ctx); err != nil {
			return nil, err
		}
	}
	contentStore, imageService, chainStore, err := openImageRuntimeLayout(store, config, existingStorage)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil && contentStore != nil {
			resultErr = errors.Join(resultErr, contentStore.Close())
		}
	}()
	var filesystemProvider *filesystempkg.Provider
	var mountManager *mountpkg.Manager
	var bundleBuilder *bundle.Builder
	if imageService != nil {
		if !existingStorage {
			if err := ensureRuntimeFilesystemDirectories(config.runtimeRoot); err != nil {
				return nil, err
			}
		}
		openSnapshot := snapshot.NewFileSnapshotter
		openMount := mountpkg.NewManager
		openBundle := bundle.NewBuilder
		if existingStorage {
			openSnapshot, openMount, openBundle = snapshot.OpenFileSnapshotter, mountpkg.OpenManager, bundle.OpenBuilder
		}
		snapshotter, snapshotErr := openSnapshot(config.imageRoot, chainStore)
		if snapshotErr != nil {
			return nil, fmt.Errorf("open M4B snapshotter: %w", snapshotErr)
		}
		mountManager, err = openMount(filepath.Join(config.runtimeRoot, "mounts"))
		if err != nil {
			return nil, fmt.Errorf("open M4B mount manager: %w", err)
		}
		defer func() {
			if resultErr != nil {
				resultErr = errors.Join(resultErr, mountManager.Close())
			}
		}()
		bundleBuilder, err = openBundle(filepath.Join(config.runtimeRoot, "bundles"))
		if err != nil {
			return nil, fmt.Errorf("open M4B bundle builder: %w", err)
		}
		defer func() {
			if resultErr != nil {
				resultErr = errors.Join(resultErr, bundleBuilder.Close())
			}
		}()
		filesystemProvider, err = filesystempkg.NewProvider(imageService, contentStore, snapshotter, mountManager, bundleBuilder)
		if err != nil {
			return nil, err
		}
		if existingStorage {
			for _, inventory := range []struct {
				name string
				read func(context.Context) (string, error)
			}{
				{"snapshot", snapshotter.RecoveryFingerprint},
				{"mount", mountManager.RecoveryFingerprint},
				{"bundle", bundleBuilder.RecoveryFingerprint},
			} {
				if err := storageLayout.bindInventory(ctx, inventory.name, inventory.read); err != nil {
					return nil, err
				}
			}
		}
	}
	if storageLayout != nil {
		if err := storageLayout.verify(ctx); err != nil {
			return nil, err
		}
		if !existingStorage {
			if err := storageLayout.Close(); err != nil {
				return nil, err
			}
			storageLayout = nil
		}
	}
	cgroupManager, err := cgroupv2.NewManager(cgroupv2.Config{Root: config.cgroupRoot}, cgroupv2.OSFileSystem{}, cgroupv2.LinuxHostProbe{})
	if err != nil {
		return nil, err
	}
	launcher, err := slim.NewLinuxShimLauncher(config.runtimeRoot, config.shimPath, cgroupManager)
	if err != nil {
		return nil, err
	}
	var preparedCatalog slim.SourceCatalog
	if len(config.preparedRootFS) > 0 {
		preparedCatalog, err = slim.NewStaticSourceCatalog(config.preparedRootFS)
		if err != nil {
			return nil, err
		}
	}
	catalog := runtimeSourceCatalog{prepared: preparedCatalog, filesystem: filesystemProvider}
	isolationProvider, err := slim.New(slim.Config{RuntimeRoot: config.runtimeRoot, Launcher: launcher, Sources: catalog})
	if err != nil {
		return nil, err
	}
	workspaceStore, workspaceService, workspaceAttachments, err := openWorkspaceRuntime(ctx, store, config, isolationProvider, actor)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			if workspaceAttachments != nil {
				resultErr = errors.Join(resultErr, workspaceAttachments.Close())
			}
			if workspaceStore != nil {
				resultErr = errors.Join(resultErr, workspaceStore.Close())
			}
		}
	}()
	logRegistry, err := daemon.NewRuntimeLogRegistry(config.runtimeRoot)
	if err != nil {
		return nil, err
	}
	cgroupProvider, err := slim.NewCgroupProvider(cgroupManager, isolationProvider)
	if err != nil {
		return nil, err
	}
	var networkProvider provider.NetworkProvider
	if len(config.networkConfigs) > 0 {
		networkHost, hostErr := newNetworkHost(isolationProvider, config.networkConfigs...)
		if hostErr != nil {
			return nil, fmt.Errorf("open M4C Linux network host operations: %w", hostErr)
		}
		networkProvider, err = networkpkg.NewProvider(store, networkHost, config.networkConfigs...)
		if err != nil {
			return nil, fmt.Errorf("open M4C network provider: %w", err)
		}
	}
	rollbackRegistry, err := newProductionRollbackRegistry(cgroupProvider, isolationProvider, filesystemProvider, networkProvider)
	if err != nil {
		return nil, err
	}
	providers := engine.Providers{
		Cgroup: cgroupProvider, Isolation: isolationProvider, Network: networkProvider,
		Supervisor: isolationProvider, Rollback: rollbackRegistry, Executor: actor,
	}
	if filesystemProvider != nil {
		providers.Filesystem = filesystemProvider
	}
	providers.IO, err = wirePublicIO(launcher, cgroupManager, filesystemProvider, workspaceAttachments)
	if err != nil {
		return nil, err
	}
	if workspaceService != nil {
		providers.WorkspaceSources = workspaceService
		providers.WorkspaceAttachments = workspaceAttachments
	}
	runtimeEngine, err := engine.NewWithExecutorCatalog(ctx, store, providers, config.executorCatalog)
	if err != nil {
		return nil, err
	}
	var apiService *daemon.Service
	info := collectDaemonInfo()
	storageInfo := collectDaemonStorageInfo(config)
	if workspaceService != nil {
		apiService, err = daemon.NewServiceWithWorkspaces(runtimeEngine, logRegistry, imageService, workspaceService, info, storageInfo)
	} else if imageService == nil {
		apiService, err = daemon.NewServiceWithRuntimeInfo(runtimeEngine, logRegistry, info, storageInfo)
	} else {
		apiService, err = daemon.NewServiceWithImagesAndRuntimeInfo(runtimeEngine, logRegistry, imageService, info, storageInfo)
	}
	if err != nil {
		return nil, err
	}
	return &productionRuntime{
		store: store, contentStore: contentStore, imageService: imageService,
		workspaceStore: workspaceStore, workspaceService: workspaceService, workspaceAttachments: workspaceAttachments,
		filesystem: filesystemProvider, mounts: mountManager, bundles: bundleBuilder,
		storageLayout: storageLayout,
		cgroup:        cgroupProvider, isolation: isolationProvider, network: networkProvider, engine: runtimeEngine, service: apiService,
	}, nil
}

// newProductionRollbackRegistry binds every persisted inverse route to the
// exact receipt-verifying removal method owned by its production provider.
func newProductionRollbackRegistry(cgroups provider.CgroupProvider, isolationProvider provider.IsolationProvider, filesystemProvider provider.FilesystemProvider, networkProvider networkResourceCleaner) (*provider.RollbackRegistry, error) {
	if cgroups == nil || isolationProvider == nil {
		return nil, errors.New("production rollback providers must not be nil")
	}
	registrations := []provider.RollbackRegistration{
		provider.RollbackRegistration{Provider: ownership.ProviderCgroupV2, Action: ownership.ActionRemoveCgroup, Handler: func(ctx context.Context, owner ownership.OwnerKey, receipt ownership.Receipt) (provider.CleanupObservation, error) {
			return removeCgroupReceipt(ctx, cgroups, owner, receipt)
		}},
		provider.RollbackRegistration{Provider: ownership.ProviderLinux, Action: ownership.ActionStopProcess, Handler: func(ctx context.Context, owner ownership.OwnerKey, receipt ownership.Receipt) (provider.CleanupObservation, error) {
			return isolationProvider.RemoveProcess(ctx, provider.OwnedReceiptRequest{Owner: owner, Receipt: receipt})
		}},
		provider.RollbackRegistration{Provider: ownership.ProviderLinux, Action: ownership.ActionUnmountRoot, Handler: func(ctx context.Context, owner ownership.OwnerKey, receipt ownership.Receipt) (provider.CleanupObservation, error) {
			return isolationProvider.RemoveRootfs(ctx, provider.OwnedReceiptRequest{Owner: owner, Receipt: receipt})
		}},
		provider.RollbackRegistration{Provider: ownership.ProviderLinux, Action: ownership.ActionCloseGate, Handler: func(ctx context.Context, owner ownership.OwnerKey, receipt ownership.Receipt) (provider.CleanupObservation, error) {
			return isolationProvider.RemoveStartGate(ctx, provider.OwnedReceiptRequest{Owner: owner, Receipt: receipt})
		}},
		provider.RollbackRegistration{Provider: ownership.ProviderLinux, Action: ownership.ActionCloseStreams, Handler: func(ctx context.Context, owner ownership.OwnerKey, receipt ownership.Receipt) (provider.CleanupObservation, error) {
			return isolationProvider.RemoveStreams(ctx, provider.OwnedReceiptRequest{Owner: owner, Receipt: receipt})
		}},
	}
	if filesystemProvider != nil {
		registrations = append(registrations,
			provider.RollbackRegistration{Provider: ownership.ProviderFilesystem, Action: ownership.ActionRemoveSnapshot, Handler: func(ctx context.Context, owner ownership.OwnerKey, receipt ownership.Receipt) (provider.CleanupObservation, error) {
				return filesystemProvider.RemoveSnapshot(ctx, provider.OwnedReceiptRequest{Owner: owner, Receipt: receipt})
			}},
			provider.RollbackRegistration{Provider: ownership.ProviderFilesystem, Action: ownership.ActionUnmountOverlay, Handler: func(ctx context.Context, owner ownership.OwnerKey, receipt ownership.Receipt) (provider.CleanupObservation, error) {
				return filesystemProvider.RemoveOverlayMount(ctx, provider.OwnedReceiptRequest{Owner: owner, Receipt: receipt})
			}},
			provider.RollbackRegistration{Provider: ownership.ProviderFilesystem, Action: ownership.ActionRemoveBundle, Handler: func(ctx context.Context, owner ownership.OwnerKey, receipt ownership.Receipt) (provider.CleanupObservation, error) {
				return filesystemProvider.RemoveBundle(ctx, provider.OwnedReceiptRequest{Owner: owner, Receipt: receipt})
			}},
		)
	}
	registrations = append(registrations, productionNetworkRollbackRegistrations(networkProvider)...)
	return provider.NewRollbackRegistry(registrations...)
}

// productionNetworkRollbackRegistrations maps all five durable M4C inverse
// routes to the single receipt-kind-dispatching provider cleanup boundary.
func productionNetworkRollbackRegistrations(networkProvider networkResourceCleaner) []provider.RollbackRegistration {
	if networkProvider == nil {
		return nil
	}
	actions := []ownership.Action{
		ownership.ActionReleaseNetworkAllocation,
		ownership.ActionDeleteNetworkLink,
		ownership.ActionDetachBridge,
		ownership.ActionRemoveNetworkConfiguration,
		ownership.ActionRemoveFirewallRules,
	}
	handler := func(ctx context.Context, owner ownership.OwnerKey, receipt ownership.Receipt) (provider.CleanupObservation, error) {
		return networkProvider.RemoveNetworkResource(ctx, provider.OwnedReceiptRequest{Owner: owner, Receipt: receipt})
	}
	registrations := make([]provider.RollbackRegistration, 0, len(actions))
	for _, action := range actions {
		registrations = append(registrations, provider.RollbackRegistration{
			Provider: ownership.ProviderNetwork,
			Action:   action,
			Handler:  handler,
		})
	}
	return registrations
}

// removeCgroupReceipt dispatches a rollback only by the validated receipt kind;
// no receipt local ID or attribute is interpreted as a host path.
func removeCgroupReceipt(ctx context.Context, cgroups provider.CgroupProvider, owner ownership.OwnerKey, receipt ownership.Receipt) (provider.CleanupObservation, error) {
	request := provider.OwnedReceiptRequest{Owner: owner, Receipt: receipt}
	switch receipt.Kind {
	case ownership.KindSandboxCgroup:
		return cgroups.RemoveSandboxCgroup(ctx, request)
	case ownership.KindKeeperCgroup:
		return cgroups.RemoveKeeperCgroup(ctx, request)
	case ownership.KindAttemptCgroup:
		return cgroups.RemoveAttemptCgroup(ctx, request)
	default:
		return provider.CleanupObservation{}, fmt.Errorf("unsupported cgroup rollback receipt kind %q", receipt.Kind)
	}
}

// Preflight performs every configured provider check read-only before recovery may mutate host state.
func (runtime *productionRuntime) Preflight(ctx context.Context) error {
	if runtime == nil {
		return errors.New("production runtime must not be nil")
	}
	return preflightHost(ctx, runtime.cgroup, runtime.isolation, runtime.network)
}

// preflightHost verifies the complete M2 capability set and, when configured,
// the M4C bridge feature set without mutating persistence or host resources.
func preflightHost(ctx context.Context, cgroups cgroupCapabilityInspector, isolationProvider isolationCapabilityInspector, networkProvider networkCapabilityInspector) error {
	if ctx == nil {
		return errors.New("host preflight context must not be nil")
	}
	if cgroups == nil || isolationProvider == nil {
		return errors.New("host preflight providers must not be nil")
	}
	requirements := provider.M2Requirements()
	isolationCapabilities, err := isolationProvider.InspectIsolationCapabilities(ctx, requirements.Isolation)
	if err != nil {
		return fmt.Errorf("inspect isolation capabilities: %w", err)
	}
	cgroupCapabilities, err := cgroups.InspectCgroupCapabilities(ctx, requirements.Cgroup)
	if err != nil {
		return fmt.Errorf("inspect cgroup capabilities: %w", err)
	}
	capabilities := provider.Capabilities{
		SchemaVersion: provider.SchemaVersion, Cgroup: cgroupCapabilities, Isolation: isolationCapabilities,
	}
	if err := capabilities.Satisfies(requirements); err != nil {
		return err
	}
	if networkProvider == nil {
		return nil
	}
	networkRequirements := provider.M4CNetworkRequirements()
	networkCapabilities, err := networkProvider.InspectNetworkCapabilities(ctx, networkRequirements)
	if err != nil {
		return fmt.Errorf("inspect network capabilities: %w", err)
	}
	return networkCapabilities.Satisfies(networkRequirements)
}

// Reconcile completes read-only engine and configured storage discovery before
// recovering component and lifecycle state; no API is bound until it succeeds.
func (runtime *productionRuntime) Reconcile(ctx context.Context) error {
	if runtime == nil || runtime.engine == nil || runtime.store == nil {
		return errors.New("production runtime engine must not be nil")
	}
	var sources workspaceSourceReconciler
	if runtime.workspaceService != nil {
		sources = runtime.workspaceService
	}
	return reconcileManagedRuntime(ctx, runtime.store, runtime.engine, sources, runtime.recoverStorage)
}

// recoverStorage retains the complete image recovery inventory across the last
// filesystem discovery and state activation. It then consumes that same image
// discovery before filesystem cleanup; any discovery or Close failure blocks
// later recovery, while already completed effects and constructor effects remain.
func (runtime *productionRuntime) recoverStorage(ctx context.Context) (resultErr error) {
	if runtime == nil || runtime.store == nil {
		return errors.New("storage recovery requires durable state")
	}
	if runtime.engine != nil {
		if err := runtime.engine.ValidateExecutorRecovery(ctx); err != nil {
			return err
		}
	}
	if err := requireImageStartupConfiguration(ctx, runtime.store, runtime.imageService != nil); err != nil {
		return err
	}
	var images *imagepkg.RecoveryDiscovery
	if runtime.imageService != nil {
		var err error
		images, err = runtime.imageService.Discover(ctx)
		if err != nil {
			return fmt.Errorf("discover complete image inventory before storage recovery: %w", err)
		}
		defer func() {
			resultErr = errors.Join(resultErr, images.Close())
		}()
	}
	if runtime.filesystem != nil {
		if err := runtime.filesystem.DiscoverFilesystem(ctx); err != nil {
			return fmt.Errorf("discover image filesystem before storage recovery: %w", err)
		}
	}
	if images != nil {
		if err := images.Verify(ctx); err != nil {
			return fmt.Errorf("verify original image inventory before state activation: %w", err)
		}
	}
	if err := runtime.storageLayout.ConfirmDurability(ctx); err != nil {
		return fmt.Errorf("confirm original storage layout after recovery discovery: %w", err)
	}
	if runtime.storageLayout != nil {
		if images != nil {
			if err := images.Verify(ctx); err != nil {
				return fmt.Errorf("reverify image inventory after layout synchronization: %w", err)
			}
		}
	}
	if err := runtime.store.ActivateDiscovered(ctx); err != nil {
		return fmt.Errorf("activate discovered state before storage recovery: %w", err)
	}
	if runtime.storageLayout != nil {
		if err := runtime.storageLayout.verify(ctx); err != nil {
			return fmt.Errorf("verify original filesystem inventory after state activation: %w", err)
		}
	}
	if images != nil {
		if _, err := images.Recover(ctx); err != nil {
			return fmt.Errorf("recover image storage: %w", err)
		}
		if err := images.Close(); err != nil {
			return fmt.Errorf("close completed image recovery discovery: %w", err)
		}
	}
	if runtime.storageLayout != nil {
		if err := runtime.storageLayout.verify(ctx); err != nil {
			return fmt.Errorf("verify original filesystem inventory before recovery: %w", err)
		}
		if err := runtime.storageLayout.Close(); err != nil {
			return fmt.Errorf("close confirmed storage layout: %w", err)
		}
		runtime.storageLayout = nil
	}
	if runtime.filesystem != nil {
		if _, err := runtime.filesystem.Recover(ctx); err != nil {
			return fmt.Errorf("recover image filesystem: %w", err)
		}
	}
	return nil
}

// RunBackground continuously projects naturally exited workload children into durable stopped lifecycle facts.
func (runtime *productionRuntime) RunBackground(ctx context.Context) error {
	if runtime == nil || runtime.engine == nil {
		return errors.New("production runtime engine must not be nil")
	}
	return runtime.engine.WatchRuntime(ctx, terminalWatchInterval)
}

// APIService returns the already wired transport adapter after successful
// preflight and recovery; runDaemon controls when the endpoint may expose it.
func (runtime *productionRuntime) APIService() server.Service {
	if runtime == nil {
		return nil
	}
	return runtime.service
}

// Close releases transient manager descriptors, retained content descriptors,
// and the durable state lock; it never destroys published resources.
func (runtime *productionRuntime) Close() error {
	if runtime == nil {
		return nil
	}
	var mountErr, bundleErr, contentErr, stateErr error
	var workspaceErr, attachmentErr error
	if runtime.workspaceAttachments != nil {
		attachmentErr = runtime.workspaceAttachments.Close()
	}
	if runtime.workspaceStore != nil {
		workspaceErr = runtime.workspaceStore.Close()
	}
	if runtime.mounts != nil {
		mountErr = runtime.mounts.Close()
	}
	if runtime.bundles != nil {
		bundleErr = runtime.bundles.Close()
	}
	if runtime.contentStore != nil {
		contentErr = runtime.contentStore.Close()
	}
	layoutErr := runtime.storageLayout.Close()
	if runtime.store != nil {
		stateErr = runtime.store.Close()
	}
	return errors.Join(attachmentErr, workspaceErr, mountErr, bundleErr, contentErr, layoutErr, stateErr)
}

// newProductionServer constructs an unstarted strict v1 HTTP-over-UDS server;
// filesystem binding remains exclusively inside its later Start call.
func newProductionServer(config server.Config, service server.Service) (managedServer, error) {
	return server.New(config, service)
}

// logDaemonInfo emits one fixed low-detail process-lifecycle fact; request
// failure diagnostics use a separate sink and concrete IDs never become metrics.
func logDaemonInfo(logger *observability.JSONLogger, message string) {
	if logger == nil {
		return
	}
	_ = logger.Write(observability.LogRecord{Level: observability.LevelInfo, Message: message})
}

// logDaemonFailure emits one bounded single-line diagnostic while returning
// the original error separately to preserve errors.Is behavior for callers.
func logDaemonFailure(logger *observability.JSONLogger, message string, err error) {
	if logger == nil {
		return
	}
	_ = logger.Write(observability.LogRecord{Level: observability.LevelError, Message: message, Error: boundedError(err)})
}

// logDaemonRequestFailure retains an internal API cause in the daemon's private
// bounded JSON stream. Invalid correlation fields are omitted rather than
// suppressing the failure record; request bodies and headers are never copied.
func logDaemonRequestFailure(logger *observability.JSONLogger, requestID, operationID string, err error) {
	if logger == nil {
		return
	}
	var apiError *v1.Error
	if errors.As(err, &apiError) && apiError.Cause != nil {
		err = apiError.Cause
	}
	record := observability.LogRecord{
		Level: observability.LevelError, Message: "daemon API request failed internally",
		Reason: operation.ReasonInternal, Error: boundedError(err),
	}
	if (v1.RequestContext{RequestID: requestID}).ValidateRead() == nil {
		record.RequestID = requestID
	}
	if v1.ValidateOperationID(operationID) == nil {
		record.OperationID = operation.OperationID(operationID)
	}
	_ = logger.Write(record)
}

// boundedError replaces control characters and caps diagnostic text so logger
// validation cannot turn an original startup failure into a missing record.
func boundedError(err error) string {
	if err == nil {
		return "unknown error"
	}
	text := strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return ' '
		}
		return character
	}, err.Error())
	text = strings.TrimSpace(text)
	if len(text) > 8192 {
		text = text[:8192]
	}
	if text == "" {
		return "unknown error"
	}
	return text
}
