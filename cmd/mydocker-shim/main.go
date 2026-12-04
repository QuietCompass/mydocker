// mydocker-shim is the restricted M3 keeper and long-lived Attempt init wrapper.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"mydocker/internal/isolation"
	"mydocker/internal/shim"
	"mydocker/internal/slim"
)

// init keeps either trusted security bootstrap on the initial process leader
// through credential changes and final exec; ordinary shim serving is unchanged.
func init() {
	if len(os.Args) > 1 && (os.Args[1] == "bootstrap-storage-init" || os.Args[1] == "bootstrap-workload" || os.Args[1] == "bootstrap-command-anchor" || os.Args[1] == "bootstrap-fixed-executor" || os.Args[1] == "bootstrap-fixed-command") {
		runtime.LockOSThread()
	}
	if len(os.Args) > 1 && executorSessionRoles[os.Args[1]].lockThread {
		runtime.LockOSThread()
	}
}

// main converts bootstrap or serving failure to a stable non-zero command
// status; internal workload/anchor helpers never enter a serving or retry path.
func main() {
	if len(os.Args) > 1 && os.Args[1] == "initialize-storage-node" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := runStorageNodeInitialization(ctx, os.Args[2:], slim.InitializeStorageActorNode); err != nil {
			fmt.Fprintln(os.Stderr, "storage node initialization:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "storage-actor" || os.Args[1] == "bootstrap-storage-init") {
		if err := runStorageActorCommand(os.Args[1:]); err != nil {
			if os.Args[1] == "bootstrap-storage-init" {
				fmt.Fprintln(os.Stderr, storageActorPID1Diagnostic(err))
			} else {
				fmt.Fprintln(os.Stderr, err)
			}
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "trusted-executor-tree-command" || os.Args[1] == "trusted-executor-tree-worker") {
		if len(os.Args) != 4 {
			fmt.Fprintln(os.Stderr, "fixed tree requires digest and scenario")
			os.Exit(1)
		}
		var err error
		if os.Args[1] == "trusted-executor-tree-command" {
			err = shim.RunTrustedExecutorTreeCommand(os.Args[2], os.Args[3])
		} else {
			err = shim.RunTrustedExecutorTreeWorker(os.Args[2], os.Args[3])
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "executor tree:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 {
		if role, found := executorSessionRoles[os.Args[1]]; found {
			if len(os.Args) != 3 {
				fmt.Fprintln(os.Stderr, "executor session requires original input digest")
				os.Exit(1)
			}
			if err := role.run(os.Args[2]); err != nil {
				fmt.Fprintln(os.Stderr, "executor session:", err)
				os.Exit(1)
			}
			return
		}
	}
	if len(os.Args) > 1 && (os.Args[1] == "bootstrap-fixed-executor" || os.Args[1] == "trusted-fixed-executor" || os.Args[1] == "bootstrap-fixed-command" || os.Args[1] == "trusted-fixed-command") {
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "fixed component requires original payload digest")
			os.Exit(1)
		}
		var err error
		switch os.Args[1] {
		case "bootstrap-fixed-executor":
			err = shim.RunFixedExecutorBootstrap(os.Args[2])
		case "trusted-fixed-executor":
			err = shim.RunTrustedFixedExecutor(os.Args[2])
		case "bootstrap-fixed-command":
			err = shim.RunFixedCommandBootstrap(os.Args[2])
		case "trusted-fixed-command":
			err = shim.RunTrustedFixedCommand(os.Args[2])
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "fixed component:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "bootstrap-command-anchor" || os.Args[1] == "trusted-command-anchor") {
		if len(os.Args) != 3 {
			_, _ = fmt.Fprintln(os.Stderr, "mydocker-shim anchor requires one payload digest")
			os.Exit(1)
		}
		var err error
		if os.Args[1] == "bootstrap-command-anchor" {
			err = shim.RunCommandAnchorBootstrap(os.Args[2])
		} else {
			err = shim.RunTrustedCommandAnchor(os.Args[2])
		}
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "mydocker-shim anchor: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "bootstrap-workload" {
		if len(os.Args) != 3 {
			_, _ = fmt.Fprintln(os.Stderr, "mydocker-shim workload bootstrap requires one payload digest")
			os.Exit(1)
		}
		if err := shim.RunWorkloadBootstrap(os.Args[2]); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "mydocker-shim workload bootstrap: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "bootstrap-init" {
		if err := runBootstrap(os.Args[2:], os.Stderr); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "mydocker-shim bootstrap: %v\n", err)
			os.Exit(1)
		}
		return
	}
	context, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(context, os.Args[1:], os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "mydocker-shim: %v\n", err)
		os.Exit(1)
	}
}

// executorSessionRoles binds the internal argv emitted by the parent to the
// matching sealed-input handler and its initial OS thread requirement.
var executorSessionRoles = map[string]struct {
	run        func(string) error
	lockThread bool
}{
	"bootstrap-executor-session":          {shim.RunExecutorSessionBootstrap, true},
	"trusted-executor-session":            {shim.RunTrustedExecutorSession, false},
	"bootstrap-executor-guard":            {shim.RunExecutorGuardBootstrap, true},
	"trusted-executor-guard":              {shim.RunTrustedExecutorGuard, true},
	"bootstrap-executor-session-command":  {shim.RunExecutorSessionCommandBootstrap, true},
	"trusted-executor-session-command":    {shim.RunTrustedExecutorSessionCommand, false},
	"bootstrap-external-executor":         {shim.RunExternalExecutorBootstrap, true},
	"bootstrap-external-executor-guard":   {shim.RunExternalExecutorGuardBootstrap, true},
	"trusted-external-executor-guard":     {shim.RunTrustedExternalExecutorGuard, true},
	"bootstrap-external-executor-command": {shim.RunExternalExecutorCommandBootstrap, true},
}

// run loads one private config and serves the selected wrapper until process shutdown.
func run(ctx context.Context, arguments []string, stderr io.Writer) error {
	if ctx == nil {
		return errors.New("shim command context must not be nil")
	}
	flags := flag.NewFlagSet("mydocker-shim", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "absolute path to private wrapper configuration")
	configEvidence := flags.String("config-evidence", "", "expected immutable wrapper configuration evidence")
	releaseFD := flags.Int("release-fd", -1, "parent-owned launch release pipe descriptor")
	bootstrapComplete := flags.Bool("bootstrap-complete", false, "validated PID1 bootstrap second exec")
	pidInode := flags.Uint64("pid-inode", 0, "bootstrap PID namespace inode")
	mountInode := flags.Uint64("mount-inode", 0, "bootstrap mount namespace inode")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *configPath == "" || flags.NArg() != 0 {
		return errors.New("exactly one -config path is required")
	}
	if *releaseFD >= 0 && *bootstrapComplete {
		return errors.New("launch release gate and bootstrap completion are mutually exclusive")
	}
	if *releaseFD >= 0 {
		if err := shim.WaitLaunchRelease(*releaseFD); err != nil {
			return err
		}
	} else if !*bootstrapComplete {
		return errors.New("shim requires a parent release gate or validated bootstrap completion")
	}
	config, err := shim.LoadRuntimeConfig(*configPath)
	if err != nil {
		return err
	}
	if *releaseFD >= 0 && config.Mode != shim.ModeKeeper {
		return errors.New("parent release gate entry accepts only keeper mode; init requires PID1 bootstrap completion")
	}
	if *configEvidence != "" {
		observed, err := shim.RuntimeConfigEvidence(config)
		if err != nil {
			return err
		}
		if observed != *configEvidence || config.WrapperEvidence != *configEvidence {
			return errors.New("runtime config differs from bootstrap evidence")
		}
	}
	if *bootstrapComplete {
		if err := shim.ValidateInitBootstrapCompletion(config, *configEvidence, *pidInode, *mountInode); err != nil {
			return err
		}
	}
	if config.Mode == shim.ModeKeeper {
		wrapper, err := shim.NewKeeper(config.KeeperSpec())
		if err != nil {
			return err
		}
		return serve(ctx, config.ControlSocket, wrapper)
	}
	return runInit(ctx, config)
}

// runBootstrap parses only fixed descriptor/inode arguments emitted by the
// production launcher and delegates the non-returning namespace reattach stage.
func runBootstrap(arguments []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("mydocker-shim bootstrap-init", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "absolute path to private wrapper configuration")
	configEvidence := flags.String("config-evidence", "", "expected immutable wrapper configuration evidence")
	utsFD := flags.Int("uts-fd", -1, "inherited UTS namespace descriptor")
	utsInode := flags.Uint64("uts-inode", 0, "expected UTS namespace inode")
	ipcFD := flags.Int("ipc-fd", -1, "inherited IPC namespace descriptor")
	ipcInode := flags.Uint64("ipc-inode", 0, "expected IPC namespace inode")
	networkFD := flags.Int("net-fd", -1, "inherited network namespace descriptor")
	networkInode := flags.Uint64("net-inode", 0, "expected network namespace inode")
	releaseFD := flags.Int("release-fd", -1, "parent-owned launch release pipe descriptor")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("bootstrap-init does not accept positional arguments")
	}
	if err := shim.WaitLaunchRelease(*releaseFD); err != nil {
		return err
	}
	return shim.RunInitBootstrap(shim.InitBootstrap{
		SchemaVersion: shim.InitBootstrapSchemaVersion, Executable: os.Args[0],
		ConfigPath: *configPath, ConfigEvidence: *configEvidence,
		Namespaces: []shim.BootstrapNamespace{
			{Type: isolation.NamespaceUTS, FD: *utsFD, Inode: *utsInode},
			{Type: isolation.NamespaceIPC, FD: *ipcFD, Inode: *ipcInode},
			{Type: isolation.NamespaceNetwork, FD: *networkFD, Inode: *networkInode},
		},
	})
}

// runInit retains the trusted runner and artifact stores before rootfs
// preparation, wiring both streams and completion to the same config-bound log.
// The quota header is durable before any gate can open. Cleanup preserves a
// separate sealing diagnostic without replacing the child outcome.
func runInit(ctx context.Context, config shim.RuntimeConfig) error {
	return runInitWithRuntime(ctx, config, productionInitRuntime())
}

// runInitWithRuntime follows the production construction order with explicit
// injectable boundaries; no dependency may replace the original config authority.
func runInitWithRuntime(ctx context.Context, config shim.RuntimeConfig, deps initRuntimeDependencies) (resultErr error) {
	if ctx == nil {
		return errors.New("init context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := deps.validate(); err != nil {
		return err
	}
	// Validate immutable authority before retaining the trusted runner or artifacts.
	if _, err := shim.RuntimeOutputQuotaBinding(config); err != nil {
		return err
	}
	runner, closeRunner, err := deps.runner(config)
	if err != nil {
		return err
	}
	if runner == nil || closeRunner == nil {
		return errors.New("init runner lacks complete ownership")
	}
	defer func() {
		resultErr = errors.Join(resultErr, closeRunner())
	}()
	ownerDirectory, retainedConfig, err := deps.retain(config)
	if err != nil {
		return err
	}
	defer func() {
		resultErr = errors.Join(resultErr, ownerDirectory.Close())
	}()
	controller, closeController, err := deps.controller(config, ownerDirectory)
	if err != nil {
		return err
	}
	if closeController == nil {
		return errors.New("init controller lacks ownership cleanup")
	}
	defer func() { resultErr = errors.Join(resultErr, closeController()) }()
	if (controller == nil) != (config.EffectiveWallTime == nil) {
		return errors.New("init time controller differs from explicit policy")
	}
	logs, err := openInitLogStore(config)
	if err != nil {
		return err
	}
	defer func() {
		resultErr = errors.Join(resultErr, logs.Close())
	}()
	terminal, err := shim.NewFileTerminalStore(retainedConfig.TerminalPath)
	if err != nil {
		return err
	}
	preparer := shim.NewPID1RootfsPreparer(int(ownerDirectory.Fd()))
	if config.Workspace != nil {
		preparer, err = shim.NewPID1RootfsPreparerWithWorkspace(int(ownerDirectory.Fd()), *config.Workspace, config.EffectiveRootfsView)
		if err != nil {
			return err
		}
	} else if config.EffectiveRootfsView != nil {
		preparer, err = shim.NewPID1RootfsPreparerWithView(int(ownerDirectory.Fd()), *config.EffectiveRootfsView)
		if err != nil {
			return err
		}
	}
	wrapper, err := deps.wrapper(config.InitSpec(), runner, terminal, preparer, logs, controller)
	if err != nil {
		return err
	}
	defer func() {
		resultErr = errors.Join(resultErr, wrapper.OutputSealError())
	}()
	return deps.serve(ctx, retainedConfig.ControlSocket, wrapper)
}

// serve binds the private control endpoint, keeps the wrapper resident across
// daemon connections, and joins socket cleanup failure into its final result.
func serve(ctx context.Context, socketPath string, wrapper *shim.Wrapper) (resultErr error) {
	server, err := shim.NewControlServer(socketPath, wrapper)
	if err != nil {
		return err
	}
	defer func() {
		resultErr = errors.Join(resultErr, server.Close())
	}()
	return server.Serve(ctx)
}

// storageActorPID1Diagnostic bounds the fixed PID1's single final stderr write
// below PIPE_BUF so it can exit even before the parent reads the private pipe.
// The final newline occupies the last byte of the 2048-byte observation.
func storageActorPID1Diagnostic(cause error) string {
	const limit = 2047
	s := cause.Error()
	if len(s) > limit {
		return s[:limit-3] + "..."
	}
	return s
}
