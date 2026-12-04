//go:build linux && amd64

package shim

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"

	"mydocker/internal/logstore"
)

// ExecutorInitRuntime owns the original artifact directory duplicate and the
// log, timer, socket and closed-gate wrapper built from it. The storage actor
// retains the runner and mount owners until it can independently retire them.
type ExecutorInitRuntime struct {
	owner   *os.File
	logs    *logstore.Store
	timer   *WallTimeController
	server  *ControlServer
	wrapper *Wrapper

	mu       sync.Mutex
	cancel   context.CancelFunc
	done     chan struct{}
	closed   bool
	closeErr error
}

// PrepareExecutorInitClock captures the optional PID1 clock before pivot and
// compares its observed boot to the actor's sealed birth. The caller owns the
// unarmed controller until OpenExecutorInitRuntime succeeds.
func PrepareExecutorInitClock(config RuntimeConfig, owner *os.File, bootID string) (*WallTimeController, error) {
	controller, err := NewRuntimeWallTimeController(config, owner)
	if err != nil || controller == nil {
		return controller, err
	}
	if controller.binding.Clock.BootID != bootID {
		return nil, errors.Join(errors.New("Executor wall-time boot differs from actor birth"), controller.Close())
	}
	return controller, nil
}

// verifyExecutorInitClock rechecks the pre-pivot clock domain and original
// anchor directory before the gated wrapper can publish a control endpoint.
func verifyExecutorInitClock(ctx context.Context, timer *WallTimeController, config RuntimeConfig, owner *os.File) (resultErr error) {
	if timer == nil && config.EffectiveWallTime == nil {
		return nil
	}
	if err := timer.ValidateFor(config.InitSpec()); err != nil {
		return err
	}
	timer.mu.Lock()
	defer timer.mu.Unlock()
	clock, ok := timer.clock.(*systemWallTimeClock)
	if !ok || timer.closed || timer.started || clock.identity != timer.binding.Clock {
		return errors.New("Executor wall-time requires its fresh original PID1 clock")
	}
	store, ok := timer.store.(*FileWallTimeAnchorStore)
	if !ok || !reflect.DeepEqual(store.binding, timer.binding) {
		return errors.New("Executor wall-time lacks its bound original anchor store")
	}
	if err := store.enter(ctx); err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, store.leave()) }()
	err := executorFileControl(owner, func(fd uintptr) error {
		actual, err := store.ops.Stat(int(fd))
		if err != nil || !sameWallTimeAnchorObject(actual, store.identity) {
			return errors.Join(ErrUnsafeArtifact, err)
		}
		return validateWallTimeAnchorDirectory(actual)
	})
	if err != nil {
		return err
	}
	_, err = clock.Now()
	return err
}

// OpenExecutorInitRuntime binds a control socket only after the supplied runner
// and signed config agree and the log and terminal are anchored in the original
// Streams directory. It adopts the pre-pivot timer on success. The caller
// retains ownerDir, runner and rootfs on every return.
func OpenExecutorInitRuntime(ctx context.Context, config RuntimeConfig, ownerDir *os.File, runner ChildRunner, rootfs RootfsPreparer, timer *WallTimeController) (*ExecutorInitRuntime, error) {
	if ctx == nil || rootfs == nil || config.Executor == nil || config.Storage == nil {
		return nil, errors.New("external init requires its context, rootfs, Executor and storage")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	binding, err := RuntimeOutputQuotaBinding(config)
	if err != nil {
		return nil, err
	}
	authority, ok := runner.(*externalExecutorRunner)
	if !ok || authority == nil {
		return nil, errors.New("external init requires the actor's original runner")
	}
	spec := config.InitSpec()
	if err := authority.verifyExecutorInit(spec); err != nil {
		return nil, err
	}
	parent := filepath.Dir(config.ControlSocket)
	if filepath.Base(parent) != config.Owner.Token || filepath.Dir(config.TerminalPath) != parent || filepath.Dir(config.LogPath) != parent ||
		filepath.Base(config.ControlSocket) != "control.sock" || filepath.Base(config.TerminalPath) != "terminal.json" || filepath.Base(config.LogPath) != "workload.log" {
		return nil, errors.New("external init requires the original Attempt artifact names")
	}
	return bindExecutorInitArtifacts(ctx, config, ownerDir, runner, rootfs, binding, timer)
}

// bindExecutorInitArtifacts wires the two init entry points' common supervision
// to one retained actor directory. NewLoggedInit rechecks the concrete runner
// for every Executor config before any control endpoint becomes visible.
func bindExecutorInitArtifacts(ctx context.Context, config RuntimeConfig, ownerDir *os.File, runner ChildRunner, rootfs RootfsPreparer, binding *logstore.QuotaBinding, timer *WallTimeController) (_ *ExecutorInitRuntime, resultErr error) {
	r := &ExecutorInitRuntime{}
	var err error
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, r.closeFiles())
		}
	}()
	r.owner, err = duplicateExternalOriginal(ownerDir)
	if err != nil {
		return nil, err
	}
	root := "/proc/self/fd/" + strconv.FormatUint(uint64(r.owner.Fd()), 10)
	terminal, err := NewFileTerminalStore(filepath.Join(root, filepath.Base(config.TerminalPath)))
	if err != nil {
		return nil, err
	}
	if err := verifyExecutorInitClock(ctx, timer, config, r.owner); err != nil {
		return nil, err
	}
	r.logs, err = logstore.OpenAt(r.owner, filepath.Base(config.LogPath), logstore.Identity{ContainerID: config.ContainerID, AttemptID: config.AttemptID}, binding)
	if err != nil {
		return nil, err
	}
	r.wrapper, err = NewLoggedInit(config.InitSpec(), runner, terminal, rootfs, r.logs, timer)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.server, err = NewControlServer(filepath.Join(root, filepath.Base(config.ControlSocket)), r.wrapper)
	if err != nil {
		return nil, err
	}
	r.timer = timer
	return r, nil
}

// Wrapper returns the original closed-gate supervisor for the actor's exact
// PrepareRootfs transaction. Closing this runtime retires its start authority.
func (r *ExecutorInitRuntime) Wrapper() *Wrapper { return r.wrapper }

// Serve runs once and joins every accepted control request before it returns.
// A caller that cancels serving still owns this runtime until Close succeeds.
func (r *ExecutorInitRuntime) Serve(ctx context.Context) error {
	if ctx == nil {
		return errors.New("external init control requires context")
	}
	r.mu.Lock()
	if r.closed || r.done != nil {
		r.mu.Unlock()
		return errors.New("external init control is closed or already served")
	}
	ctx, r.cancel = context.WithCancel(ctx)
	r.done = make(chan struct{})
	done, cancel := r.done, r.cancel
	r.mu.Unlock()
	defer close(done)
	defer cancel()
	return r.server.Serve(ctx)
}

// Close retires an idle gate or a durably finalized Attempt, joins its control
// service, and closes owned descriptors. An in-flight or unconfirmed Attempt
// keeps all originals and its control service; callers may retry after Inspect.
func (r *ExecutorInitRuntime) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return r.closeErr
	}
	w := r.wrapper
	w.mu.Lock()
	if w.starting || w.child != nil || w.finalizing || w.quiescenceErr != nil || w.persistenceErr != nil || w.outputSealErr != nil || w.rootfsStarted && w.rootfs == nil && w.rootfsErr == nil {
		w.mu.Unlock()
		return errors.New("external init still owns an active or unconfirmed operation")
	}
	w.runtimeClosed = true
	w.mu.Unlock()
	r.closed = true
	if r.cancel != nil {
		r.cancel()
		<-r.done
	}
	r.closeErr = r.closeFiles()
	return r.closeErr
}

// closeFiles releases resources in reverse construction order, retaining every
// error for partial construction and for the sole successful gate retirement.
func (r *ExecutorInitRuntime) closeFiles() (err error) {
	if r.server != nil {
		err = errors.Join(err, r.server.Close())
	}
	if r.logs != nil {
		err = errors.Join(err, r.logs.Close())
	}
	if r.timer != nil {
		err = errors.Join(err, r.timer.Close())
	}
	if r.owner != nil {
		err = errors.Join(err, r.owner.Close())
	}
	return err
}
