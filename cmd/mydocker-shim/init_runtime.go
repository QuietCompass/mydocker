package main

import (
	"context"
	"errors"
	"os"

	"mydocker/internal/logstore"
	"mydocker/internal/shim"
)

// initRuntimeDependencies exposes only existing entry-point construction and
// serving boundaries. Production always supplies the concrete factories below;
// ordinary tests can stop before any process, namespace, or timer syscall.
type initRuntimeDependencies struct {
	runner     func(shim.RuntimeConfig) (shim.ChildRunner, func() error, error)
	retain     func(shim.RuntimeConfig) (*os.File, shim.RuntimeConfig, error)
	controller func(shim.RuntimeConfig, *os.File) (*shim.WallTimeController, func() error, error)
	wrapper    func(shim.InitSpec, shim.ChildRunner, shim.TerminalStore, shim.RootfsPreparer, *logstore.Store, *shim.WallTimeController) (*shim.Wrapper, error)
	serve      func(context.Context, string, *shim.Wrapper) error
}

// productionInitRuntime binds the original config to the real retained-clock
// controller and passes that exact controller to the existing logged wrapper.
func productionInitRuntime() initRuntimeDependencies {
	return initRuntimeDependencies{
		runner: shim.NewRuntimeChildRunner, retain: retainInitArtifacts,
		controller: newInitWallTimeController,
		wrapper: func(spec shim.InitSpec, runner shim.ChildRunner, terminal shim.TerminalStore, rootfs shim.RootfsPreparer, logs *logstore.Store, controller *shim.WallTimeController) (*shim.Wrapper, error) {
			return newLoggedInitWrapper(spec, runner, terminal, rootfs, logs, controller)
		},
		serve: serve,
	}
}

// newInitWallTimeController captures the original config authority before pivot;
// nil policy retains the historical no-controller/no-clock-I/O behavior.
func newInitWallTimeController(config shim.RuntimeConfig, owner *os.File) (*shim.WallTimeController, func() error, error) {
	controller, err := shim.NewRuntimeWallTimeController(config, owner)
	if err != nil {
		return nil, nil, err
	}
	closeController := func() error { return nil }
	if controller != nil {
		closeController = controller.Close
	}
	return controller, closeController, nil
}

// validate requires all explicit seams instead of silently falling back to
// system operations when an ordinary test intentionally supplies a dependency.
func (deps initRuntimeDependencies) validate() error {
	if deps.runner == nil || deps.retain == nil || deps.controller == nil || deps.wrapper == nil || deps.serve == nil {
		return errors.New("init runtime construction dependencies incomplete")
	}
	return nil
}
