package main

import (
	"errors"

	"mydocker/internal/logstore"
	"mydocker/internal/shim"
)

// newLoggedInitWrapper binds both writers and the completion sealer to one
// already-open Store before a production wrapper can expose its start gate.
// This helper performs no process creation or rootfs preparation.
func newLoggedInitWrapper(spec shim.InitSpec, runner shim.ChildRunner, terminal shim.TerminalStore, rootfs shim.RootfsPreparer, logs *logstore.Store, controllers ...*shim.WallTimeController) (*shim.Wrapper, error) {
	if len(controllers) > 1 {
		return nil, errors.New("init output accepts at most one time controller")
	}
	var controller *shim.WallTimeController
	if len(controllers) == 1 {
		controller = controllers[0]
	}
	return shim.NewLoggedInit(spec, runner, terminal, rootfs, logs, controller)
}
