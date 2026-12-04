package slim

import (
	"mydocker/internal/domain"
	"mydocker/internal/shim"
)

// prepareInitRuntimeConfig constructs the real immutable launch document in
// security/view/Workspace/output/wall-time order. It does not publish artifacts or launch
// a process; the caller retains the wall-time execution gate until a timer exists.
func prepareInitRuntimeConfig(request InitLaunch, bootstrapEvidence string) (shim.RuntimeConfig, error) {
	config := shim.RuntimeConfig{
		SchemaVersion: shim.SchemaVersion, Mode: shim.ModeInit, Owner: request.Owner,
		SandboxID: request.SandboxID, ContainerID: domain.ContainerID(request.Owner.Target.ID), AttemptID: request.AttemptID,
		BootstrapEvidence: bootstrapEvidence, ControlSocket: request.Paths.ControlSocket,
		TerminalPath: request.Paths.Terminal, LogPath: request.Paths.Log, Process: request.Process.Clone(),
	}
	config, err := shim.BindRuntimeSecurity(config)
	if err != nil {
		return shim.RuntimeConfig{}, err
	}
	viewImage := ""
	if request.RootfsView != nil {
		viewImage = request.ImageDigest
	}
	config, err = shim.BindRuntimeRootfsView(config, request.RootfsView, viewImage)
	if err != nil {
		return shim.RuntimeConfig{}, err
	}
	workspaceImage := ""
	if request.Workspace != nil {
		workspaceImage = request.ImageDigest
	}
	config, err = shim.BindRuntimeWorkspace(config, request.Workspace, workspaceImage)
	if err != nil {
		return shim.RuntimeConfig{}, err
	}
	config, err = shim.BindRuntimeOutputQuota(config, request.OutputSpoolLimitBytes)
	if err != nil {
		return shim.RuntimeConfig{}, err
	}
	config, err = shim.BindRuntimeWallTime(config, request.WallTimeLimitMilliseconds)
	if err != nil {
		return shim.RuntimeConfig{}, err
	}
	return shim.BindRuntimeIO(config, request.IO)
}
