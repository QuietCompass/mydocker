//go:build !linux

package isolation

// mkdirWorkspaceAt refuses workspace effects outside Linux.
func (systemOps) mkdirWorkspaceAt(int) error { return ErrUnsupportedPlatform }

// setWorkspaceUmask rejects unsupported platforms without changing process state.
func (systemOps) setWorkspaceUmask(int) (int, error) { return 0, ErrUnsupportedPlatform }

// workspaceDirectoryEmpty refuses to synthesize Linux target absence.
func (systemOps) workspaceDirectoryEmpty(int) error { return ErrUnsupportedPlatform }

// readWorkspaceProc refuses to synthesize Linux procfs evidence.
func (systemOps) readWorkspaceProc(string, int64) ([]byte, error) { return nil, ErrUnsupportedPlatform }
