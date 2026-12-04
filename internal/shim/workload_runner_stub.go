//go:build !linux || !amd64

package shim

import "errors"

// NewRuntimeChildRunner preserves legacy runner selection but refuses the
// restricted-v1 ABI outside Linux amd64 without opening files or starting work.
func NewRuntimeChildRunner(config RuntimeConfig) (ChildRunner, func() error, error) {
	if err := config.Validate(); err != nil {
		return nil, nil, err
	}
	if config.Mode != ModeInit || config.Process.Security != nil {
		return nil, nil, errors.New("restricted workload bootstrap requires Linux amd64")
	}
	return OSChildRunner{}, func() error { return nil }, nil
}
