//go:build linux && !amd64

package shim

import "errors"

// captureIODNSOriginal rejects the amd64-only identity ABI if I/O is required.
func (preparer *PID1RootfsPreparer) captureIODNSOriginal(int) error {
	if preparer.ioRequired {
		return errors.New("managed I/O requires Linux amd64")
	}
	return nil
}

// captureIODNSTarget preserves legacy preparation without inventing I/O facts.
func (preparer *PID1RootfsPreparer) captureIODNSTarget() error {
	if preparer.ioRequired {
		return errors.New("managed I/O requires Linux amd64")
	}
	return nil
}
