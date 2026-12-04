//go:build !linux || !amd64

package shim

import "errors"

// RunWorkloadBootstrap refuses unsupported ABI execution before any host action.
func RunWorkloadBootstrap(string) error {
	return errors.New("restricted workload bootstrap supports only Linux amd64")
}

// RunCommandAnchorBootstrap rejects an unreviewed ABI before any helper action.
func RunCommandAnchorBootstrap(string) error {
	return errors.New("trusted anchor requires Linux amd64")
}

// RunTrustedCommandAnchor refuses the fixed anchor role on unsupported platforms.
func RunTrustedCommandAnchor(string) error { return errors.New("trusted anchor requires Linux amd64") }

// RunFixedExecutorBootstrap refuses the internal fixed-E role on an unreviewed
// ABI before consuming any descriptor or attempting child birth.
func RunFixedExecutorBootstrap(string) error {
	return errors.New("fixed executor requires Linux amd64")
}

// RunTrustedFixedExecutor refuses the private E control protocol outside the
// reviewed platform; it never serves an ordinary command as a fallback.
func RunTrustedFixedExecutor(string) error { return errors.New("fixed executor requires Linux amd64") }

// RunFixedCommandBootstrap refuses C filter addition on unsupported platforms.
func RunFixedCommandBootstrap(string) error { return errors.New("fixed command requires Linux amd64") }

// RunTrustedFixedCommand refuses even the fixed output role on an unsupported
// ABI; this stub grants no public command execution capability.
func RunTrustedFixedCommand(string) error { return errors.New("fixed command requires Linux amd64") }
