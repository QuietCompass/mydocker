//go:build !linux || !amd64

package security

import "errors"

// restrictedSeccomp refuses to invent syscall numbers on an unsupported ABI.
func restrictedSeccomp() (SeccompPolicy, error) {
	return SeccompPolicy{}, errors.New("restricted-v1 supports only Linux amd64")
}

// Apply fails before changing process state on unsupported platforms.
func Apply(Policy) error {
	return errors.New("restricted-v1 enforcement supports only Linux amd64")
}

// VerifyProcess cannot claim kernel policy verification on unsupported platforms.
func VerifyProcess(int, Policy) error {
	return errors.New("restricted-v1 verification supports only Linux amd64")
}
