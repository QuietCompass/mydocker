//go:build !linux || !amd64

package security

import "errors"

// storageGuardSeccomp rejects unsupported ABIs without producing installable BPF.
func storageGuardSeccomp() (SeccompPolicy, error) {
	return SeccompPolicy{}, errors.New("storage execution guard requires linux/amd64")
}

// ApplyWithStorageGuard refuses unsupported platforms before changing process state.
func ApplyWithStorageGuard(Policy, StorageGuardPolicy) error {
	return errors.New("storage execution guard requires linux/amd64")
}

// VerifyProcessWithStorageGuard cannot publish execution evidence on another ABI.
func VerifyProcessWithStorageGuard(int, Policy, StorageGuardPolicy) error {
	return errors.New("storage execution guard requires linux/amd64")
}
