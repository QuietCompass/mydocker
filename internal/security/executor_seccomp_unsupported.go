//go:build !linux || !amd64

package security

import "errors"

// executorSeccompFilters refuses to generate syscall policy for an unreviewed ABI.
func executorSeccompFilters() (SeccompPolicy, SeccompPolicy, error) {
	return SeccompPolicy{}, SeccompPolicy{}, errors.New("executor-ec-v1 requires linux/amd64")
}
