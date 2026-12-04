//go:build !linux || !amd64

package security

import "errors"

// executorCommandSeccompV2 refuses to compile the reference-transfer restrictions for an unreviewed syscall ABI.
func executorCommandSeccompV2(SeccompPolicy) (SeccompPolicy, error) {
	return SeccompPolicy{}, errors.New("executor-ec-v2 requires linux/amd64")
}
