//go:build !linux || !amd64

package main

import "errors"

// runStorageActorCommand rejects the Linux amd64 actor before opening any
// operator configuration or treating inherited descriptors as originals.
func runStorageActorCommand([]string) error {
	return errors.New("storage actor requires Linux amd64")
}
