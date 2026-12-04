//go:build !linux || !amd64

package executorabi

import (
	"errors"
	"os"
)

// Parent cannot acquire runtime birth authority on an unsupported platform.
// The wire codec remains portable; actual process ownership is Linux/amd64.
type Parent struct{}

// ConnectParent refuses before reading, writing, closing or adopting any caller
// file on platforms without the reviewed clone-pidfd and wait ABI.
func ConnectParent(input, output *os.File) (*Parent, error) {
	return nil, errors.New("executor parent requires linux/amd64")
}

// Scope returns no routing identity because an unsupported adapter never
// establishes the root handshake or retains a runtime owner.
func (parent *Parent) Scope() Scope { return Scope{} }

// Exchange refuses all mutations without touching descriptors or creating a
// fallback child using a different platform's process semantics.
func (parent *Parent) Exchange(command uint64, action string, intent *Command, data []byte, rows, columns uint16) (Frame, error) {
	return Frame{}, errors.New("executor parent requires linux/amd64")
}
