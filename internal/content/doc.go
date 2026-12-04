//go:build linux

// Package content stores immutable, SHA-256-addressed OCI content blobs below
// one owner-only Linux filesystem root. It validates bytes before publication
// and never treats a caller-supplied path as content authority.
package content
