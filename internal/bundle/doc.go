// Package bundle builds and durably publishes the versioned, per-Attempt
// execution input consumed by mydocker's in-process Linux runtime boundary.
//
// A bundle is not an OCI runtime-spec claim. This package does not mount a
// filesystem, create a namespace or cgroup, or start a process.
package bundle
