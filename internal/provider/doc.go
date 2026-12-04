// Package provider defines the provider-neutral host-resource boundary used by
// lifecycle orchestration and recovery through M4C. The package contains
// contracts, validation, and rollback dispatch only; concrete host syscall
// providers live behind these interfaces.
package provider
