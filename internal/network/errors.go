package network

import "errors"

var (
	// ErrNetworkNotFound reports a public ID absent from the immutable catalog.
	ErrNetworkNotFound = errors.New("network is not configured")
	// ErrConfigurationDrift reports persisted evidence that no longer matches the trusted catalog.
	ErrConfigurationDrift = errors.New("network configuration digest drift")
	// ErrAddressUnavailable reports a requested IPv4 address that is forbidden or already reserved.
	ErrAddressUnavailable = errors.New("requested network address is unavailable")
	// ErrAddressPoolExhausted reports a network with no remaining allocatable IPv4 address.
	ErrAddressPoolExhausted = errors.New("network address pool is exhausted")
	// ErrHostPortConflict reports a node-global host binding already claimed by another allocation.
	ErrHostPortConflict = errors.New("host port binding conflicts with an existing allocation")
	// ErrDependencyUnavailable reports a receipt dependency that is absent, unknown, or drifted.
	ErrDependencyUnavailable = errors.New("network resource dependency is unavailable")
	// ErrResourceBusy reports cleanup attempted before all dependent network effects were proven absent.
	ErrResourceBusy = errors.New("network resource still has a present or unknown dependent")
	// ErrUnsafeObservation reports host evidence that cannot prove the requested owner-bound identity.
	ErrUnsafeObservation = errors.New("network host observation is not ownership-safe")
)
