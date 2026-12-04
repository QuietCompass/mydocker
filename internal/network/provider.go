package network

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/state"
)

var _ providerapi.NetworkProvider = (*Provider)(nil)

// Provider composes immutable configuration, transactional state IPAM, and a
// typed host adapter into the checkpointable M4C NetworkProvider contract.
type Provider struct {
	store   state.Store
	host    HostOps
	catalog *Catalog
	hostMu  sync.Mutex
}

// NewProvider validates all dependencies and configuration before publishing
// a provider; construction performs no state mutation or host operation.
func NewProvider(store state.Store, host HostOps, configs ...Config) (*Provider, error) {
	catalog, err := NewCatalog(configs...)
	if err != nil {
		return nil, err
	}
	return NewProviderWithCatalog(store, host, catalog)
}

// NewProviderWithCatalog wires an already validated immutable catalog to state
// and HostOps without performing capability checks or other side effects.
func NewProviderWithCatalog(store state.Store, host HostOps, catalog *Catalog) (*Provider, error) {
	if store == nil || host == nil || catalog == nil || len(catalog.entries) == 0 {
		return nil, errors.New("network provider requires state, HostOps, and a non-empty catalog")
	}
	return &Provider{store: store, host: host, catalog: catalog}, nil
}

// ResolveIntent performs only validated catalog lookup and returns no private
// bridge, CIDR, gateway, firewall, path, or interface identity.
func (provider *Provider) ResolveIntent(ctx context.Context, request providerapi.ResolveNetworkIntentRequest) (providerapi.ResolvedNetworkIntent, error) {
	if err := request.Validate(); err != nil {
		return providerapi.ResolvedNetworkIntent{}, providerapi.MarkNoEffect(err)
	}
	if err := ctx.Err(); err != nil {
		return providerapi.ResolvedNetworkIntent{}, providerapi.MarkNoEffect(err)
	}
	entry, err := provider.catalog.Resolve(providerapi.OpaqueID(request.Intent.Attachments[0]))
	if err != nil {
		return providerapi.ResolvedNetworkIntent{}, providerapi.MarkNoEffect(err)
	}
	if err := validateConfiguredPolicy(request.Intent, entry.config); err != nil {
		return providerapi.ResolvedNetworkIntent{}, providerapi.MarkNoEffect(err)
	}
	return providerapi.ResolvedNetworkIntent{NetworkID: entry.config.NetworkID, ConfigDigest: entry.digest}, nil
}

// validateConfiguredPolicy rejects public control, preview, or egress intent
// outside the operator's exact network catalog before any allocation or host
// mutation can occur.
func validateConfiguredPolicy(intent domain.NetworkIntent, config Config) error {
	for index, mapping := range intent.ControlPortMappings {
		if !containsString(config.ControlPublishAddresses, mapping.HostAddress) || !containsPublishPort(config.ControlPublishPorts, mapping.Protocol, mapping.HostPort) {
			return domain.NewError(domain.CodeInvalidArgument,
				fmt.Sprintf("network.control_port_mappings[%d]", index),
				"host address, protocol, or port is outside the configured control publication policy")
		}
	}
	for index, mapping := range intent.PreviewPortMappings {
		wildcard := mapping.HostAddress == "" || mapping.HostAddress == "0.0.0.0"
		if wildcard && !config.AllowWildcardPreview || !wildcard && !containsString(config.PreviewPublishAddresses, mapping.HostAddress) ||
			!containsPublishPort(config.PreviewPublishPorts, mapping.Protocol, mapping.HostPort) {
			return domain.NewError(domain.CodeInvalidArgument,
				fmt.Sprintf("network.preview_port_mappings[%d]", index),
				"host address, protocol, or port is outside the configured preview publication policy")
		}
	}
	for index, endpoint := range intent.EgressAllowlist {
		if !containsEgress(config.AllowedEgress, endpoint) {
			return domain.NewError(domain.CodeInvalidArgument,
				fmt.Sprintf("network.egress_allowlist[%d]", index),
				"is outside the configured egress policy")
		}
	}
	return nil
}

// InspectNetworkCapabilities delegates one read-only typed preflight and never
// mutates state or invokes any HostOps acquisition method.
func (provider *Provider) InspectNetworkCapabilities(ctx context.Context, requirements providerapi.NetworkRequirements) (providerapi.NetworkCapabilities, error) {
	if err := requirements.Validate(); err != nil {
		return providerapi.NetworkCapabilities{}, providerapi.MarkNoEffect(err)
	}
	capabilities, err := provider.host.InspectCapabilities(ctx, requirements)
	if err != nil {
		return providerapi.NetworkCapabilities{}, providerapi.MarkNoEffect(err)
	}
	return capabilities, nil
}

// EnsureAllocation atomically reuses or creates the immutable state-v6 IP and
// host-port reservation before returning its deterministic recovery receipt.
func (provider *Provider) EnsureAllocation(ctx context.Context, request providerapi.NetworkAllocationRequest) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	entry, err := provider.resolveCurrent(request.Network)
	if err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	var receipt ownership.Receipt
	var callbackErr error
	err = provider.store.Update(ctx, func(tx state.Tx) error {
		var stored state.NetworkAllocationRecord
		stored, callbackErr = ensureAllocationInTransaction(tx, entry, request)
		if callbackErr != nil {
			return callbackErr
		}
		receipt, callbackErr = allocationReceipt(stored)
		return callbackErr
	})
	if err != nil {
		if callbackErr != nil {
			return ownership.Receipt{}, providerapi.MarkNoEffect(err)
		}
		// A storage error after the callback returned success can be commit-
		// ambiguous, so it must not be mislabeled as a proven no-effect error.
		return ownership.Receipt{}, err
	}
	return receipt, nil
}

// EnsureLink verifies the durable allocation and invokes only the typed veth
// acquisition boundary; unclassified HostOps failures remain ambiguity-safe.
func (provider *Provider) EnsureLink(ctx context.Context, request providerapi.NetworkLinkRequest) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	entry, scope, allocation, err := provider.acquisitionScope(ctx, request.Owner, request.SandboxID, request.Namespace, request.Intent, request.Network, request.Allocation)
	if err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	spec := LinkSpec{Scope: scope, LocalID: localID(request.Owner, entry.config.NetworkID, ownership.KindNetworkLink), Allocation: allocation}
	if err := spec.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	provider.hostMu.Lock()
	defer provider.hostMu.Unlock()
	if err := provider.requireDependencies(ctx, allocation); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	evidence, err := provider.host.EnsureLink(ctx, spec)
	if err != nil {
		return ownership.Receipt{}, err
	}
	return stageReceipt(scope, ownership.KindNetworkLink, []ownership.Receipt{allocation}, evidence)
}

// EnsureBridgeAttachment verifies link evidence before asking HostOps to bind
// the exact owner-scoped peer to the catalog-selected bridge.
func (provider *Provider) EnsureBridgeAttachment(ctx context.Context, request providerapi.BridgeAttachmentRequest) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	entry, scope, allocation, err := provider.acquisitionScope(ctx, request.Owner, request.SandboxID, request.Namespace, request.Intent, request.Network, request.Allocation)
	if err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	spec := BridgeAttachmentSpec{
		Scope: scope, LocalID: localID(request.Owner, entry.config.NetworkID, ownership.KindBridgeAttachment),
		Allocation: allocation, Link: request.Link.Clone(),
	}
	if err := spec.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	provider.hostMu.Lock()
	defer provider.hostMu.Unlock()
	if err := provider.requireDependencies(ctx, allocation, request.Link); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	evidence, err := provider.host.EnsureBridgeAttachment(ctx, spec)
	if err != nil {
		return ownership.Receipt{}, err
	}
	return stageReceipt(scope, ownership.KindBridgeAttachment, []ownership.Receipt{allocation, request.Link}, evidence)
}

// EnsureNetworkConfiguration verifies link and bridge membership before the
// namespace-bound address and route configuration HostOps call.
func (provider *Provider) EnsureNetworkConfiguration(ctx context.Context, request providerapi.NetworkConfigurationRequest) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	entry, scope, allocation, err := provider.acquisitionScope(ctx, request.Owner, request.SandboxID, request.Namespace, request.Intent, request.Network, request.Allocation)
	if err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	spec := NetworkConfigurationSpec{
		Scope: scope, LocalID: localID(request.Owner, entry.config.NetworkID, ownership.KindNetworkConfiguration),
		Allocation: allocation, Link: request.Link.Clone(), Attachment: request.Attachment.Clone(),
	}
	if err := spec.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	provider.hostMu.Lock()
	defer provider.hostMu.Unlock()
	if err := provider.requireDependencies(ctx, allocation, request.Link, request.Attachment); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	evidence, err := provider.host.EnsureNetworkConfiguration(ctx, spec)
	if err != nil {
		return ownership.Receipt{}, err
	}
	return stageReceipt(scope, ownership.KindNetworkConfiguration, []ownership.Receipt{allocation, request.Link, request.Attachment}, evidence)
}

// EnsureFirewall verifies the complete link/configuration prefix before
// applying the exact immutable port-mapping and forwarding ruleset.
func (provider *Provider) EnsureFirewall(ctx context.Context, request providerapi.FirewallRequest) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	entry, scope, allocation, err := provider.acquisitionScope(ctx, request.Owner, request.SandboxID, request.Namespace, request.Intent, request.Network, request.Allocation)
	if err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	spec := FirewallSpec{
		Scope: scope, LocalID: localID(request.Owner, entry.config.NetworkID, ownership.KindFirewallRules),
		Allocation: allocation, Link: request.Link.Clone(), Attachment: request.Attachment.Clone(), Configuration: request.Configuration.Clone(),
	}
	if err := spec.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	provider.hostMu.Lock()
	defer provider.hostMu.Unlock()
	if err := provider.requireDependencies(ctx, allocation, request.Link, request.Attachment, request.Configuration); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	evidence, err := provider.host.EnsureFirewall(ctx, spec)
	if err != nil {
		return ownership.Receipt{}, err
	}
	return stageReceipt(scope, ownership.KindFirewallRules, []ownership.Receipt{allocation, request.Link, request.Attachment, request.Configuration}, evidence)
}

// VerifyNetwork requires all five live receipts and projects only the public
// network ID, address, gateway, mappings, and ready state.
func (provider *Provider) VerifyNetwork(ctx context.Context, request providerapi.NetworkVerificationRequest) (domain.NetworkStatus, error) {
	if err := request.Validate(); err != nil {
		return domain.NetworkStatus{}, providerapi.MarkNoEffect(err)
	}
	_, scope, allocation, err := provider.acquisitionScope(ctx, request.Owner, request.SandboxID, request.Namespace, request.Intent, request.Network, request.Allocation)
	if err != nil {
		return domain.NetworkStatus{}, providerapi.MarkNoEffect(err)
	}
	spec := VerificationSpec{
		Scope: scope, Allocation: allocation, Link: request.Link.Clone(), Attachment: request.Attachment.Clone(),
		Configuration: request.Configuration.Clone(), Firewall: request.Firewall.Clone(),
	}
	if err := spec.Validate(); err != nil {
		return domain.NetworkStatus{}, providerapi.MarkNoEffect(err)
	}
	if err := provider.requireDependencies(ctx, allocation, request.Link, request.Attachment, request.Configuration, request.Firewall); err != nil {
		return domain.NetworkStatus{}, providerapi.MarkNoEffect(err)
	}
	result, err := provider.host.VerifyNetwork(ctx, spec)
	if err != nil {
		return domain.NetworkStatus{}, providerapi.MarkNoEffect(err)
	}
	if err := result.ValidateFor(scope); err != nil {
		return domain.NetworkStatus{}, providerapi.MarkNoEffect(fmt.Errorf("%w: %v", ErrUnsafeObservation, err))
	}
	status := domain.NetworkStatus{
		Mode: domain.NetworkModeBridge, Ready: true,
		Attachments: []domain.NetworkAttachmentStatus{{
			NetworkID: string(scope.Network.NetworkID), Address: result.Address.String(), Gateway: result.Gateway.String(),
			ControlPortMappings: append([]domain.PortMapping(nil), result.ControlPortMappings...),
			PreviewPortMappings: append([]domain.PortMapping(nil), result.PreviewPortMappings...),
			EgressAllowlist:     append([]domain.EgressEndpoint(nil), result.EgressAllowlist...),
			Ready:               true,
		}},
	}
	if err := request.ValidateStatus(status); err != nil {
		return domain.NetworkStatus{}, providerapi.MarkNoEffect(fmt.Errorf("%w: %v", ErrUnsafeObservation, err))
	}
	return status, nil
}

// InspectNetworkResource verifies state-backed allocation evidence directly or
// reconstructs a host spec from the owner operation before asking HostOps.
func (provider *Provider) InspectNetworkResource(ctx context.Context, request providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, error) {
	if err := request.ValidateFor(ownership.ProviderNetwork,
		ownership.KindNetworkAllocation, ownership.KindNetworkLink, ownership.KindBridgeAttachment,
		ownership.KindNetworkConfiguration, ownership.KindFirewallRules); err != nil {
		return providerapi.ResourceObservation{}, err
	}
	if request.Receipt.Kind == ownership.KindNetworkAllocation {
		return provider.inspectAllocation(ctx, request)
	}
	spec, err := provider.resourceSpec(ctx, request)
	if err != nil {
		return unknownObservation(err), nil
	}
	return provider.inspectHostResource(ctx, spec)
}

// RemoveNetworkResource enforces dependency-reverse cleanup, delegates exact
// host deletion, and releases allocation state only with its observed revision.
func (provider *Provider) RemoveNetworkResource(ctx context.Context, request providerapi.OwnedReceiptRequest) (providerapi.CleanupObservation, error) {
	if err := request.ValidateFor(ownership.ProviderNetwork,
		ownership.KindNetworkAllocation, ownership.KindNetworkLink, ownership.KindBridgeAttachment,
		ownership.KindNetworkConfiguration, ownership.KindFirewallRules); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	provider.hostMu.Lock()
	defer provider.hostMu.Unlock()
	var hostSpec ResourceSpec
	var before providerapi.ResourceObservation
	var err error
	if request.Receipt.Kind == ownership.KindNetworkAllocation {
		before, err = provider.InspectNetworkResource(ctx, request)
	} else {
		hostSpec, err = provider.resourceSpec(ctx, request)
		if err == nil {
			before, err = provider.inspectHostCleanupResource(ctx, hostSpec)
		}
	}
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if before.Presence == providerapi.PresenceUnknown {
		return providerapi.CleanupObservation{}, fmt.Errorf("%w: %s", ErrUnsafeObservation, before.Reason)
	}
	if before.Presence == providerapi.PresenceAbsent {
		if request.Receipt.Kind != ownership.KindNetworkAllocation {
			if err := provider.requireDependentsAbsent(ctx, request); err != nil {
				return providerapi.CleanupObservation{}, err
			}
		}
		return cleanupObservation(providerapi.PresenceAbsent), nil
	}
	if err := provider.requireDependentsAbsent(ctx, request); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if request.Receipt.Kind == ownership.KindNetworkAllocation {
		if err := provider.deleteAllocation(ctx, request); err != nil {
			return providerapi.CleanupObservation{}, err
		}
	} else {
		if err := provider.host.RemoveResource(ctx, hostSpec.Clone()); err != nil {
			return providerapi.CleanupObservation{}, err
		}
	}
	after, err := provider.InspectNetworkResource(ctx, request)
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if after.Presence != providerapi.PresenceAbsent {
		return providerapi.CleanupObservation{}, fmt.Errorf("%w: cleanup ended in %s", ErrUnsafeObservation, after.Presence)
	}
	return cleanupObservation(before.Presence), nil
}

// resolveCurrent rejects any provider-neutral resolution that no longer equals
// the current catalog digest for its exact network ID.
func (provider *Provider) resolveCurrent(resolved providerapi.ResolvedNetworkIntent) (catalogEntry, error) {
	entry, err := provider.catalog.Resolve(resolved.NetworkID)
	if err != nil {
		return catalogEntry{}, err
	}
	if entry.digest != resolved.ConfigDigest {
		return catalogEntry{}, fmt.Errorf("%w for network %q", ErrConfigurationDrift, resolved.NetworkID)
	}
	return entry, nil
}

// acquisitionScope reloads the immutable reservation, validates its receipt,
// and converts current catalog state into the only HostOps authority accepted.
func (provider *Provider) acquisitionScope(
	ctx context.Context,
	owner ownership.OwnerKey,
	sandboxID domain.SandboxID,
	namespace ownership.Receipt,
	intent domain.NetworkIntent,
	resolved providerapi.ResolvedNetworkIntent,
	providedAllocation ownership.Receipt,
) (catalogEntry, HostScope, ownership.Receipt, error) {
	entry, err := provider.resolveCurrent(resolved)
	if err != nil {
		return catalogEntry{}, HostScope{}, ownership.Receipt{}, err
	}
	var record state.NetworkAllocationRecord
	err = provider.store.View(ctx, func(reader state.Reader) error {
		var getErr error
		record, getErr = reader.GetNetworkAllocation(string(resolved.NetworkID), sandboxID)
		return getErr
	})
	if err != nil {
		return catalogEntry{}, HostScope{}, ownership.Receipt{}, fmt.Errorf("load durable allocation: %w", err)
	}
	if err := validateAllocationBinding(record, entry, owner, sandboxID, namespace, intent); err != nil {
		return catalogEntry{}, HostScope{}, ownership.Receipt{}, err
	}
	expected, err := allocationReceipt(record)
	if err != nil {
		return catalogEntry{}, HostScope{}, ownership.Receipt{}, err
	}
	if !sameReceiptIgnoringAdopted(expected, providedAllocation) {
		return catalogEntry{}, HostScope{}, ownership.Receipt{}, errors.New("allocation receipt differs from durable reservation")
	}
	scope, err := hostScope(entry, record)
	if err != nil {
		return catalogEntry{}, HostScope{}, ownership.Receipt{}, err
	}
	return entry, scope, providedAllocation.Clone(), nil
}

// requireDependencies demands fresh verified presence for every receipt before
// a dependent HostOps mutation can begin.
func (provider *Provider) requireDependencies(ctx context.Context, receipts ...ownership.Receipt) error {
	for _, receipt := range receipts {
		observation, err := provider.InspectNetworkResource(ctx, providerapi.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt.Clone()})
		if err != nil {
			return fmt.Errorf("%w: inspect %s: %v", ErrDependencyUnavailable, receipt.Kind, err)
		}
		if observation.Presence != providerapi.PresencePresent {
			return fmt.Errorf("%w: %s is %s", ErrDependencyUnavailable, receipt.Kind, observation.Presence)
		}
	}
	return nil
}

// inspectAllocation compares the exact state record with receipt evidence and
// treats missing/drifted catalog authority as unknown rather than absent.
func (provider *Provider) inspectAllocation(ctx context.Context, request providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, error) {
	networkID, sandboxID, digest, err := receiptScopeAttributes(request.Receipt)
	if err != nil {
		return unknownObservation(err), nil
	}
	entry, err := provider.catalog.Resolve(networkID)
	if err != nil || entry.digest != digest {
		return unknownObservation(fmt.Errorf("%w: %v", ErrConfigurationDrift, err)), nil
	}
	var record state.NetworkAllocationRecord
	err = provider.store.View(ctx, func(reader state.Reader) error {
		var getErr error
		record, getErr = reader.GetNetworkAllocation(string(networkID), sandboxID)
		return getErr
	})
	if errors.Is(err, state.ErrNotFound) {
		return absentObservation(), nil
	}
	if err != nil {
		return providerapi.ResourceObservation{}, providerapi.MarkObservationUnavailable(err)
	}
	if err := validateCatalogAllocation(record, entry); err != nil {
		return unknownObservation(err), nil
	}
	expected, err := allocationReceipt(record)
	if err != nil || !sameReceiptIgnoringAdopted(expected, request.Receipt) || record.Owner != request.Owner {
		return unknownObservation(fmt.Errorf("%w: allocation receipt differs from state", ErrUnsafeObservation)), nil
	}
	return presentObservation(request.Receipt.EvidenceSHA256), nil
}

// resourceSpec reconstructs private host topology and exact dependencies from
// trusted state. Only a validated allocation tombstone enables the read-only
// retired-owner absence path; a missing row alone never grants that authority.
func (provider *Provider) resourceSpec(ctx context.Context, request providerapi.OwnedReceiptRequest) (ResourceSpec, error) {
	networkID, sandboxID, digest, err := receiptScopeAttributes(request.Receipt)
	if err != nil {
		return ResourceSpec{}, err
	}
	entry, err := provider.catalog.Resolve(networkID)
	if err != nil {
		return ResourceSpec{}, err
	}
	if entry.digest != digest {
		return ResourceSpec{}, ErrConfigurationDrift
	}
	var record state.NetworkAllocationRecord
	var ownerOperation state.OperationRecord
	var sandboxRecord state.SandboxRecord
	var activeOperation state.OperationRecord
	allocationMissing := false
	err = provider.store.View(ctx, func(reader state.Reader) error {
		var getErr error
		record, getErr = reader.GetNetworkAllocation(string(networkID), sandboxID)
		if getErr != nil && !errors.Is(getErr, state.ErrNotFound) {
			return getErr
		}
		allocationMissing = errors.Is(getErr, state.ErrNotFound)
		ownerOperation, getErr = reader.GetOperation(request.Owner.OperationID)
		if getErr != nil || !allocationMissing {
			return getErr
		}
		sandboxRecord, getErr = reader.GetSandbox(sandboxID)
		if getErr != nil {
			return getErr
		}
		activeOperation, getErr = reader.ActiveOperation(request.Owner.Target)
		return getErr
	})
	if err != nil {
		return ResourceSpec{}, fmt.Errorf("load network resource authority: %w", err)
	}
	if ownerOperation.Operation.Type != operation.TypeCreate || !ownerOperation.Operation.Target.Equal(request.Owner.Target) {
		return ResourceSpec{}, errors.New("network resource owner operation has an incompatible binding")
	}
	targetReceipt, found := findReceipt(ownerOperation.Receipts, request.Receipt.Kind)
	if !found || !sameReceiptIgnoringAdopted(targetReceipt, request.Receipt) {
		return ResourceSpec{}, errors.New("network resource receipt is absent from its owner operation")
	}
	if allocationMissing {
		record, err = reconstructTombstonedAllocation(
			entry, request, sandboxRecord, ownerOperation, activeOperation,
		)
		if err != nil {
			return ResourceSpec{}, err
		}
	} else if record.Owner != request.Owner || record.ConfigurationSHA256 != digest {
		return ResourceSpec{}, errors.New("network resource state belongs to different configuration or owner")
	}
	dependencies, err := operationDependencies(ownerOperation, record, request.Receipt.Kind)
	if err != nil {
		return ResourceSpec{}, err
	}
	expectedAttributes := stageAttributes(record, dependencies)
	if !reflect.DeepEqual(expectedAttributes, request.Receipt.Attributes) {
		return ResourceSpec{}, errors.New("network resource receipt attributes differ from durable dependencies")
	}
	scope, err := hostScope(entry, record)
	if err != nil {
		return ResourceSpec{}, err
	}
	spec := ResourceSpec{Scope: scope, Receipt: request.Receipt.Clone(), allocationReleased: allocationMissing}
	if err := spec.Validate(); err != nil {
		return ResourceSpec{}, err
	}
	return spec, nil
}

// reconstructTombstonedAllocation restores immutable allocation input only
// after state proves that the allocation was deleted in a narrow cleanup crash
// window. The returned value is observation authority, never a reservation to
// be written back or reused for a new acquisition.
func reconstructTombstonedAllocation(
	entry catalogEntry,
	request providerapi.OwnedReceiptRequest,
	sandboxRecord state.SandboxRecord,
	ownerOperation state.OperationRecord,
	activeOperation state.OperationRecord,
) (state.NetworkAllocationRecord, error) {
	allocation, found := findReceipt(ownerOperation.Receipts, ownership.KindNetworkAllocation)
	if !found || allocation.Owner != request.Owner {
		return state.NetworkAllocationRecord{}, errors.New("owner operation has no unique allocation receipt")
	}
	if err := state.ValidateNetworkAllocationAbsenceAuthority(
		sandboxRecord, ownerOperation, activeOperation, allocation,
	); err != nil {
		return state.NetworkAllocationRecord{}, fmt.Errorf("prove deleted allocation authority: %w", err)
	}
	namespace, found := findReceipt(ownerOperation.Receipts, ownership.KindNetworkNamespace)
	if !found || namespace.Provider != ownership.ProviderLinux || namespace.Owner != request.Owner || namespace.Adopted {
		return state.NetworkAllocationRecord{}, errors.New("owner operation has no unique pending network namespace receipt")
	}
	if allocation.Attributes[attributeNamespaceEvidence] != namespace.EvidenceSHA256 {
		return state.NetworkAllocationRecord{}, errors.New("allocation receipt namespace evidence differs from its create journal")
	}
	revisionValue, err := strconv.ParseUint(allocation.Attributes[attributeAllocationRevision], 10, 64)
	if err != nil || revisionValue == 0 {
		return state.NetworkAllocationRecord{}, errors.New("allocation receipt has an invalid durable revision")
	}
	record := state.NetworkAllocationRecord{
		SchemaVersion:       state.SchemaVersionV1,
		Revision:            state.Revision(revisionValue),
		Owner:               request.Owner,
		SandboxID:           sandboxRecord.Sandbox.ID,
		NetworkID:           allocation.Attributes[attributeNetworkID],
		ConfigurationSHA256: allocation.Attributes[attributeConfigDigest],
		Address:             allocation.Attributes[attributeAddress],
		ControlPortMappings: append([]domain.PortMapping(nil), sandboxRecord.Sandbox.Spec.Network.ControlPortMappings...),
		PreviewPortMappings: append([]domain.PortMapping(nil), sandboxRecord.Sandbox.Spec.Network.PreviewPortMappings...),
		EgressAllowlist:     append([]domain.EgressEndpoint(nil), sandboxRecord.Sandbox.Spec.Network.EgressAllowlist...),
		NetworkNamespace:    namespace.Clone(),
	}
	if err := record.Validate(); err != nil {
		return state.NetworkAllocationRecord{}, fmt.Errorf("reconstructed allocation: %w", err)
	}
	if err := validateAllocationBinding(
		record, entry, request.Owner, sandboxRecord.Sandbox.ID,
		namespace, sandboxRecord.Sandbox.Spec.Network,
	); err != nil {
		return state.NetworkAllocationRecord{}, fmt.Errorf("reconstructed allocation binding: %w", err)
	}
	expected, err := allocationReceipt(record)
	if err != nil || !sameReceiptIgnoringAdopted(expected, allocation) {
		return state.NetworkAllocationRecord{}, errors.New("reconstructed allocation differs from its durable receipt")
	}
	return record, nil
}

// inspectHostResource converts typed HostOps evidence into the generic provider
// observation contract and rejects even verified-but-different live identity.
func (provider *Provider) inspectHostResource(ctx context.Context, spec ResourceSpec) (providerapi.ResourceObservation, error) {
	observation, err := provider.host.InspectResource(ctx, spec.Clone())
	if err != nil {
		return providerapi.ResourceObservation{}, providerapi.MarkObservationUnavailable(err)
	}
	return normalizeHostObservation(spec, observation)
}

// inspectHostCleanupResource recognizes exact safe inverse subsets through the
// cleanup-only HostOps read path while retaining receipt evidence checks.
func (provider *Provider) inspectHostCleanupResource(ctx context.Context, spec ResourceSpec) (providerapi.ResourceObservation, error) {
	observation, err := provider.host.InspectResourceForCleanup(ctx, spec.Clone())
	if err != nil {
		return providerapi.ResourceObservation{}, providerapi.MarkObservationUnavailable(err)
	}
	return normalizeHostObservation(spec, observation)
}

// normalizeHostObservation binds typed live evidence back to the exact receipt
// and converts unsafe or malformed adapter output to non-authorizing unknown.
func normalizeHostObservation(spec ResourceSpec, observation HostObservation) (providerapi.ResourceObservation, error) {
	if err := observation.Validate(); err != nil {
		return unknownObservation(fmt.Errorf("%w: %v", ErrUnsafeObservation, err)), nil
	}
	switch observation.Presence {
	case providerapi.PresenceAbsent:
		return absentObservation(), nil
	case providerapi.PresenceUnknown:
		return unknownObservation(errors.New(observation.Reason)), nil
	case providerapi.PresencePresent:
		expected, receiptErr := newNetworkReceipt(spec.Scope.Owner, spec.Receipt.Kind, spec.Receipt.LocalID, spec.Receipt.Attributes, observation.Evidence)
		if receiptErr != nil || expected.EvidenceSHA256 != spec.Receipt.EvidenceSHA256 {
			return unknownObservation(fmt.Errorf("%w: live evidence differs from receipt", ErrUnsafeObservation)), nil
		}
		return presentObservation(spec.Receipt.EvidenceSHA256), nil
	default:
		return unknownObservation(ErrUnsafeObservation), nil
	}
}

// requireDependentsAbsent reads the immutable acquisition journal and proves
// every later network effect absent before authorizing reverse-order cleanup.
func (provider *Provider) requireDependentsAbsent(ctx context.Context, request providerapi.OwnedReceiptRequest) error {
	var record state.OperationRecord
	err := provider.store.View(ctx, func(reader state.Reader) error {
		var getErr error
		record, getErr = reader.GetOperation(request.Owner.OperationID)
		return getErr
	})
	if err != nil {
		return fmt.Errorf("%w: load owner operation: %v", ErrResourceBusy, err)
	}
	target, found := findReceipt(record.Receipts, request.Receipt.Kind)
	if !found || !sameReceiptIgnoringAdopted(target, request.Receipt) {
		return fmt.Errorf("%w: cleanup receipt is absent from owner operation", ErrResourceBusy)
	}
	for _, kind := range dependentKinds(request.Receipt.Kind) {
		receipt, acquired := findReceipt(record.Receipts, kind)
		if !acquired {
			continue
		}
		observation, inspectErr := provider.InspectNetworkResource(ctx, providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: receipt})
		if inspectErr != nil || observation.Presence != providerapi.PresenceAbsent {
			return fmt.Errorf("%w: dependent %s is not proven absent: %v", ErrResourceBusy, kind, inspectErr)
		}
	}
	return nil
}

// deleteAllocation removes exactly the revision encoded by a verified receipt
// so stale cleanup can never release a replacement reservation.
func (provider *Provider) deleteAllocation(ctx context.Context, request providerapi.OwnedReceiptRequest) error {
	networkID, sandboxID, _, err := receiptScopeAttributes(request.Receipt)
	if err != nil {
		return err
	}
	revisionValue, err := strconv.ParseUint(request.Receipt.Attributes[attributeAllocationRevision], 10, 64)
	if err != nil || revisionValue == 0 {
		return errors.New("allocation receipt contains an invalid revision")
	}
	return provider.store.Update(ctx, func(tx state.Tx) error {
		current, getErr := tx.GetNetworkAllocation(string(networkID), sandboxID)
		if getErr != nil {
			return getErr
		}
		expected, receiptErr := allocationReceipt(current)
		if receiptErr != nil {
			return receiptErr
		}
		if !sameReceiptIgnoringAdopted(expected, request.Receipt) || current.Revision != state.Revision(revisionValue) {
			return state.ErrRevisionConflict
		}
		return tx.DeleteNetworkAllocation(string(networkID), sandboxID, current.Revision)
	})
}

// resolveAllocationAddress deterministically chooses the lowest usable free
// address or validates one explicitly requested address.
func resolveAllocationAddress(entry catalogEntry, requested string, allocated map[netip.Addr]struct{}) (netip.Addr, error) {
	if requested != "" {
		address, err := parseCanonicalIPv4("requested address", requested)
		if err != nil || !entry.prefix.Contains(address) || isNetworkOrBroadcast(entry.prefix, address) {
			return netip.Addr{}, fmt.Errorf("%w: %s", ErrAddressUnavailable, requested)
		}
		if _, reserved := entry.reserved[address]; reserved {
			return netip.Addr{}, fmt.Errorf("%w: %s", ErrAddressUnavailable, requested)
		}
		if _, used := allocated[address]; used {
			return netip.Addr{}, fmt.Errorf("%w: %w: %s", ErrAddressUnavailable, state.ErrNetworkAllocationConflict, requested)
		}
		return address, nil
	}
	network, broadcast := prefixBounds(entry.prefix)
	for candidate := uint64(network) + 1; candidate < uint64(broadcast); candidate++ {
		address := uint32IPv4(uint32(candidate))
		if _, reserved := entry.reserved[address]; reserved {
			continue
		}
		if _, used := allocated[address]; used {
			continue
		}
		return address, nil
	}
	return netip.Addr{}, ErrAddressPoolExhausted
}

// ensureAllocationInTransaction scans and writes within one Store commit so
// concurrent providers cannot observe the same address or host port as free.
func ensureAllocationInTransaction(tx state.Tx, entry catalogEntry, request providerapi.NetworkAllocationRequest) (state.NetworkAllocationRecord, error) {
	records, err := tx.ListNetworkAllocations()
	if err != nil {
		return state.NetworkAllocationRecord{}, err
	}
	for _, record := range records {
		if record.NetworkID == string(entry.config.NetworkID) && record.ConfigurationSHA256 != entry.digest {
			return state.NetworkAllocationRecord{}, fmt.Errorf("%w: %w: network %q already has allocations under another configuration digest",
				ErrConfigurationDrift, state.ErrNetworkConfigurationConflict, entry.config.NetworkID)
		}
	}
	current, err := tx.GetNetworkAllocation(string(entry.config.NetworkID), request.SandboxID)
	if err == nil {
		if err := validateAllocationBinding(current, entry, request.Owner, request.SandboxID, request.Namespace, request.Intent); err != nil {
			return state.NetworkAllocationRecord{}, err
		}
		return tx.PutNetworkAllocation(current, current.Revision)
	}
	if !errors.Is(err, state.ErrNotFound) {
		return state.NetworkAllocationRecord{}, err
	}
	allocated := make(map[netip.Addr]struct{})
	for _, record := range records {
		if record.NetworkID == string(entry.config.NetworkID) {
			address, parseErr := netip.ParseAddr(record.Address)
			if parseErr != nil {
				return state.NetworkAllocationRecord{}, fmt.Errorf("existing allocation address: %w", parseErr)
			}
			allocated[address] = struct{}{}
		}
		for _, existing := range allocationPortMappings(record) {
			for _, requested := range intentPortMappings(request.Intent) {
				if hostBindingsConflict(existing, requested) {
					return state.NetworkAllocationRecord{}, fmt.Errorf("%w: %w: %s/%s:%d", ErrHostPortConflict, state.ErrNetworkAllocationConflict, requested.Protocol, requested.HostAddress, requested.HostPort)
				}
			}
		}
	}
	address, err := resolveAllocationAddress(entry, request.Intent.RequestedAddress, allocated)
	if err != nil {
		return state.NetworkAllocationRecord{}, err
	}
	record := state.NetworkAllocationRecord{
		SchemaVersion: state.SchemaVersionV1, Owner: request.Owner, SandboxID: request.SandboxID,
		NetworkID: string(entry.config.NetworkID), ConfigurationSHA256: entry.digest, Address: address.String(),
		ControlPortMappings: append([]domain.PortMapping(nil), request.Intent.ControlPortMappings...),
		PreviewPortMappings: append([]domain.PortMapping(nil), request.Intent.PreviewPortMappings...),
		EgressAllowlist:     append([]domain.EgressEndpoint(nil), request.Intent.EgressAllowlist...),
		NetworkNamespace:    request.Namespace.Clone(),
	}
	return tx.PutNetworkAllocation(record, 0)
}

// intentPortMappings combines role-specific publication requests only for the
// shared host-binding collision domain; the durable roles remain separate.
func intentPortMappings(intent domain.NetworkIntent) []domain.PortMapping {
	combined := make([]domain.PortMapping, 0, len(intent.ControlPortMappings)+len(intent.PreviewPortMappings))
	combined = append(combined, intent.ControlPortMappings...)
	combined = append(combined, intent.PreviewPortMappings...)
	return combined
}

// allocationPortMappings combines persisted publication roles for node-wide
// conflict detection without changing their authorization semantics.
func allocationPortMappings(record state.NetworkAllocationRecord) []domain.PortMapping {
	combined := make([]domain.PortMapping, 0, len(record.ControlPortMappings)+len(record.PreviewPortMappings))
	combined = append(combined, record.ControlPortMappings...)
	combined = append(combined, record.PreviewPortMappings...)
	return combined
}

// validateAllocationBinding proves an existing immutable reservation is an
// exact idempotent retry rather than owner, namespace, intent, or config drift.
func validateAllocationBinding(record state.NetworkAllocationRecord, entry catalogEntry, owner ownership.OwnerKey, sandboxID domain.SandboxID, namespace ownership.Receipt, intent domain.NetworkIntent) error {
	if record.Owner != owner || record.SandboxID != sandboxID {
		return fmt.Errorf("durable allocation belongs to another owner or Sandbox: %w", state.ErrRevisionConflict)
	}
	if err := validateCatalogAllocation(record, entry); err != nil {
		return err
	}
	if !sameReceiptIgnoringAdopted(record.NetworkNamespace, namespace) ||
		!equalPortMappings(record.ControlPortMappings, intent.ControlPortMappings) ||
		!equalPortMappings(record.PreviewPortMappings, intent.PreviewPortMappings) ||
		!equalEgressEndpoints(record.EgressAllowlist, intent.EgressAllowlist) {
		return fmt.Errorf("durable allocation namespace or network policy changed: %w", state.ErrRevisionConflict)
	}
	if intent.RequestedAddress != "" && intent.RequestedAddress != record.Address {
		return fmt.Errorf("durable allocation differs from requested address: %w", state.ErrRevisionConflict)
	}
	return nil
}

// validateCatalogAllocation rejects state that cannot have been created by the
// current immutable catalog, including reserved or gateway address smuggling.
func validateCatalogAllocation(record state.NetworkAllocationRecord, entry catalogEntry) error {
	if record.NetworkID != string(entry.config.NetworkID) || record.ConfigurationSHA256 != entry.digest {
		return fmt.Errorf("%w: %w: allocation does not match the current catalog", ErrConfigurationDrift, state.ErrNetworkConfigurationConflict)
	}
	address, err := netip.ParseAddr(record.Address)
	if err != nil || !address.Is4() || !entry.prefix.Contains(address) || isNetworkOrBroadcast(entry.prefix, address) {
		return fmt.Errorf("%w: allocation address is outside the current pool", ErrConfigurationDrift)
	}
	if _, reserved := entry.reserved[address]; reserved {
		return fmt.Errorf("%w: allocation address is reserved by the current catalog", ErrConfigurationDrift)
	}
	return nil
}

// hostScope converts one validated catalog entry and state record without exposing
// the provider-private topology anywhere except the HostOps request.
func hostScope(entry catalogEntry, record state.NetworkAllocationRecord) (HostScope, error) {
	if err := validateCatalogAllocation(record, entry); err != nil {
		return HostScope{}, err
	}
	address, err := netip.ParseAddr(record.Address)
	if err != nil {
		return HostScope{}, err
	}
	scope := HostScope{
		Owner: record.Owner, SandboxID: record.SandboxID, Namespace: record.NetworkNamespace.Clone(),
		Network: HostNetworkConfig{
			NetworkID: entry.config.NetworkID, ConfigurationSHA256: entry.digest, Prefix: entry.prefix,
			Gateway: entry.gateway, BridgeName: entry.config.BridgeName, FirewallTable: entry.config.FirewallTable,
		},
		Address:             address,
		ControlPortMappings: append([]domain.PortMapping(nil), record.ControlPortMappings...),
		PreviewPortMappings: append([]domain.PortMapping(nil), record.PreviewPortMappings...),
		EgressAllowlist:     append([]domain.EgressEndpoint(nil), record.EgressAllowlist...),
		AllocationRevision:  record.Revision,
	}
	if err := scope.Validate(); err != nil {
		return HostScope{}, err
	}
	return scope, nil
}

const (
	attributeNetworkID          = "network_id"
	attributeSandboxID          = "sandbox_id"
	attributeConfigDigest       = "configuration_sha256"
	attributeAddress            = "address"
	attributeAllocationRevision = "allocation_revision"
	attributeNamespaceEvidence  = "namespace_evidence_sha256"
)

// allocationReceipt binds the Store-assigned revision and full immutable
// reservation value to one deterministic network-allocation receipt.
func allocationReceipt(record state.NetworkAllocationRecord) (ownership.Receipt, error) {
	attributes := baseAttributes(record)
	return newNetworkReceipt(record.Owner, ownership.KindNetworkAllocation,
		localID(record.Owner, providerapi.OpaqueID(record.NetworkID), ownership.KindNetworkAllocation), attributes, record.Clone())
}

// stageReceipt validates HostOps evidence and binds it to exact dependency digests.
func stageReceipt(scope HostScope, kind ownership.Kind, dependencies []ownership.Receipt, evidence HostEvidence) (ownership.Receipt, error) {
	if err := evidence.Validate(); err != nil {
		return ownership.Receipt{}, fmt.Errorf("%w: %v", ErrUnsafeObservation, err)
	}
	record := state.NetworkAllocationRecord{
		Owner: scope.Owner, SandboxID: scope.SandboxID, NetworkID: string(scope.Network.NetworkID),
		ConfigurationSHA256: scope.Network.ConfigurationSHA256, Address: scope.Address.String(),
		ControlPortMappings: append([]domain.PortMapping(nil), scope.ControlPortMappings...),
		PreviewPortMappings: append([]domain.PortMapping(nil), scope.PreviewPortMappings...),
		EgressAllowlist:     append([]domain.EgressEndpoint(nil), scope.EgressAllowlist...),
		NetworkNamespace:    scope.Namespace.Clone(), Revision: scope.AllocationRevision,
	}
	return newNetworkReceipt(scope.Owner, kind, localID(scope.Owner, scope.Network.NetworkID, kind), stageAttributes(record, dependencies), evidence)
}

// newNetworkReceipt hashes canonical component evidence together with every
// path-free recovery attribute and validates the finished ownership envelope.
func newNetworkReceipt(owner ownership.OwnerKey, kind ownership.Kind, resourceLocalID string, attributes map[string]string, component any) (ownership.Receipt, error) {
	digest, err := ownership.EvidenceDigest(struct {
		SchemaVersion uint32             `json:"schema_version"`
		Owner         ownership.OwnerKey `json:"owner"`
		Kind          ownership.Kind     `json:"kind"`
		LocalID       string             `json:"local_id"`
		Attributes    map[string]string  `json:"attributes"`
		Component     any                `json:"component"`
	}{ownership.SchemaVersion, owner, kind, resourceLocalID, attributes, component})
	if err != nil {
		return ownership.Receipt{}, err
	}
	receipt := ownership.Receipt{
		SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderNetwork, Kind: kind,
		LocalID: resourceLocalID, Owner: owner, EvidenceSHA256: digest, Attributes: cloneAttributes(attributes),
	}
	if err := receipt.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	return receipt, nil
}

// baseAttributes stores only public allocation identity and evidence required
// to reconstruct private configuration from the current catalog.
func baseAttributes(record state.NetworkAllocationRecord) map[string]string {
	return map[string]string{
		attributeNetworkID: string(record.NetworkID), attributeSandboxID: string(record.SandboxID),
		attributeConfigDigest: record.ConfigurationSHA256, attributeAddress: record.Address,
		attributeAllocationRevision: strconv.FormatUint(uint64(record.Revision), 10),
		attributeNamespaceEvidence:  record.NetworkNamespace.EvidenceSHA256,
	}
}

// stageAttributes extends base allocation identity with exact prior receipt evidence.
func stageAttributes(record state.NetworkAllocationRecord, dependencies []ownership.Receipt) map[string]string {
	attributes := baseAttributes(record)
	for _, dependency := range dependencies {
		attributes["depends_"+string(dependency.Kind)] = dependency.EvidenceSHA256
	}
	return attributes
}

// receiptScopeAttributes validates the exact bounded keys needed for catalog/state lookup.
func receiptScopeAttributes(receipt ownership.Receipt) (providerapi.OpaqueID, domain.SandboxID, string, error) {
	networkID := providerapi.OpaqueID(receipt.Attributes[attributeNetworkID])
	sandboxID := domain.SandboxID(receipt.Attributes[attributeSandboxID])
	digest := receipt.Attributes[attributeConfigDigest]
	if err := networkID.Validate(); err != nil {
		return "", "", "", err
	}
	if err := sandboxID.Validate(); err != nil {
		return "", "", "", err
	}
	if receipt.Owner.Target.Kind != operation.TargetSandbox || receipt.Owner.Target.ID != string(sandboxID) || !validSHA256(digest) {
		return "", "", "", errors.New("receipt scope attributes differ from owner or configuration evidence")
	}
	return networkID, sandboxID, digest, nil
}

// operationDependencies reconstructs a target kind's exact earlier network prefix.
func operationDependencies(record state.OperationRecord, allocation state.NetworkAllocationRecord, target ownership.Kind) ([]ownership.Receipt, error) {
	expectedAllocation, err := allocationReceipt(allocation)
	if err != nil {
		return nil, err
	}
	journalAllocation, found := findReceipt(record.Receipts, ownership.KindNetworkAllocation)
	if !found || !sameReceiptIgnoringAdopted(expectedAllocation, journalAllocation) {
		return nil, errors.New("operation allocation receipt differs from durable reservation")
	}
	dependencies := []ownership.Receipt{journalAllocation}
	for _, kind := range []ownership.Kind{ownership.KindNetworkLink, ownership.KindBridgeAttachment, ownership.KindNetworkConfiguration} {
		if target == kind {
			return dependencies, nil
		}
		receipt, found := findReceipt(record.Receipts, kind)
		if !found {
			return nil, fmt.Errorf("network receipt prefix is missing %s", kind)
		}
		dependencies = append(dependencies, receipt)
	}
	if target == ownership.KindFirewallRules {
		return dependencies, nil
	}
	return nil, fmt.Errorf("unsupported host network kind %q", target)
}

// findReceipt returns a cloned unique receipt of one kind from a validated owner journal.
func findReceipt(receipts []ownership.Receipt, kind ownership.Kind) (ownership.Receipt, bool) {
	var found ownership.Receipt
	seen := false
	for _, receipt := range receipts {
		if receipt.Kind != kind {
			continue
		}
		if seen {
			return ownership.Receipt{}, false
		}
		found = receipt.Clone()
		seen = true
	}
	return found, seen
}

// dependentKinds returns the strict later-effect suffix that must be absent before removal.
func dependentKinds(kind ownership.Kind) []ownership.Kind {
	switch kind {
	case ownership.KindNetworkAllocation:
		return []ownership.Kind{ownership.KindNetworkLink, ownership.KindBridgeAttachment, ownership.KindNetworkConfiguration, ownership.KindFirewallRules}
	case ownership.KindNetworkLink:
		return []ownership.Kind{ownership.KindBridgeAttachment, ownership.KindNetworkConfiguration, ownership.KindFirewallRules}
	case ownership.KindBridgeAttachment:
		return []ownership.Kind{ownership.KindNetworkConfiguration, ownership.KindFirewallRules}
	case ownership.KindNetworkConfiguration:
		return []ownership.Kind{ownership.KindFirewallRules}
	default:
		return nil
	}
}

// localID derives a stable bounded opaque role identity without exposing full owner tokens as host names.
func localID(owner ownership.OwnerKey, networkID providerapi.OpaqueID, kind ownership.Kind) string {
	digest := sha256.Sum256([]byte(owner.Token + "\x00" + string(networkID) + "\x00" + string(kind)))
	return "m4c-" + string(kind) + "-" + hex.EncodeToString(digest[:12])
}

// sameReceiptIgnoringAdopted matches acquisition identity across final atomic adoption.
func sameReceiptIgnoringAdopted(left, right ownership.Receipt) bool {
	left = left.Clone()
	right = right.Clone()
	left.Adopted = false
	right.Adopted = false
	return reflect.DeepEqual(left, right)
}

// cloneAttributes prevents HostOps or callers from aliasing receipt diagnostics.
func cloneAttributes(attributes map[string]string) map[string]string {
	clone := make(map[string]string, len(attributes))
	for key, value := range attributes {
		clone[key] = value
	}
	return clone
}

// hostBindingsConflict implements node-global wildcard semantics for one protocol/port tuple.
func hostBindingsConflict(left, right domain.PortMapping) bool {
	if left.Protocol != right.Protocol || left.HostPort != right.HostPort {
		return false
	}
	leftWildcard := left.HostAddress == "" || left.HostAddress == "0.0.0.0"
	rightWildcard := right.HostAddress == "" || right.HostAddress == "0.0.0.0"
	return leftWildcard || rightWildcard || left.HostAddress == right.HostAddress
}

// presentObservation constructs the only safe generic present result.
func presentObservation(digest string) providerapi.ResourceObservation {
	return providerapi.ResourceObservation{Presence: providerapi.PresencePresent, Verified: true, EvidenceSHA256: digest}
}

// absentObservation constructs verified absence without object evidence.
func absentObservation() providerapi.ResourceObservation {
	return providerapi.ResourceObservation{Presence: providerapi.PresenceAbsent, Verified: true}
}

// unknownObservation retains a bounded non-authorizing diagnostic for drift or ambiguity.
func unknownObservation(cause error) providerapi.ResourceObservation {
	reason := "network resource identity is unknown"
	if cause != nil && cause.Error() != "" {
		reason = strings.ReplaceAll(cause.Error(), "\x00", "?")
	}
	return providerapi.ResourceObservation{Presence: providerapi.PresenceUnknown, Reason: reason}
}

// cleanupObservation maps before-state to one successful verified-absence disposition.
func cleanupObservation(before providerapi.Presence) providerapi.CleanupObservation {
	disposition := providerapi.CleanupRemoved
	if before == providerapi.PresenceAbsent {
		disposition = providerapi.CleanupAlreadyAbsent
	}
	return providerapi.CleanupObservation{Disposition: disposition, After: absentObservation()}
}
