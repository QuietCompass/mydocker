package state

import (
	"fmt"
	"net"
	"reflect"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

const (
	maximumPersistedPortMappings    = 128
	maximumPersistedEgressEndpoints = 128
)

var networkAllocationDependentKinds = [...]ownership.Kind{
	ownership.KindNetworkLink,
	ownership.KindBridgeAttachment,
	ownership.KindNetworkConfiguration,
	ownership.KindFirewallRules,
}

// NetworkAllocationRecord persists one Sandbox's node-local IPv4 reservation
// and host-port claims as a single CAS unit. The stable key is the ordered pair
// (NetworkID, SandboxID); Revision is assigned only by the Store.
type NetworkAllocationRecord struct {
	SchemaVersion       SchemaVersion           `json:"schema_version"`
	Revision            Revision                `json:"revision"`
	Owner               ownership.OwnerKey      `json:"owner"`
	SandboxID           domain.SandboxID        `json:"sandbox_id"`
	NetworkID           string                  `json:"network_id"`
	ConfigurationSHA256 string                  `json:"configuration_sha256"`
	Address             string                  `json:"address"`
	ControlPortMappings []domain.PortMapping    `json:"control_port_mappings,omitempty"`
	PreviewPortMappings []domain.PortMapping    `json:"preview_port_mappings,omitempty"`
	EgressAllowlist     []domain.EgressEndpoint `json:"egress_allowlist,omitempty"`
	NetworkNamespace    ownership.Receipt       `json:"network_namespace"`
}

// Clone returns a deeply independent allocation envelope so callers cannot
// mutate persisted policy slices outside a transaction.
func (r NetworkAllocationRecord) Clone() NetworkAllocationRecord {
	clone := r
	clone.ControlPortMappings = append([]domain.PortMapping(nil), r.ControlPortMappings...)
	clone.PreviewPortMappings = append([]domain.PortMapping(nil), r.PreviewPortMappings...)
	clone.EgressAllowlist = append([]domain.EgressEndpoint(nil), r.EgressAllowlist...)
	clone.NetworkNamespace = r.NetworkNamespace.Clone()
	return clone
}

// Validate rejects allocations that are not fully bound to one Sandbox create
// owner, one canonical IPv4 address, and one verified network-namespace receipt.
func (r NetworkAllocationRecord) Validate() error {
	if err := validateSchema(r.SchemaVersion); err != nil {
		return err
	}
	if err := r.Owner.Validate(); err != nil {
		return fmt.Errorf("network allocation owner: %w: %v", ErrInvalidRecord, err)
	}
	if err := r.SandboxID.Validate(); err != nil {
		return fmt.Errorf("network allocation sandbox ID: %w: %v", ErrInvalidRecord, err)
	}
	if r.Owner.Target.Kind != operation.TargetSandbox || r.Owner.Target.ID != string(r.SandboxID) {
		return fmt.Errorf("network allocation owner does not target sandbox %q: %w", r.SandboxID, ErrInvalidRecord)
	}
	if err := validateStateNetworkID(r.NetworkID); err != nil {
		return err
	}
	if !validStateSHA256(r.ConfigurationSHA256) {
		return fmt.Errorf("network allocation configuration digest must be one lowercase SHA-256: %w", ErrInvalidRecord)
	}
	parsed := net.ParseIP(r.Address)
	if parsed == nil || parsed.To4() == nil || parsed.To4().String() != r.Address {
		return fmt.Errorf("network allocation address %q must be canonical IPv4: %w", r.Address, ErrInvalidRecord)
	}
	portMappings := networkAllocationPortMappings(r)
	if len(portMappings) > maximumPersistedPortMappings {
		return fmt.Errorf("network allocation has %d port mappings, maximum %d: %w",
			len(portMappings), maximumPersistedPortMappings, ErrInvalidRecord)
	}
	for index, mapping := range portMappings {
		field := "network_allocation.preview_port_mappings"
		if index < len(r.ControlPortMappings) {
			field = "network_allocation.control_port_mappings"
		} else {
			index -= len(r.ControlPortMappings)
		}
		if err := mapping.Validate(fmt.Sprintf("%s[%d]", field, index)); err != nil {
			return fmt.Errorf("network allocation port mapping %d: %w: %v", index, ErrInvalidRecord, err)
		}
		if field == "network_allocation.control_port_mappings" && hostAddressWildcard(mapping.HostAddress) {
			return fmt.Errorf("network allocation control port mapping %d requires an explicit host address: %w", index, ErrInvalidRecord)
		}
		combinedIndex := index
		if field == "network_allocation.preview_port_mappings" {
			combinedIndex += len(r.ControlPortMappings)
		}
		for previous := 0; previous < combinedIndex; previous++ {
			if hostBindingsConflict(portMappings[previous], mapping) {
				return fmt.Errorf("network allocation port mappings %d and %d conflict: %w", previous, index, ErrInvalidRecord)
			}
		}
	}
	if len(r.EgressAllowlist) > maximumPersistedEgressEndpoints {
		return fmt.Errorf("network allocation has %d egress endpoints, maximum %d: %w",
			len(r.EgressAllowlist), maximumPersistedEgressEndpoints, ErrInvalidRecord)
	}
	seenEgress := make(map[domain.EgressEndpoint]struct{}, len(r.EgressAllowlist))
	for index, endpoint := range r.EgressAllowlist {
		if err := endpoint.Validate(fmt.Sprintf("network_allocation.egress_allowlist[%d]", index)); err != nil {
			return fmt.Errorf("network allocation egress endpoint %d: %w: %v", index, ErrInvalidRecord, err)
		}
		if _, duplicate := seenEgress[endpoint]; duplicate {
			return fmt.Errorf("network allocation egress endpoint %d is duplicated: %w", index, ErrInvalidRecord)
		}
		seenEgress[endpoint] = struct{}{}
	}
	if err := r.NetworkNamespace.Validate(); err != nil {
		return fmt.Errorf("network allocation namespace receipt: %w: %v", ErrInvalidRecord, err)
	}
	if r.NetworkNamespace.Provider != ownership.ProviderLinux || r.NetworkNamespace.Kind != ownership.KindNetworkNamespace {
		return fmt.Errorf("network allocation namespace receipt must be linux/network_namespace: %w", ErrInvalidRecord)
	}
	if r.NetworkNamespace.Adopted {
		return fmt.Errorf("network allocation namespace receipt must retain its pending acquisition identity: %w", ErrInvalidRecord)
	}
	if r.NetworkNamespace.Owner != r.Owner {
		return fmt.Errorf("network allocation namespace receipt has a different owner: %w", ErrInvalidRecord)
	}
	return nil
}

// networkAllocationPortMappings combines both publication roles in their
// stable persisted order for shared host-binding collision checks.
func networkAllocationPortMappings(record NetworkAllocationRecord) []domain.PortMapping {
	combined := make([]domain.PortMapping, 0, len(record.ControlPortMappings)+len(record.PreviewPortMappings))
	combined = append(combined, record.ControlPortMappings...)
	combined = append(combined, record.PreviewPortMappings...)
	return combined
}

// networkAllocationKey is collision-free in memory; file persistence retains
// both identities as explicit fields instead of relying on a joined string.
type networkAllocationKey struct {
	networkID string
	sandboxID domain.SandboxID
}

// key returns the immutable map identity carried by an allocation record.
func (r NetworkAllocationRecord) key() networkAllocationKey {
	return networkAllocationKey{networkID: r.NetworkID, sandboxID: r.SandboxID}
}

// sameNetworkAllocationValue compares exact idempotent retry input while
// excluding the Store-assigned CAS revision.
func sameNetworkAllocationValue(current, candidate NetworkAllocationRecord) bool {
	current = current.Clone()
	candidate = candidate.Clone()
	current.Revision = 0
	candidate.Revision = 0
	return reflect.DeepEqual(current, candidate)
}

// hostBindingsConflict implements node-global wildcard semantics: an empty or
// 0.0.0.0 host address conflicts with every concrete address for the same
// protocol and host port, while distinct concrete addresses may coexist.
func hostBindingsConflict(left, right domain.PortMapping) bool {
	if left.Protocol != right.Protocol || left.HostPort != right.HostPort {
		return false
	}
	return hostAddressWildcard(left.HostAddress) || hostAddressWildcard(right.HostAddress) || left.HostAddress == right.HostAddress
}

// hostAddressWildcard normalizes the two supported spellings for an all-host
// IPv4 binding without changing the caller's persisted representation.
func hostAddressWildcard(address string) bool {
	return address == "" || address == "0.0.0.0"
}

// validateStateNetworkID mirrors the public opaque-ID safety boundary without
// importing daemon configuration or exposing host bridge/CIDR identities.
func validateStateNetworkID(value string) error {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value || !utf8.ValidString(value) || strings.ContainsAny(value, `/\:`) {
		return fmt.Errorf("network allocation network ID must be a non-empty bounded opaque value: %w", ErrInvalidRecord)
	}
	for _, character := range value {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return fmt.Errorf("network allocation network ID contains whitespace or control characters: %w", ErrInvalidRecord)
		}
	}
	return nil
}

// validStateSHA256 reports whether value is exactly one lowercase hexadecimal
// SHA-256 digest, matching other durable evidence fields.
func validStateSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return true
}

// sortNetworkAllocationKeys returns deterministic network-then-Sandbox order
// for Reader results and canonical FileStore encoding.
func sortNetworkAllocationKeys(records map[networkAllocationKey]NetworkAllocationRecord) []networkAllocationKey {
	keys := make([]networkAllocationKey, 0, len(records))
	for key := range records {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(left, right int) bool {
		if keys[left].networkID != keys[right].networkID {
			return keys[left].networkID < keys[right].networkID
		}
		return keys[left].sandboxID < keys[right].sandboxID
	})
	return keys
}

// validateSandboxNetworkCreateProgress binds the six- versus eleven-receipt
// branch to immutable Sandbox intent. Active progress may reach only the next
// unrecorded effect; successful inventory must use the exact selected profile.
func (d memoryData) validateSandboxNetworkCreateProgress() error {
	for _, record := range d.operations {
		if record.HostProfile != HostProfileLinuxM2 || record.Operation.Type != operation.TypeCreate ||
			record.Operation.Target.Kind != operation.TargetSandbox {
			continue
		}
		sandboxRecord, exists := d.sandboxes[domain.SandboxID(record.Operation.Target.ID)]
		if !exists {
			continue
		}
		bridge := sandboxRecord.Sandbox.Spec.Network.Mode == domain.NetworkModeBridge
		if record.Operation.State == operation.StateSucceeded && record.Operation.Result == operation.ResultSucceeded {
			if len(sandboxRecord.HostResources) == 0 ||
				!sameReceiptSetIgnoringAdopted(record.Receipts, sandboxRecord.HostResources) {
				continue
			}
			want := 6
			if bridge {
				want = 11
			}
			if len(record.Receipts) != want {
				return fmt.Errorf("Sandbox %q create inventory has %d receipts, immutable network intent requires %d: %w",
					record.Operation.Target.ID, len(record.Receipts), want, ErrInvariantViolation)
			}
			continue
		}
		if !record.Operation.State.Active() {
			continue
		}
		var maximum operation.Stage
		var err error
		if bridge {
			maximum, err = bridgeCreateMaximumStage(record.Receipts)
		} else {
			maximum, err = legacyCreateMaximumStage(record.Receipts)
		}
		if err != nil {
			return fmt.Errorf("Sandbox %q create receipt prefix does not match immutable network intent: %w: %v",
				record.Operation.Target.ID, ErrInvariantViolation, err)
		}
		if record.Operation.Stage == operation.StageRollback {
			continue
		}
		if operationStageRank(record.Operation.Stage) > operationStageRank(maximum) {
			return fmt.Errorf("Sandbox %q create stage %q skipped the next recoverable checkpoint %q: %w",
				record.Operation.Target.ID, record.Operation.Stage, maximum, ErrInvariantViolation)
		}
	}
	return nil
}

// legacyCreateMaximumStage returns the furthest stage compatible with a
// none/loopback Sandbox and rejects selection of any M4C receipt suffix.
func legacyCreateMaximumStage(receipts []ownership.Receipt) (operation.Stage, error) {
	if err := ownership.ValidateReceiptJournalPrefix(operation.TargetSandbox, receipts); err != nil {
		return "", err
	}
	if len(receipts) > 6 {
		return "", fmt.Errorf("none/loopback receipt prefix has %d entries, maximum 6", len(receipts))
	}
	stages := []operation.Stage{
		operation.StagePrepareCgroup,
		operation.StagePrepareCgroup,
		operation.StageCreateProcess,
		operation.StagePrepareNamespaces,
		operation.StagePrepareNamespaces,
		operation.StagePrepareNamespaces,
		operation.StagePrepareNamespaces,
	}
	return stages[len(receipts)], nil
}

// bridgeCreateMaximumStage returns the furthest stage compatible with one
// canonical pending or adopted M4C Sandbox receipt prefix.
func bridgeCreateMaximumStage(receipts []ownership.Receipt) (operation.Stage, error) {
	if err := ownership.ValidateReceiptJournalPrefix(operation.TargetSandbox, receipts); err != nil {
		return "", err
	}
	stages := []operation.Stage{
		operation.StagePrepareCgroup,
		operation.StagePrepareCgroup,
		operation.StageCreateProcess,
		operation.StagePrepareNamespaces,
		operation.StagePrepareNamespaces,
		operation.StagePrepareNamespaces,
		operation.StageReserveIP,
		operation.StageCreateLink,
		operation.StageAttachBridge,
		operation.StageConfigureNetwork,
		operation.StageConfigureFirewall,
		operation.StageVerifyNetwork,
	}
	if len(receipts) >= len(stages) {
		return "", fmt.Errorf("receipt prefix has %d entries, maximum %d", len(receipts), len(stages)-1)
	}
	return stages[len(receipts)], nil
}

// validateNetworkAllocationGraph enforces the commit-wide reservation rules:
// addresses are unique per network, host bindings are node-global, and every
// allocation is attached to its exact persisted bridge Sandbox and namespace.
func (d memoryData) validateNetworkAllocationGraph() error {
	type addressOwner struct {
		networkID string
		address   string
	}
	type bindingOwner struct {
		key   networkAllocationKey
		index int
	}
	type bindingKey struct {
		protocol string
		port     uint32
	}
	type bindingClaims struct {
		wildcard *bindingOwner
		concrete map[string]bindingOwner
	}
	addresses := make(map[addressOwner]networkAllocationKey, len(d.networkAllocations))
	bindings := make(map[bindingKey]bindingClaims)
	configurationDigests := make(map[string]string)
	for key, record := range d.networkAllocations {
		if record.Revision == 0 {
			return fmt.Errorf("network allocation %q/%q has zero revision: %w", key.networkID, key.sandboxID, ErrInvariantViolation)
		}
		if err := record.Validate(); err != nil {
			return fmt.Errorf("network allocation %q/%q is invalid: %w: %v", key.networkID, key.sandboxID, ErrInvariantViolation, err)
		}
		if record.key() != key {
			return fmt.Errorf("network allocation map key %q/%q does not match record %q/%q: %w",
				key.networkID, key.sandboxID, record.NetworkID, record.SandboxID, ErrInvariantViolation)
		}
		sandboxRecord, exists := d.sandboxes[record.SandboxID]
		if !exists {
			return fmt.Errorf("network allocation %q/%q references a missing Sandbox: %w", record.NetworkID, record.SandboxID, ErrInvariantViolation)
		}
		if err := validateAllocationSandboxBinding(record, sandboxRecord); err != nil {
			return err
		}
		ownerOperation, exists := d.operations[record.Owner.OperationID]
		if !exists || ownerOperation.Operation.Type != operation.TypeCreate ||
			!ownerOperation.Operation.Target.Equal(record.Owner.Target) {
			return fmt.Errorf("network allocation %q/%q owner operation is missing or incompatible: %w",
				record.NetworkID, record.SandboxID, ErrInvariantViolation)
		}
		if !receiptSetContainsIgnoringAdopted(ownerOperation.Receipts, record.NetworkNamespace) {
			return fmt.Errorf("network allocation %q/%q namespace receipt is absent from owner operation: %w",
				record.NetworkID, record.SandboxID, ErrInvariantViolation)
		}
		if err := validateAllocationReceiptProfiles(record, sandboxRecord, ownerOperation); err != nil {
			return err
		}
		if digest, exists := configurationDigests[record.NetworkID]; exists && digest != record.ConfigurationSHA256 {
			return fmt.Errorf("network %q allocations carry configuration digests %q and %q: %w",
				record.NetworkID, digest, record.ConfigurationSHA256, ErrInvariantViolation)
		}
		configurationDigests[record.NetworkID] = record.ConfigurationSHA256
		addressKey := addressOwner{networkID: record.NetworkID, address: record.Address}
		if previous, exists := addresses[addressKey]; exists {
			return fmt.Errorf("network address %q on %q belongs to both sandboxes %q and %q: %w",
				record.Address, record.NetworkID, previous.sandboxID, record.SandboxID, ErrInvariantViolation)
		}
		addresses[addressKey] = key
		for index, mapping := range networkAllocationPortMappings(record) {
			binding := bindingKey{protocol: mapping.Protocol, port: mapping.HostPort}
			claims := bindings[binding]
			address := mapping.HostAddress
			if hostAddressWildcard(address) {
				address = ""
			}
			var previous *bindingOwner
			if claims.wildcard != nil {
				previous = claims.wildcard
			} else if address == "" && len(claims.concrete) != 0 {
				for _, owner := range claims.concrete {
					copy := owner
					previous = &copy
					break
				}
			} else if owner, exists := claims.concrete[address]; exists {
				copy := owner
				previous = &copy
			}
			if previous != nil {
				return fmt.Errorf("host binding %s/%s:%d on %q/%q conflicts with %q/%q mapping %d: %w",
					mapping.Protocol, mapping.HostAddress, mapping.HostPort, record.NetworkID, record.SandboxID,
					previous.key.networkID, previous.key.sandboxID, previous.index, ErrInvariantViolation)
			}
			owner := bindingOwner{key: key, index: index}
			if address == "" {
				claims.wildcard = &owner
			} else {
				if claims.concrete == nil {
					claims.concrete = make(map[string]bindingOwner)
				}
				claims.concrete[address] = owner
			}
			bindings[binding] = claims
		}
	}
	for id, sandboxRecord := range d.sandboxes {
		intent := sandboxRecord.Sandbox.Spec.Network
		if intent.Mode != domain.NetworkModeBridge {
			continue
		}
		if len(intent.Attachments) != 1 {
			return fmt.Errorf("bridge Sandbox %q has %d network IDs, want one: %w",
				id, len(intent.Attachments), ErrInvariantViolation)
		}
		key := networkAllocationKey{networkID: intent.Attachments[0], sandboxID: id}
		if _, exists := d.networkAllocations[key]; exists {
			continue
		}
		if err := d.validateBridgeNetworkAllocationAbsence(sandboxRecord); err != nil {
			return fmt.Errorf("bridge Sandbox %q has no network allocation: %w", id, err)
		}
	}
	return nil
}

// validateNetworkAllocationDeletion authorizes the short crash-recoverable
// window in which IPAM state disappears before its own rollback/release proof
// is checkpointed. Every acquired dependent network effect must already have
// durable absence evidence.
func (d memoryData) validateNetworkAllocationDeletion(allocation NetworkAllocationRecord) error {
	sandboxRecord, exists := d.sandboxes[allocation.SandboxID]
	if !exists {
		return fmt.Errorf("owning Sandbox is missing: %w", ErrInvalidRecord)
	}
	create, exists := d.operations[allocation.Owner.OperationID]
	if !exists || create.Operation.Type != operation.TypeCreate ||
		!create.Operation.Target.Equal(allocation.Owner.Target) {
		return fmt.Errorf("owner create operation is missing or incompatible: %w", ErrInvalidRecord)
	}
	switch sandboxRecord.Sandbox.Status.Phase {
	case domain.SandboxCreating, domain.SandboxAbsent:
		if networkCreateRollbackProvesAllocationRelease(create, allocation.Owner) {
			return nil
		}
	case domain.SandboxStopped:
		if d.networkDeleteProvesAllocationRelease(sandboxRecord, create, allocation.Owner) {
			return nil
		}
	}
	return fmt.Errorf("dependent network cleanup is not durably proven for Sandbox phase %q: %w",
		sandboxRecord.Sandbox.Status.Phase, ErrInvalidRecord)
}

// validateBridgeNetworkAllocationAbsence distinguishes a Creating Sandbox that
// has not reserved an address yet from a lost reservation, and accepts only the
// two narrow cleanup windows proven by rollback or delete progress.
func (d memoryData) validateBridgeNetworkAllocationAbsence(sandboxRecord SandboxRecord) error {
	target := operation.Target{Kind: operation.TargetSandbox, ID: string(sandboxRecord.Sandbox.ID)}
	active, found, err := d.activeOperationForNetworkTarget(target)
	if err != nil {
		return err
	}
	switch sandboxRecord.Sandbox.Status.Phase {
	case domain.SandboxCreating:
		if !found {
			return nil
		}
		if active.Operation.Type != operation.TypeCreate {
			return fmt.Errorf("Creating Sandbox is owned by active %q operation: %w",
				active.Operation.Type, ErrInvariantViolation)
		}
		allocationReceipt, acquired := networkReceiptForKind(active.Receipts, ownership.KindNetworkAllocation)
		if !acquired {
			return nil
		}
		if networkCreateRollbackProvesAllocationRelease(active, allocationReceipt.Owner) {
			return nil
		}
	case domain.SandboxAbsent:
		if found && active.Operation.Type == operation.TypeCreate {
			if allocationReceipt, acquired := networkReceiptForKind(active.Receipts, ownership.KindNetworkAllocation); acquired &&
				networkCreateRollbackProvesAllocationRelease(active, allocationReceipt.Owner) {
				return nil
			}
		}
	case domain.SandboxStopped:
		_, createFound := successfulSandboxNetworkCreate(d, sandboxRecord)
		if found && active.Operation.Type == operation.TypeDelete && createFound &&
			networkDeleteRecordProvesDependentReleases(active, sandboxRecord.HostResources) {
			return nil
		}
	case domain.SandboxReady, domain.SandboxStopping:
		// These phases have no legitimate allocation-free checkpoint.
	}
	return fmt.Errorf("phase %q lacks a complete rollback or delete proof: %w",
		sandboxRecord.Sandbox.Status.Phase, ErrInvariantViolation)
}

// activeOperationForNetworkTarget returns the only active operation for a
// Sandbox without silently choosing between corrupt competing records.
func (d memoryData) activeOperationForNetworkTarget(target operation.Target) (OperationRecord, bool, error) {
	var match OperationRecord
	found := false
	for _, record := range d.operations {
		if !record.Operation.State.Active() || !record.Operation.Target.Equal(target) {
			continue
		}
		if found {
			return OperationRecord{}, false, fmt.Errorf("multiple active operations target the Sandbox: %w", ErrInvariantViolation)
		}
		match = record
		found = true
	}
	return match, found, nil
}

// networkCreateRollbackProvesAllocationRelease requires the allocation inverse
// to be sealed before provider execution and every acquired later network
// inverse to have succeeded in dependency-reverse order.
func networkCreateRollbackProvesAllocationRelease(create OperationRecord, owner ownership.OwnerKey) bool {
	if create.Operation.Type != operation.TypeCreate || !create.Operation.State.Active() ||
		create.Operation.Stage != operation.StageRollback {
		return false
	}
	allocationReceipt, exists := networkReceiptForKind(create.Receipts, ownership.KindNetworkAllocation)
	if !exists || allocationReceipt.Owner != owner {
		return false
	}
	started, _, exists := rollbackProgressForNetworkReceipt(create, allocationReceipt)
	if !exists || !started {
		return false
	}
	for _, kind := range networkAllocationDependentKinds {
		receipt, acquired := networkReceiptForKind(create.Receipts, kind)
		if !acquired {
			continue
		}
		_, succeeded, linked := rollbackProgressForNetworkReceipt(create, receipt)
		if !linked || !succeeded {
			return false
		}
	}
	return true
}

// networkDeleteProvesAllocationRelease binds a normal Stopped-Sandbox cleanup
// to the original successful create inventory and the currently active delete.
func (d memoryData) networkDeleteProvesAllocationRelease(
	sandboxRecord SandboxRecord,
	create OperationRecord,
	owner ownership.OwnerKey,
) bool {
	if create.Operation.State != operation.StateSucceeded || create.Operation.Result != operation.ResultSucceeded {
		return false
	}
	allocationReceipt, exists := networkReceiptForKind(sandboxRecord.HostResources, ownership.KindNetworkAllocation)
	if !exists || allocationReceipt.Owner != owner || !receiptSetContains(create.Receipts, allocationReceipt) {
		return false
	}
	active, found, err := d.activeOperationForNetworkTarget(create.Operation.Target)
	return err == nil && found && active.Operation.Type == operation.TypeDelete &&
		networkDeleteRecordProvesDependentReleases(active, sandboxRecord.HostResources)
}

// successfulSandboxNetworkCreate resolves the adopted allocation receipt back
// to the exact successful create journal used by whole-graph absence checks.
func successfulSandboxNetworkCreate(d memoryData, sandboxRecord SandboxRecord) (OperationRecord, bool) {
	allocationReceipt, exists := networkReceiptForKind(sandboxRecord.HostResources, ownership.KindNetworkAllocation)
	if !exists {
		return OperationRecord{}, false
	}
	create, exists := d.operations[allocationReceipt.Owner.OperationID]
	if !exists || create.Operation.Type != operation.TypeCreate ||
		create.Operation.State != operation.StateSucceeded || create.Operation.Result != operation.ResultSucceeded ||
		!create.Operation.Target.Equal(allocationReceipt.Owner.Target) || !receiptSetContains(create.Receipts, allocationReceipt) {
		return OperationRecord{}, false
	}
	return create, true
}

// networkDeleteRecordProvesDependentReleases requires provider-verified
// absence for all four successful-create effects that depend on the allocation.
func networkDeleteRecordProvesDependentReleases(deleteRecord OperationRecord, inventory []ownership.Receipt) bool {
	if deleteRecord.Operation.Type != operation.TypeDelete || !deleteRecord.Operation.State.Active() {
		return false
	}
	for _, kind := range networkAllocationDependentKinds {
		receipt, exists := networkReceiptForKind(inventory, kind)
		if !exists || !releaseSetContainsNetworkReceipt(deleteRecord.Releases, deleteRecord.Operation.ID, receipt) {
			return false
		}
	}
	return true
}

// ValidateNetworkAllocationAbsenceAuthority proves that a missing allocation
// is the expected effect of the only two crash-recoverable cleanup windows.
// Network providers use this read-only contract to reconstruct enough of the
// original allocation authority to inspect or remove already-checkpointed host
// effects; success never authorizes creation of a replacement allocation.
func ValidateNetworkAllocationAbsenceAuthority(
	sandboxRecord SandboxRecord,
	createRecord OperationRecord,
	activeRecord OperationRecord,
	allocationReceipt ownership.Receipt,
) error {
	if err := allocationReceipt.Validate(); err != nil {
		return fmt.Errorf("allocation receipt: %w", err)
	}
	if allocationReceipt.Provider != ownership.ProviderNetwork || allocationReceipt.Kind != ownership.KindNetworkAllocation {
		return fmt.Errorf("allocation receipt has incompatible provider or kind: %w", ErrInvalidRecord)
	}
	owner := allocationReceipt.Owner
	if createRecord.Operation.ID != owner.OperationID || createRecord.Operation.Type != operation.TypeCreate ||
		!createRecord.Operation.Target.Equal(owner.Target) || !receiptSetContainsIgnoringAdopted(createRecord.Receipts, allocationReceipt) {
		return fmt.Errorf("allocation receipt is not bound to its original create operation: %w", ErrInvalidRecord)
	}
	if sandboxRecord.Sandbox.ID != domain.SandboxID(owner.Target.ID) ||
		owner.Target.Kind != operation.TargetSandbox || activeRecord.Operation.Target != owner.Target ||
		!activeRecord.Operation.State.Active() {
		return fmt.Errorf("allocation cleanup authority targets another or inactive Sandbox: %w", ErrInvalidRecord)
	}

	switch sandboxRecord.Sandbox.Status.Phase {
	case domain.SandboxCreating, domain.SandboxAbsent:
		if activeRecord.Operation.ID != createRecord.Operation.ID ||
			!networkCreateRollbackProvesAllocationRelease(createRecord, owner) {
			return fmt.Errorf("create rollback does not prove the allocation removal window: %w", ErrInvalidRecord)
		}
		return nil
	case domain.SandboxStopped:
		inventoryReceipt, exists := networkReceiptForKind(sandboxRecord.HostResources, ownership.KindNetworkAllocation)
		if !exists || !sameReceiptIgnoringAdopted(inventoryReceipt, allocationReceipt) ||
			createRecord.Operation.State != operation.StateSucceeded || createRecord.Operation.Result != operation.ResultSucceeded ||
			activeRecord.Operation.Type != operation.TypeDelete ||
			!networkDeleteRecordProvesDependentReleases(activeRecord, sandboxRecord.HostResources) {
			return fmt.Errorf("Sandbox delete does not prove the allocation removal window: %w", ErrInvalidRecord)
		}
		return nil
	default:
		return fmt.Errorf("Sandbox phase %q cannot authorize a missing allocation: %w",
			sandboxRecord.Sandbox.Status.Phase, ErrInvalidRecord)
	}
}

// networkReceiptForKind returns the unique receipt for one canonical network
// role; operation and inventory validation reject duplicate provider/kind slots.
func networkReceiptForKind(receipts []ownership.Receipt, kind ownership.Kind) (ownership.Receipt, bool) {
	for _, receipt := range receipts {
		if receipt.Provider == ownership.ProviderNetwork && receipt.Kind == kind {
			return receipt, true
		}
	}
	return ownership.Receipt{}, false
}

// rollbackProgressForNetworkReceipt finds the exact inverse linked to one
// acquisition receipt and returns its durable started/succeeded flags.
func rollbackProgressForNetworkReceipt(record OperationRecord, receipt ownership.Receipt) (bool, bool, bool) {
	for _, progress := range record.Rollback {
		descriptorReceipt, _, err := ownership.ReceiptFromDescriptor(progress.Descriptor)
		if err == nil && sameReceiptIdentity(descriptorReceipt, receipt) {
			return progress.Started, progress.Succeeded, true
		}
	}
	return false, false, false
}

// releaseSetContainsNetworkReceipt matches one delete-bound absence proof to
// the exact adopted create inventory receipt rather than only its public kind.
func releaseSetContainsNetworkReceipt(releases []ownership.Release, deleteID operation.OperationID, receipt ownership.Receipt) bool {
	for _, release := range releases {
		if release.CleanupOperationID == deleteID && reflect.DeepEqual(release.Resource, receipt) {
			return true
		}
	}
	return false
}

// validateAllocationReceiptProfiles prevents direct Store callers from
// publishing bridge state with only the legacy six-resource Sandbox profile.
// During active creation, the canonical pending journal may be any prefix from
// the acquired namespace through the complete M4C suffix.
func validateAllocationReceiptProfiles(allocation NetworkAllocationRecord, sandboxRecord SandboxRecord, ownerOperation OperationRecord) error {
	receipts := ownerOperation.Receipts
	if ownerOperation.Operation.State.Active() {
		if sandboxRecord.Sandbox.Status.Phase != domain.SandboxCreating || len(receipts) < 6 || len(receipts) > 11 {
			return fmt.Errorf("active network allocation %q/%q has incompatible Sandbox phase or receipt count: %w",
				allocation.NetworkID, allocation.SandboxID, ErrInvariantViolation)
		}
		if err := ownership.ValidateReceiptJournalPrefix(operation.TargetSandbox, receipts); err != nil {
			return fmt.Errorf("active network allocation %q/%q receipt prefix: %w: %v",
				allocation.NetworkID, allocation.SandboxID, ErrInvariantViolation, err)
		}
		return nil
	}
	if ownerOperation.Operation.State != operation.StateSucceeded || len(receipts) != 11 {
		return fmt.Errorf("retained network allocation %q/%q lacks a successful complete bridge create: %w",
			allocation.NetworkID, allocation.SandboxID, ErrInvariantViolation)
	}
	if err := ownership.ValidateReceiptJournalProfile(operation.TargetSandbox, receipts); err != nil {
		return fmt.Errorf("network allocation %q/%q create receipt profile: %w: %v",
			allocation.NetworkID, allocation.SandboxID, ErrInvariantViolation, err)
	}
	if sandboxRecord.Sandbox.Status.Phase != domain.SandboxReady {
		return nil
	}
	if len(sandboxRecord.HostResources) != 11 {
		return fmt.Errorf("Ready network allocation %q/%q has %d Sandbox receipts, want 11: %w",
			allocation.NetworkID, allocation.SandboxID, len(sandboxRecord.HostResources), ErrInvariantViolation)
	}
	if err := ownership.ValidateReceiptJournalProfile(operation.TargetSandbox, sandboxRecord.HostResources); err != nil {
		return fmt.Errorf("Ready network allocation %q/%q Sandbox receipt profile: %w: %v",
			allocation.NetworkID, allocation.SandboxID, ErrInvariantViolation, err)
	}
	if !receiptSetContainsIgnoringAdopted(sandboxRecord.HostResources, allocation.NetworkNamespace) {
		return fmt.Errorf("Ready network allocation %q/%q namespace receipt is absent from Sandbox inventory: %w",
			allocation.NetworkID, allocation.SandboxID, ErrInvariantViolation)
	}
	return nil
}

// validateAllocationSandboxBinding ties one reservation to immutable intent
// and any already-published public network status.
func validateAllocationSandboxBinding(allocation NetworkAllocationRecord, sandboxRecord SandboxRecord) error {
	sandbox := sandboxRecord.Sandbox
	intent := sandbox.Spec.Network
	if intent.Mode != domain.NetworkModeBridge || len(intent.Attachments) != 1 || intent.Attachments[0] != allocation.NetworkID {
		return fmt.Errorf("network allocation %q/%q does not match bridge intent: %w",
			allocation.NetworkID, allocation.SandboxID, ErrInvariantViolation)
	}
	if allocation.Owner.Generation != sandbox.Status.Generation {
		return fmt.Errorf("network allocation %q/%q owner generation %d does not match Sandbox generation %d: %w",
			allocation.NetworkID, allocation.SandboxID, allocation.Owner.Generation, sandbox.Status.Generation, ErrInvariantViolation)
	}
	if intent.RequestedAddress != "" && intent.RequestedAddress != allocation.Address {
		return fmt.Errorf("network allocation %q/%q address %q does not match requested address %q: %w",
			allocation.NetworkID, allocation.SandboxID, allocation.Address, intent.RequestedAddress, ErrInvariantViolation)
	}
	if !samePortMappings(intent.ControlPortMappings, allocation.ControlPortMappings) ||
		!samePortMappings(intent.PreviewPortMappings, allocation.PreviewPortMappings) ||
		!sameEgressEndpoints(intent.EgressAllowlist, allocation.EgressAllowlist) {
		return fmt.Errorf("network allocation %q/%q policy does not match immutable intent: %w",
			allocation.NetworkID, allocation.SandboxID, ErrInvariantViolation)
	}
	status := sandbox.Status.Network
	if status.Mode == "" || len(status.Attachments) == 0 {
		return nil
	}
	if status.Mode != domain.NetworkModeBridge || len(status.Attachments) != 1 {
		return fmt.Errorf("network allocation %q/%q has incompatible Sandbox network status: %w",
			allocation.NetworkID, allocation.SandboxID, ErrInvariantViolation)
	}
	attachment := status.Attachments[0]
	if attachment.NetworkID != allocation.NetworkID || attachment.Address != allocation.Address ||
		!samePortMappings(attachment.ControlPortMappings, allocation.ControlPortMappings) ||
		!samePortMappings(attachment.PreviewPortMappings, allocation.PreviewPortMappings) ||
		!sameEgressEndpoints(attachment.EgressAllowlist, allocation.EgressAllowlist) {
		return fmt.Errorf("network allocation %q/%q does not match Sandbox network status: %w",
			allocation.NetworkID, allocation.SandboxID, ErrInvariantViolation)
	}
	return nil
}

// receiptSetContainsIgnoringAdopted matches the immutable acquired-resource
// identity across the final atomic transfer that flips only the Adopted bit.
func receiptSetContainsIgnoringAdopted(receipts []ownership.Receipt, want ownership.Receipt) bool {
	for _, receipt := range receipts {
		if sameReceiptIgnoringAdopted(receipt, want) {
			return true
		}
	}
	return false
}

// sameReceiptIgnoringAdopted compares namespace evidence before and after the
// create operation atomically transfers it into Sandbox inventory.
func sameReceiptIgnoringAdopted(left, right ownership.Receipt) bool {
	left = left.Clone()
	right = right.Clone()
	left.Adopted = false
	right.Adopted = false
	return reflect.DeepEqual(left, right)
}

// sameReceiptSetIgnoringAdopted binds a retained successful create only to the
// current Sandbox incarnation whose complete inventory came from that journal.
// This prevents old same-ID create history from selecting a rebuilt Sandbox's
// network branch.
func sameReceiptSetIgnoringAdopted(left, right []ownership.Receipt) bool {
	if len(left) != len(right) {
		return false
	}
	for _, candidate := range left {
		matched := false
		for _, receipt := range right {
			if sameReceiptIgnoringAdopted(candidate, receipt) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// samePortMappings compares ordered API intent while treating nil and a
// zero-length slice as the same empty mapping set after JSON round trips.
func samePortMappings(left, right []domain.PortMapping) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// sameEgressEndpoints compares ordered exact destinations while treating nil
// and an empty allowlist as the same default-deny policy after JSON round trips.
func sameEgressEndpoints(left, right []domain.EgressEndpoint) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// sameNetworkStatusValue compares every published network fact while treating
// nil and empty bounded slices as the same JSON-round-trippable representation.
func sameNetworkStatusValue(left, right domain.NetworkStatus) bool {
	if left.Mode != right.Mode || left.Ready != right.Ready || len(left.Attachments) != len(right.Attachments) {
		return false
	}
	for index := range left.Attachments {
		leftAttachment := left.Attachments[index]
		rightAttachment := right.Attachments[index]
		if leftAttachment.NetworkID != rightAttachment.NetworkID ||
			leftAttachment.Address != rightAttachment.Address ||
			leftAttachment.Gateway != rightAttachment.Gateway ||
			leftAttachment.Ready != rightAttachment.Ready ||
			!samePortMappings(leftAttachment.ControlPortMappings, rightAttachment.ControlPortMappings) ||
			!samePortMappings(leftAttachment.PreviewPortMappings, rightAttachment.PreviewPortMappings) ||
			!sameEgressEndpoints(leftAttachment.EgressAllowlist, rightAttachment.EgressAllowlist) {
			return false
		}
	}
	return true
}
