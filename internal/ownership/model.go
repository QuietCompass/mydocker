package ownership

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/rollback"
)

// SchemaVersion is the only ownership receipt schema understood through M4C;
// later milestones extend the bounded vocabulary without changing its wire shape.
const SchemaVersion uint32 = 1

// Provider identifies the bounded implementation that can rediscover and verify a receipt.
type Provider string

const (
	// ProviderLinux delegates namespace, process, gate, mount, and stream evidence to the Linux isolation provider.
	ProviderLinux Provider = "linux"
	// ProviderCgroupV2 delegates cgroup evidence to the cgroup v2 provider.
	ProviderCgroupV2 Provider = "cgroupv2"
	// ProviderFilesystem delegates per-Attempt snapshot, OverlayFS, and bundle evidence to the M4B filesystem provider.
	ProviderFilesystem Provider = "filesystem"
	// ProviderNetwork delegates Sandbox-scoped address, link, bridge, network configuration, and firewall evidence to the M4C network provider.
	ProviderNetwork Provider = "network"
)

// Valid reports whether the provider belongs to the bounded host recovery registry.
func (p Provider) Valid() bool {
	return p == ProviderLinux || p == ProviderCgroupV2 || p == ProviderFilesystem || p == ProviderNetwork
}

// Kind identifies one host resource without embedding a host path or numeric PID as authority.
type Kind string

const (
	// KindSandboxCgroup identifies the Sandbox parent cgroup.
	KindSandboxCgroup Kind = "sandbox_cgroup"
	// KindAttemptCgroup identifies one Attempt child cgroup.
	KindAttemptCgroup Kind = "attempt_cgroup"
	// KindKeeperCgroup identifies the process-bearing keeper leaf below a process-free Sandbox parent.
	KindKeeperCgroup Kind = "keeper_cgroup"
	// KindKeeperProcess identifies the process that keeps stable Sandbox namespaces alive.
	KindKeeperProcess Kind = "keeper_process"
	// KindUTSNamespace identifies a Sandbox-owned UTS namespace.
	KindUTSNamespace Kind = "uts_namespace"
	// KindIPCNamespace identifies a Sandbox-owned IPC namespace.
	KindIPCNamespace Kind = "ipc_namespace"
	// KindNetworkNamespace identifies a Sandbox-owned network namespace.
	KindNetworkNamespace Kind = "network_namespace"
	// KindInitProcess identifies one gated Attempt init process.
	KindInitProcess Kind = "init_process"
	// KindPIDNamespace identifies an Attempt-owned PID namespace.
	KindPIDNamespace Kind = "pid_namespace"
	// KindMountNamespace identifies an Attempt-owned mount namespace.
	KindMountNamespace Kind = "mount_namespace"
	// KindMountNamespacePin retains the original newborn Attempt namespace before
	// quota source creation; it is distinct from a Workspace attachment pin.
	KindMountNamespacePin Kind = "mount_namespace_pin"
	// KindSnapshot identifies one per-Attempt writable snapshot whose immutable parent is an unpacked Image chain.
	KindSnapshot Kind = "snapshot"
	// KindOverlayMount identifies the owner-scoped merged OverlayFS view prepared from one snapshot.
	KindOverlayMount Kind = "overlay_mount"
	// KindBundle identifies one atomically published versioned runtime bundle for an Attempt.
	KindBundle Kind = "bundle"
	// KindRootfsMount identifies the rootfs mount visible only inside an Attempt mount namespace.
	KindRootfsMount Kind = "rootfs_mount"
	// KindIOAdmission binds final source coverage and controller admission until cgroup absence.
	KindIOAdmission Kind = "io_admission"
	// KindStartGate identifies the one-shot start gate owned by an Attempt.
	KindStartGate Kind = "start_gate"
	// KindStreams identifies persisted stdout and stderr stream endpoints for an Attempt.
	KindStreams Kind = "streams"
	// KindNetworkAllocation identifies one Sandbox-owned IP and host-port reservation in a daemon-managed network.
	KindNetworkAllocation Kind = "network_allocation"
	// KindNetworkLink identifies the owner-scoped link pair joining one Sandbox network namespace to its host peer.
	KindNetworkLink Kind = "network_link"
	// KindBridgeAttachment identifies the verified attachment of one owned host link peer to a managed bridge.
	KindBridgeAttachment Kind = "bridge_attachment"
	// KindNetworkConfiguration identifies addresses and routes installed for one Sandbox attachment.
	KindNetworkConfiguration Kind = "network_configuration"
	// KindFirewallRules identifies the exact owner-scoped forwarding and port-mapping rules for one Sandbox.
	KindFirewallRules Kind = "firewall_rules"
	// KindWorkspaceNamespacePin retains one exact Attempt mount namespace for Workspace recovery.
	KindWorkspaceNamespacePin Kind = "workspace_namespace_pin"
	// KindWorkspaceMount identifies the fixed per-Attempt Workspace attachment.
	KindWorkspaceMount Kind = "workspace_mount"
)

// Valid reports whether kind belongs to the bounded host inventory, including
// the explicit M5 newborn-first namespace pin profile.
func (k Kind) Valid() bool {
	switch k {
	case KindSandboxCgroup, KindAttemptCgroup, KindKeeperCgroup, KindKeeperProcess,
		KindUTSNamespace, KindIPCNamespace, KindNetworkNamespace,
		KindInitProcess, KindPIDNamespace, KindMountNamespace, KindMountNamespacePin,
		KindSnapshot, KindOverlayMount, KindBundle, KindRootfsMount, KindIOAdmission,
		KindStartGate, KindStreams, KindNetworkAllocation, KindNetworkLink,
		KindBridgeAttachment, KindNetworkConfiguration, KindFirewallRules, KindWorkspaceNamespacePin, KindWorkspaceMount:
		return true
	default:
		return false
	}
}

// Action identifies a bounded idempotent inverse that a provider registry may reconstruct.
type Action string

const (
	// ActionReleaseIO records controller effect absence only after original cgroup deletion.
	ActionReleaseIO Action = "release_io"
	// ActionRemoveCgroup removes one verified, empty owned cgroup.
	ActionRemoveCgroup Action = "remove_cgroup"
	// ActionStopProcess terminates and reaps one action-time verified owned process.
	ActionStopProcess Action = "stop_process"
	// ActionUnmountRoot removes one verified Attempt mount namespace/rootfs view.
	ActionUnmountRoot Action = "unmount_root"
	// ActionCloseGate closes one unconsumed start gate without releasing the workload.
	ActionCloseGate Action = "close_gate"
	// ActionCloseStreams closes and publishes one Attempt stream set.
	ActionCloseStreams Action = "close_streams"
	// ActionRemoveSnapshot removes one verified inactive per-Attempt snapshot after its dependent mount is absent.
	ActionRemoveSnapshot Action = "remove_snapshot"
	// ActionUnmountOverlay unmounts one verified owner-scoped OverlayFS view without a lazy-unmount fallback.
	ActionUnmountOverlay Action = "unmount_overlay"
	// ActionRemoveBundle removes one verified inactive Attempt bundle after runtime use has ended.
	ActionRemoveBundle Action = "remove_bundle"
	// ActionReleaseNetworkAllocation releases one exact address and host-port reservation after every dependent network effect is absent.
	ActionReleaseNetworkAllocation Action = "release_network_allocation"
	// ActionDeleteNetworkLink deletes one exact owner-verified Sandbox link pair.
	ActionDeleteNetworkLink Action = "delete_network_link"
	// ActionDetachBridge detaches one exact owner-verified host peer from its managed bridge.
	ActionDetachBridge Action = "detach_bridge"
	// ActionRemoveNetworkConfiguration removes one exact Sandbox address and route configuration.
	ActionRemoveNetworkConfiguration Action = "remove_network_configuration"
	// ActionRemoveFirewallRules removes one exact owner-scoped forwarding and port-mapping ruleset.
	ActionRemoveFirewallRules Action = "remove_firewall_rules"
	// ActionUnpinWorkspaceNamespace removes the exact managed nsfs pin after attachment absence.
	ActionUnpinWorkspaceNamespace Action = "unpin_workspace_namespace"
	// ActionUnpinMountNamespace releases an original actor-owned Attempt pin
	// only after all dependent mounts and source references have closed.
	ActionUnpinMountNamespace Action = "unpin_mount_namespace"
	// ActionUnmountWorkspace removes the exact fixed Workspace mount without lazy unmount.
	ActionUnmountWorkspace Action = "unmount_workspace"
)

// Valid reports whether action belongs to the bounded host inverse registry.
func (a Action) Valid() bool {
	switch a {
	case ActionReleaseIO, ActionRemoveCgroup, ActionStopProcess, ActionUnmountRoot, ActionCloseGate, ActionCloseStreams,
		ActionRemoveSnapshot, ActionUnmountOverlay, ActionRemoveBundle,
		ActionReleaseNetworkAllocation, ActionDeleteNetworkLink, ActionDetachBridge,
		ActionRemoveNetworkConfiguration, ActionRemoveFirewallRules, ActionUnpinWorkspaceNamespace, ActionUnpinMountNamespace, ActionUnmountWorkspace:
		return true
	default:
		return false
	}
}

// ValidFor reports whether a bounded inverse can act on the receipt kind through its owning provider.
func (a Action) ValidFor(provider Provider, kind Kind) bool {
	switch a {
	case ActionReleaseIO:
		return provider == ProviderLinux && kind == KindIOAdmission
	case ActionUnpinWorkspaceNamespace:
		return provider == ProviderLinux && kind == KindWorkspaceNamespacePin
	case ActionUnpinMountNamespace:
		return provider == ProviderLinux && kind == KindMountNamespacePin
	case ActionUnmountWorkspace:
		return provider == ProviderLinux && kind == KindWorkspaceMount
	case ActionRemoveCgroup:
		return provider == ProviderCgroupV2 && (kind == KindSandboxCgroup || kind == KindAttemptCgroup || kind == KindKeeperCgroup)
	case ActionStopProcess:
		return provider == ProviderLinux && (kind == KindKeeperProcess || kind == KindInitProcess)
	case ActionUnmountRoot:
		return provider == ProviderLinux && kind == KindRootfsMount
	case ActionCloseGate:
		return provider == ProviderLinux && kind == KindStartGate
	case ActionCloseStreams:
		return provider == ProviderLinux && kind == KindStreams
	case ActionRemoveSnapshot:
		return provider == ProviderFilesystem && kind == KindSnapshot
	case ActionUnmountOverlay:
		return provider == ProviderFilesystem && kind == KindOverlayMount
	case ActionRemoveBundle:
		return provider == ProviderFilesystem && kind == KindBundle
	case ActionReleaseNetworkAllocation:
		return provider == ProviderNetwork && kind == KindNetworkAllocation
	case ActionDeleteNetworkLink:
		return provider == ProviderNetwork && kind == KindNetworkLink
	case ActionDetachBridge:
		return provider == ProviderNetwork && kind == KindBridgeAttachment
	case ActionRemoveNetworkConfiguration:
		return provider == ProviderNetwork && kind == KindNetworkConfiguration
	case ActionRemoveFirewallRules:
		return provider == ProviderNetwork && kind == KindFirewallRules
	default:
		return false
	}
}

// OwnerKey binds deterministic provider naming to a previously persisted lifecycle intent.
type OwnerKey struct {
	OperationID operation.OperationID `json:"operation_id"`
	Target      operation.Target      `json:"target"`
	Generation  domain.Generation     `json:"generation"`
	Token       string                `json:"token"`
}

// NewOwnerKey derives a stable non-secret token for provider Ensure and Inspect calls.
func NewOwnerKey(operationID operation.OperationID, target operation.Target, generation domain.Generation) (OwnerKey, error) {
	key := OwnerKey{OperationID: operationID, Target: target, Generation: generation}
	if err := operationID.Validate(); err != nil {
		return OwnerKey{}, err
	}
	if err := target.Validate(); err != nil {
		return OwnerKey{}, err
	}
	if generation == 0 {
		return OwnerKey{}, errors.New("owner generation must be greater than zero")
	}
	encoded, err := json.Marshal(struct {
		OperationID operation.OperationID `json:"operation_id"`
		Target      operation.Target      `json:"target"`
		Generation  domain.Generation     `json:"generation"`
	}{operationID, target, generation})
	if err != nil {
		return OwnerKey{}, fmt.Errorf("encode owner key: %w", err)
	}
	digest := sha256.Sum256(encoded)
	key.Token = hex.EncodeToString(digest[:])
	return key, nil
}

// Validate rejects an incomplete owner binding or a token that does not match its immutable fields.
func (k OwnerKey) Validate() error {
	expected, err := NewOwnerKey(k.OperationID, k.Target, k.Generation)
	if err != nil {
		return err
	}
	if k.Token != expected.Token {
		return errors.New("owner token does not match operation, target, and generation")
	}
	return nil
}

// Receipt records deterministic discovery input and evidence for one acquired host resource.
// Attributes may contain diagnostics such as a PID, start time, namespace inode, or relative cgroup name,
// but no attribute authorizes an action until the provider verifies the live object again.
type Receipt struct {
	SchemaVersion  uint32            `json:"schema_version"`
	Provider       Provider          `json:"provider"`
	Kind           Kind              `json:"kind"`
	LocalID        string            `json:"local_id"`
	Owner          OwnerKey          `json:"owner"`
	EvidenceSHA256 string            `json:"evidence_sha256"`
	Attributes     map[string]string `json:"attributes,omitempty"`
	Adopted        bool              `json:"adopted"`
}

// Release records provider-verified absence of one previously adopted host resource.
// CleanupOperationID identifies the delete operation that obtained the evidence;
// Resource remains the immutable acquisition receipt so recovery never authorizes
// cleanup from a caller-provided path or PID.
type Release struct {
	SchemaVersion      uint32                `json:"schema_version"`
	CleanupOperationID operation.OperationID `json:"cleanup_operation_id"`
	Resource           Receipt               `json:"resource"`
	EvidenceSHA256     string                `json:"evidence_sha256"`
}

// Clone returns a release whose nested resource attributes cannot alias persistent state.
func (r Release) Clone() Release {
	clone := r
	clone.Resource = r.Resource.Clone()
	return clone
}

// Validate checks that an adopted resource and its absence evidence are bound to a delete operation.
func (r Release) Validate() error {
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported ownership release schema version %d", r.SchemaVersion)
	}
	if err := r.CleanupOperationID.Validate(); err != nil {
		return fmt.Errorf("cleanup operation ID: %w", err)
	}
	if err := r.Resource.Validate(); err != nil {
		return fmt.Errorf("released resource: %w", err)
	}
	if !r.Resource.Adopted {
		return errors.New("released resource must be an adopted inventory receipt")
	}
	if !validDigest(r.EvidenceSHA256) {
		return errors.New("release evidence must be a lowercase SHA-256 digest")
	}
	return nil
}

// NewRelease binds provider absence evidence to one delete operation and adopted resource.
func NewRelease(cleanupOperationID operation.OperationID, resource Receipt, evidence any) (Release, error) {
	digest, err := EvidenceDigest(evidence)
	if err != nil {
		return Release{}, err
	}
	release := Release{
		SchemaVersion:      SchemaVersion,
		CleanupOperationID: cleanupOperationID,
		Resource:           resource.Clone(),
		EvidenceSHA256:     digest,
	}
	if err := release.Validate(); err != nil {
		return Release{}, err
	}
	return release, nil
}

// Clone returns a receipt whose provider attributes cannot alias persistent state.
func (r Receipt) Clone() Receipt {
	clone := r
	if len(r.Attributes) > 0 {
		clone.Attributes = make(map[string]string, len(r.Attributes))
		for key, value := range r.Attributes {
			clone.Attributes[key] = value
		}
	} else {
		// Normalize nil and an empty diagnostics map to one persistence identity;
		// omitempty JSON round-trips an empty map as nil inside rollback metadata.
		clone.Attributes = nil
	}
	return clone
}

// Validate checks the bounded provider identity, owner binding, opaque local ID, evidence digest, and diagnostics.
func (r Receipt) Validate() error {
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported ownership schema version %d", r.SchemaVersion)
	}
	if !r.Provider.Valid() || !r.Kind.Valid() {
		return errors.New("ownership provider and kind must be supported")
	}
	if !providerImplementsKind(r.Provider, r.Kind) {
		return errors.New("ownership provider does not implement the receipt kind")
	}
	if err := validateOpaque("local ID", r.LocalID, 256); err != nil {
		return err
	}
	if err := r.Owner.Validate(); err != nil {
		return fmt.Errorf("receipt owner: %w", err)
	}
	if !validDigest(r.EvidenceSHA256) {
		return errors.New("receipt evidence must be a lowercase SHA-256 digest")
	}
	for key, value := range r.Attributes {
		if err := validateOpaque("attribute key", key, 128); err != nil {
			return err
		}
		if strings.ContainsRune(value, '\x00') || len(value) > 1024 {
			return fmt.Errorf("receipt attribute %q is not persistence safe", key)
		}
	}
	return nil
}

// providerImplementsKind closes the provider/kind matrix so persisted receipts
// cannot redirect a valid resource role through a different cleanup boundary.
func providerImplementsKind(provider Provider, kind Kind) bool {
	switch provider {
	case ProviderCgroupV2:
		return kind == KindSandboxCgroup || kind == KindAttemptCgroup || kind == KindKeeperCgroup
	case ProviderFilesystem:
		return kind == KindSnapshot || kind == KindOverlayMount || kind == KindBundle
	case ProviderNetwork:
		switch kind {
		case KindNetworkAllocation, KindNetworkLink, KindBridgeAttachment,
			KindNetworkConfiguration, KindFirewallRules:
			return true
		default:
			return false
		}
	case ProviderLinux:
		switch kind {
		case KindKeeperProcess, KindUTSNamespace, KindIPCNamespace, KindNetworkNamespace,
			KindInitProcess, KindPIDNamespace, KindMountNamespace, KindMountNamespacePin, KindRootfsMount, KindIOAdmission,
			KindStartGate, KindStreams, KindWorkspaceNamespacePin, KindWorkspaceMount:
			return true
		default:
			return false
		}
	default:
		return false
	}
}

// Adopt returns an immutable ownership receipt for transfer from operation rollback state to a resource inventory.
func (r Receipt) Adopt() (Receipt, error) {
	if err := r.Validate(); err != nil {
		return Receipt{}, err
	}
	clone := r.Clone()
	clone.Adopted = true
	return clone, nil
}

// EvidenceDigest hashes canonical evidence bytes supplied by a provider after live readback.
func EvidenceDigest(evidence any) (string, error) {
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return "", fmt.Errorf("encode ownership evidence: %w", err)
	}
	var canonical any
	if err := json.Unmarshal(encoded, &canonical); err != nil {
		return "", fmt.Errorf("canonicalize ownership evidence: %w", err)
	}
	encoded, err = json.Marshal(canonical)
	if err != nil {
		return "", fmt.Errorf("encode canonical ownership evidence: %w", err)
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// InverseDescriptor builds a bounded rollback descriptor whose metadata is a validated receipt, never an arbitrary path command.
func InverseDescriptor(receipt Receipt, action Action) (rollback.Descriptor, error) {
	if err := receipt.Validate(); err != nil {
		return rollback.Descriptor{}, err
	}
	if receipt.Adopted {
		return rollback.Descriptor{}, errors.New("adopted resource cannot remain armed for acquisition rollback")
	}
	if !action.ValidFor(receipt.Provider, receipt.Kind) {
		return rollback.Descriptor{}, fmt.Errorf("ownership inverse action %q is incompatible with %s/%s", action, receipt.Provider, receipt.Kind)
	}
	metadata, err := json.Marshal(receipt)
	if err != nil {
		return rollback.Descriptor{}, fmt.Errorf("encode ownership receipt: %w", err)
	}
	return rollback.Descriptor{
		SchemaVersion: rollback.SchemaVersion,
		Name:          string(receipt.Kind) + ":" + receipt.LocalID,
		Action:        string(action),
		Target:        receipt.Owner.Token,
		Metadata:      metadata,
	}, nil
}

// ReceiptFromDescriptor validates a bounded action and restores the receipt for action-time provider verification.
func ReceiptFromDescriptor(descriptor rollback.Descriptor) (Receipt, Action, error) {
	if err := descriptor.Validate(); err != nil {
		return Receipt{}, "", err
	}
	action := Action(descriptor.Action)
	if !action.Valid() {
		return Receipt{}, "", fmt.Errorf("unsupported ownership inverse action %q", action)
	}
	var receipt Receipt
	if err := json.Unmarshal(descriptor.Metadata, &receipt); err != nil {
		return Receipt{}, "", fmt.Errorf("decode ownership receipt: %w", err)
	}
	if err := receipt.Validate(); err != nil {
		return Receipt{}, "", err
	}
	expected, err := InverseDescriptor(receipt, action)
	if err != nil {
		return Receipt{}, "", err
	}
	if descriptor.Name != expected.Name || descriptor.Target != expected.Target {
		return Receipt{}, "", errors.New("rollback descriptor does not match its ownership receipt")
	}
	return receipt.Clone(), action, nil
}

// SortReceipts returns a stable provider/kind/local-ID ordering for persistence and fingerprint tests.
func SortReceipts(receipts []Receipt) []Receipt {
	clones := make([]Receipt, len(receipts))
	for index, receipt := range receipts {
		clones[index] = receipt.Clone()
	}
	sort.Slice(clones, func(left, right int) bool {
		if clones[left].Provider != clones[right].Provider {
			return clones[left].Provider < clones[right].Provider
		}
		if clones[left].Kind != clones[right].Kind {
			return clones[left].Kind < clones[right].Kind
		}
		return clones[left].LocalID < clones[right].LocalID
	})
	return clones
}

// ValidateReceiptJournalProfile requires one complete ordered resource profile
// for the lifecycle target. A Container may use either the M3 prepared-rootfs
// profile or the M4B image-snapshot profile. A Sandbox may use the legacy
// six-resource profile or the M4C eleven-resource bridge profile. An explicit
// newborn Init selects the M5 pin-before-source Executor profile; each first
// branch receipt makes the choice durable before any dependent effect can run.
func ValidateReceiptJournalProfile(targetKind operation.TargetKind, receipts []Receipt) error {
	expected, err := expectedProfileForReceipts(targetKind, receipts, true)
	if err != nil {
		return err
	}
	if len(receipts) != len(expected) {
		return fmt.Errorf("%s receipt profile has %d entries, want %d", targetKind, len(receipts), len(expected))
	}
	if err := validateReceiptJournalExpectations(receipts, expected); err != nil {
		return err
	}
	if err := validateExecutorReceiptJoins(receipts); err != nil {
		return err
	}
	return validateSandboxReceiptAdoption(targetKind, receipts)
}

// ValidateReceiptJournalPrefix requires every active acquisition to be the
// canonical prefix of one supported complete profile.
func ValidateReceiptJournalPrefix(targetKind operation.TargetKind, receipts []Receipt) error {
	expected, err := expectedProfileForReceipts(targetKind, receipts, false)
	if err != nil {
		return err
	}
	if len(receipts) > len(expected) {
		return fmt.Errorf("%s receipt prefix has %d entries, maximum %d", targetKind, len(receipts), len(expected))
	}
	if err := validateReceiptJournalExpectations(receipts, expected[:len(receipts)]); err != nil {
		return err
	}
	if err := validateExecutorReceiptJoins(receipts); err != nil {
		return err
	}
	return validateSandboxReceiptAdoption(targetKind, receipts)
}

// validateSandboxReceiptAdoption keeps one Sandbox create journal entirely
// pending during acquisition and entirely adopted after atomic confirmation.
func validateSandboxReceiptAdoption(targetKind operation.TargetKind, receipts []Receipt) error {
	if targetKind != operation.TargetSandbox || len(receipts) == 0 {
		return nil
	}
	adopted := receipts[0].Adopted
	for index := 1; index < len(receipts); index++ {
		if receipts[index].Adopted != adopted {
			return errors.New("Sandbox receipt journal must be entirely pending or entirely adopted")
		}
	}
	return nil
}

// validateReceiptJournalExpectations compares one complete or partial journal with its dependency-ordered profile.
func validateReceiptJournalExpectations(receipts []Receipt, expected []profileExpectation) error {
	var owner OwnerKey
	for index, expectation := range expected {
		receipt := receipts[index]
		if err := receipt.Validate(); err != nil {
			return fmt.Errorf("receipt profile entry %d: %w", index, err)
		}
		if receipt.Provider != expectation.provider || receipt.Kind != expectation.kind {
			return fmt.Errorf("receipt profile entry %d is %s/%s, want %s/%s",
				index, receipt.Provider, receipt.Kind, expectation.provider, expectation.kind)
		}
		if index == 0 {
			owner = receipt.Owner
		} else if receipt.Owner != owner {
			return fmt.Errorf("receipt profile entry %d has a different owner", index)
		}
	}
	return nil
}

// profileExpectation names one provider-owned resource position in the durable acquisition journal.
type profileExpectation struct {
	provider Provider
	kind     Kind
}

// expectedProfileForReceipts resolves the bounded acquisition profile without
// consulting mutable request data. Sandbox receipt position six selects M4C
// bridge networking after the complete passive namespace prefix. Both Container
// variants first prepare the cgroup, gate, and streams; receipt position three
// then irreversibly selects the M3 init-process path or the M4B
// snapshot-to-bundle path. The latter captures the gated wrapper namespace
// identities before publishing the final bundle consumed ahead of rootfs
// preparation and workload release. Explicit newborn attributes select a
// distinct eleven-entry actor profile without changing either legacy order.
func expectedProfileForReceipts(targetKind operation.TargetKind, receipts []Receipt, complete bool) ([]profileExpectation, error) {
	switch targetKind {
	case operation.TargetSandbox:
		common := []profileExpectation{
			{ProviderCgroupV2, KindSandboxCgroup},
			{ProviderCgroupV2, KindKeeperCgroup},
			{ProviderLinux, KindKeeperProcess},
			{ProviderLinux, KindUTSNamespace},
			{ProviderLinux, KindIPCNamespace},
			{ProviderLinux, KindNetworkNamespace},
		}
		if len(receipts) <= len(common) {
			if complete && len(receipts) != len(common) {
				return nil, fmt.Errorf("%s complete receipt profile has %d entries, want 6 isolated-network or 11 bridge-network entries", targetKind, len(receipts))
			}
			return common, nil
		}
		if receipts[len(common)].Provider != ProviderNetwork || receipts[len(common)].Kind != KindNetworkAllocation {
			return nil, fmt.Errorf("%s receipt profile entry %d cannot select the bridge-network variant", targetKind, len(common))
		}
		return append(common,
			profileExpectation{ProviderNetwork, KindNetworkAllocation},
			profileExpectation{ProviderNetwork, KindNetworkLink},
			profileExpectation{ProviderNetwork, KindBridgeAttachment},
			profileExpectation{ProviderNetwork, KindNetworkConfiguration},
			profileExpectation{ProviderNetwork, KindFirewallRules},
		), nil
	case operation.TargetContainer, operation.TargetAttempt:
		common := []profileExpectation{
			{ProviderCgroupV2, KindAttemptCgroup},
			{ProviderLinux, KindStartGate},
			{ProviderLinux, KindStreams},
		}
		if len(receipts) <= len(common) {
			if complete {
				return nil, fmt.Errorf("%s complete receipt profile has %d entries, want 7 prepared-rootfs or 10 image-snapshot entries", targetKind, len(receipts))
			}
			return common, nil
		}
		switch receipts[len(common)].Kind {
		case KindInitProcess:
			if IsExecutorReceiptJournal(receipts) {
				return executorReceiptProfile(len(receipts) > 11), nil
			}
			return append(common,
				profileExpectation{ProviderLinux, KindInitProcess},
				profileExpectation{ProviderLinux, KindPIDNamespace},
				profileExpectation{ProviderLinux, KindMountNamespace},
				profileExpectation{ProviderLinux, KindRootfsMount},
			), nil
		case KindSnapshot:
			profile := append(common,
				profileExpectation{ProviderFilesystem, KindSnapshot},
				profileExpectation{ProviderFilesystem, KindOverlayMount},
				profileExpectation{ProviderLinux, KindInitProcess},
				profileExpectation{ProviderLinux, KindPIDNamespace},
				profileExpectation{ProviderLinux, KindMountNamespace},
				profileExpectation{ProviderFilesystem, KindBundle},
				profileExpectation{ProviderLinux, KindRootfsMount},
			)
			if len(receipts) > 10 {
				profile = append(profile, profileExpectation{ProviderLinux, KindIOAdmission})
			}
			return profile, nil
		default:
			return nil, fmt.Errorf("%s receipt profile entry %d cannot select a supported rootfs variant", targetKind, len(common))
		}
	default:
		return nil, fmt.Errorf("target kind %q has no host receipt profile", targetKind)
	}
}

// validateOpaque rejects path separators, whitespace/control characters, and unbounded provider identifiers.
func validateOpaque(field, value string, maximum int) error {
	if value == "" || len(value) > maximum || strings.ContainsAny(value, `/\\`) {
		return fmt.Errorf("%s must be a non-empty bounded opaque identifier without path separators", field)
	}
	for _, character := range value {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return fmt.Errorf("%s contains whitespace or control characters", field)
		}
	}
	return nil
}

// validDigest reports whether value is exactly one lowercase SHA-256 hexadecimal digest.
func validDigest(value string) bool {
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
