package v1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	responseGeneration              uint64 = 1
	maximumEventResponseCount              = 500
	maximumEventResourceCount              = 16
	maximumEventDetailsBytes               = 64 << 10
	maximumLogResponseCount                = 100
	maximumLogPayloadBytes                 = 16 << 20
	maximumBuildIdentityFieldBytes         = 4096
	maximumManagedStorageLayouts           = 128
	maximumManagedStorageOptions           = 64
	maximumManagedStorageFieldBytes        = 256
	maximumImageResponseCount              = 100
)

// Validate rejects malformed or internally inconsistent Sandbox projections.
// Clients use it before trusting identity, lifecycle phase, or generation data.
func (s Sandbox) Validate() error {
	if err := (CreateSandboxRequest{SandboxID: s.ID, Spec: s.Spec}).Validate(); err != nil {
		return fmt.Errorf("invalid Sandbox projection: %w", err)
	}
	if !validSandboxPhase(s.Status.Phase) {
		return fmt.Errorf("invalid Sandbox phase %q", s.Status.Phase)
	}
	if s.Status.Generation != responseGeneration || s.Status.ObservedGeneration > s.Status.Generation {
		return errors.New("Sandbox generation must be one and observed generation must not exceed it")
	}
	if s.Status.Phase == "ready" && s.Status.ObservedGeneration != s.Status.Generation {
		return errors.New("Ready Sandbox must have observed its generation")
	}
	if (s.Status.CurrentContainerID == nil) != (s.Status.CurrentAttemptID == nil) {
		return errors.New("Sandbox current Container and Attempt identities must be present together")
	}
	if s.Status.CurrentContainerID != nil {
		if err := ValidateResourceID("current_container_id", *s.Status.CurrentContainerID); err != nil {
			return err
		}
		if err := ValidateResourceID("current_attempt_id", *s.Status.CurrentAttemptID); err != nil {
			return err
		}
	}
	if err := validateResponseNetworkStatus(s.Spec.Network, s.Status.Network, s.Status.Phase); err != nil {
		return err
	}
	if err := validateResponseConditions(s.Status.Conditions); err != nil {
		return err
	}
	return validateLifecycleObservation(s.Status.LastObservation)
}

// Validate rejects incomplete or non-canonical public attachment facts.
func (status NetworkAttachmentStatus) Validate(field string) error {
	if err := validateOpaqueNetworkID(field+".network_id", status.NetworkID); err != nil {
		return err
	}
	if err := validateCanonicalIPv4(field+".address", status.Address, false); err != nil {
		return err
	}
	if err := validateCanonicalIPv4(field+".gateway", status.Gateway, false); err != nil {
		return err
	}
	if err := validateNetworkPortMappings(
		field, field+".control_port_mappings", status.ControlPortMappings,
		field+".preview_port_mappings", status.PreviewPortMappings,
	); err != nil {
		return err
	}
	return validateEgressAllowlist(field+".egress_allowlist", status.EgressAllowlist)
}

// Validate checks the self-contained network projection before Sandbox validation binds it to immutable intent.
func (status NetworkStatus) Validate() error {
	if responseNetworkStatusEmpty(status) {
		return nil
	}
	switch status.Mode {
	case NetworkModeNone, NetworkModeLoopback:
		if len(status.Attachments) != 0 {
			return errors.New("none and loopback network status must not contain attachments")
		}
	case NetworkModeBridge:
		if len(status.Attachments) > 1 {
			return errors.New("bridge network status supports at most one attachment")
		}
	default:
		return fmt.Errorf("network status mode %q is outside the v1 vocabulary", status.Mode)
	}
	for index, attachment := range status.Attachments {
		if err := attachment.Validate(fmt.Sprintf("status.network.attachments[%d]", index)); err != nil {
			return err
		}
		if attachment.Ready && !status.Ready {
			return errors.New("network status must be ready when an attachment is ready")
		}
	}
	if status.Ready && status.Mode == NetworkModeBridge && (len(status.Attachments) != 1 || !status.Attachments[0].Ready) {
		return errors.New("ready bridge network status requires one ready attachment")
	}
	return nil
}

// validateResponseNetworkStatus binds returned network facts to the accepted immutable request.
func validateResponseNetworkStatus(intent NetworkIntent, status NetworkStatus, phase string) error {
	if err := status.Validate(); err != nil {
		return err
	}
	if responseNetworkStatusEmpty(status) {
		if intent.Mode == NetworkModeBridge && phase == "ready" {
			return errors.New("Ready bridge Sandbox requires a network result")
		}
		return nil
	}
	if status.Mode != intent.Mode {
		return errors.New("Sandbox network status mode must match immutable intent")
	}
	if phase == "ready" && !status.Ready {
		return errors.New("Ready Sandbox network result must be ready")
	}
	if intent.Mode != NetworkModeBridge || len(status.Attachments) == 0 {
		return nil
	}
	attachment := status.Attachments[0]
	if attachment.NetworkID != intent.Attachments[0] {
		return errors.New("Sandbox attachment network ID must match immutable intent")
	}
	if intent.RequestedAddress != "" && attachment.Address != intent.RequestedAddress {
		return errors.New("Sandbox attachment address must match requested address")
	}
	if !equalResponsePortMappings(attachment.ControlPortMappings, intent.ControlPortMappings) {
		return errors.New("Sandbox attachment control port mappings must match immutable intent")
	}
	if !equalResponsePortMappings(attachment.PreviewPortMappings, intent.PreviewPortMappings) {
		return errors.New("Sandbox attachment preview port mappings must match immutable intent")
	}
	if !equalResponseEgressEndpoints(attachment.EgressAllowlist, intent.EgressAllowlist) {
		return errors.New("Sandbox attachment egress allowlist must match immutable intent")
	}
	if phase == "ready" && !attachment.Ready {
		return errors.New("Ready bridge Sandbox requires a ready attachment")
	}
	return nil
}

// responseNetworkStatusEmpty reports the backward-compatible absence of a projected network result.
func responseNetworkStatusEmpty(status NetworkStatus) bool {
	return status.Mode == "" && len(status.Attachments) == 0 && !status.Ready
}

// equalResponsePortMappings compares already validated ordered public mappings.
func equalResponsePortMappings(left, right []PortMapping) bool {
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

// equalResponseEgressEndpoints compares the ordered immutable public allowlist.
func equalResponseEgressEndpoints(left, right []EgressEndpoint) bool {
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

// validSandboxPhase reports whether one projection uses the closed v1 Sandbox state vocabulary.
func validSandboxPhase(phase string) bool {
	switch phase {
	case "creating", "ready", "stopping", "stopped":
		return true
	default:
		return false
	}
}

// Validate rejects malformed or internally inconsistent Container Attempt projections.
// Clients use it before accepting returned execution identity or terminal facts.
// Both filesystem forms validate explicit security while retaining legacy nil;
// a requested policy alone is not evidence that the workload executed with it.
// Explicit rootfs views must remain compatible with the projected filesystem and security intent.
func (c Container) Validate() error {
	if (c.Spec.Limits.Storage != nil || c.Spec.Limits.WorkspaceStorage != nil) && c.Spec.Process.Executor == nil {
		return errors.New("Attempt storage requires Executor process")
	}
	if err := c.Spec.Process.Executor.validateImage(c.Spec.ImageDigest, c.Spec.RootFS); err != nil {
		return err
	}
	if err := c.Spec.Workspace.ValidateFor(c.Spec.ImageDigest, c.Spec.RootFS, c.Spec.Process); err != nil {
		return err
	}
	if err := c.Spec.RootfsView.ValidateFor(c.Spec.ImageDigest, c.Spec.RootFS, c.Spec.Process); err != nil {
		return err
	}
	if err := ValidateResourceID("container_id", c.ID); err != nil {
		return err
	}
	if err := ValidateResourceID("sandbox_id", c.SandboxID); err != nil {
		return err
	}
	if err := ValidateResourceID("attempt_id", c.AttemptID); err != nil {
		return err
	}
	if (c.Spec.ImageDigest == "") == (c.Spec.RootFS == "") {
		return errors.New("Container spec must project exactly one image digest or prepared rootfs")
	}
	if c.Spec.ImageDigest != "" {
		if err := ValidateImageDigest("image_digest", c.Spec.ImageDigest); err != nil {
			return err
		}
		if err := c.Spec.Process.validate(true); err != nil {
			return fmt.Errorf("invalid Image Container process projection: %w", err)
		}
	} else if err := validateOpaqueResponseID("rootfs", c.Spec.RootFS); err != nil {
		return err
	} else if err := c.Spec.Process.Validate(); err != nil {
		return fmt.Errorf("invalid prepared-rootfs Container process projection: %w", err)
	}
	if c.Spec.Limits.WallTimeLimitMilliseconds != nil && c.Spec.Process.Security == nil {
		return errors.New("wall time requires explicit restricted process security")
	}
	if err := validateResolvedLimits(c.Spec.Limits); err != nil {
		return err
	}
	if !validContainerPhase(c.Status.Phase) {
		return fmt.Errorf("invalid Container phase %q", c.Status.Phase)
	}
	if c.Status.Generation != responseGeneration || c.Status.ObservedGeneration > c.Status.Generation {
		return errors.New("Container generation must be one and observed generation must not exceed it")
	}
	if c.Status.Phase == "creating" && c.Status.ObservedGeneration != 0 {
		return errors.New("Creating Container must not report an observed generation")
	}
	if (c.Status.Phase == "created" || c.Status.Phase == "running") && c.Status.ObservedGeneration != c.Status.Generation {
		return errors.New("Created or Running Container must have observed its generation")
	}
	if err := validateResponseConditions(c.Status.Conditions); err != nil {
		return err
	}
	if err := validateProcessIdentity(c.Status.ProcessIdentity); err != nil {
		return err
	}
	if c.Status.Phase == "running" && c.Status.ProcessIdentity == nil {
		return errors.New("Running Container requires verified process identity evidence")
	}
	if err := validateStreamReferences(c.Status.Streams); err != nil {
		return err
	}
	if err := validateOutcome(c.Status.Outcome); err != nil {
		return err
	}
	if result := c.Status.Outcome.WallTime; result != nil && (c.Spec.Limits.WallTimeLimitMilliseconds == nil || *c.Spec.Limits.WallTimeLimitMilliseconds != result.LimitMilliseconds) {
		return errors.New("wall-time result differs from immutable Attempt limit")
	}
	if c.Status.Phase != "stopped" && c.Status.Outcome.Presence != "pending" {
		return errors.New("non-terminal Container requires a pending outcome")
	}
	if c.Status.Phase == "stopped" && c.Status.Outcome.Presence == "pending" {
		return errors.New("Stopped Container requires an explicit terminal outcome")
	}
	if c.Status.Outcome.Presence == "unknown" && !hasResponseCondition(c.Status.Conditions, "OutcomeUnknown") {
		return errors.New("unknown Container outcome requires an OutcomeUnknown condition")
	}
	return validateLifecycleObservation(c.Status.LastObservation)
}

// validContainerPhase reports whether one projection uses the closed v1 Attempt state vocabulary.
func validContainerPhase(phase string) bool {
	switch phase {
	case "creating", "created", "running", "stopped":
		return true
	default:
		return false
	}
}

// Validate rejects a malformed content descriptor before clients trust an Image completeness projection.
func (descriptor ImageDescriptor) Validate(field string) error {
	if strings.TrimSpace(descriptor.MediaType) == "" || strings.TrimSpace(descriptor.MediaType) != descriptor.MediaType ||
		strings.ContainsRune(descriptor.MediaType, '\x00') || len(descriptor.MediaType) > 256 {
		return fmt.Errorf("%s media type must be non-empty, bounded, and contain no NUL", field)
	}
	if err := ValidateImageDigest(field+".digest", descriptor.Digest); err != nil {
		return err
	}
	if descriptor.Size < 0 {
		return fmt.Errorf("%s size must not be negative", field)
	}
	return nil
}

// Validate rejects incomplete, unordered, or non-canonical available Image projections.
func (image Image) Validate() error {
	if err := ValidateImageDigest("image.digest", image.Digest); err != nil {
		return err
	}
	if err := image.Manifest.Validate("image.manifest"); err != nil {
		return err
	}
	if image.Manifest.Digest != image.Digest {
		return errors.New("Image digest must equal its manifest descriptor digest")
	}
	if err := image.Config.Validate("image.config"); err != nil {
		return err
	}
	if len(image.Layers) == 0 || len(image.Layers) != len(image.DiffIDs) {
		return errors.New("Image must contain one diff ID for every ordered layer")
	}
	for index, layer := range image.Layers {
		if err := layer.Validate(fmt.Sprintf("image.layers[%d]", index)); err != nil {
			return err
		}
		if err := ValidateImageDigest(fmt.Sprintf("image.diff_ids[%d]", index), image.DiffIDs[index]); err != nil {
			return err
		}
	}
	if err := ValidateImageDigest("image.chain_id", image.ChainID); err != nil {
		return err
	}
	if expected := deriveResponseChainID(image.DiffIDs); image.ChainID != expected {
		return errors.New("Image chain ID must equal the value derived from its ordered diff IDs")
	}
	previousReference := ""
	for index, reference := range image.References {
		if err := ValidateImageReference(fmt.Sprintf("image.references[%d]", index), reference); err != nil {
			return err
		}
		if index > 0 && reference <= previousReference {
			return errors.New("Image references must be strictly sorted and unique")
		}
		previousReference = reference
	}
	if image.OS != "linux" || strings.TrimSpace(image.Architecture) == "" ||
		strings.TrimSpace(image.Architecture) != image.Architecture || strings.ContainsRune(image.Architecture, '\x00') || len(image.Architecture) > 64 {
		return errors.New("Image platform must contain linux and a bounded architecture")
	}
	if image.Availability != "available" || image.CreatedAt.IsZero() {
		return errors.New("Image must be atomically published as available with a creation time")
	}
	return nil
}

// Validate rejects impossible Image storage accounting while allowing a
// filesystem to report zero allocated or apparent bytes for sparse entries.
func (inventory ImageInventory) Validate() error {
	if inventory.ContentLogicalBytes == 0 || inventory.ContentUniqueBytes == 0 {
		return errors.New("Image inventory content byte counts must be non-zero")
	}
	if inventory.ContentUniqueBytes > inventory.ContentLogicalBytes {
		return errors.New("Image inventory unique content bytes must not exceed logical bytes")
	}
	if inventory.UnpackedInodes == 0 {
		return errors.New("Image inventory must include at least the unpacked root inode")
	}
	return nil
}

// Validate rejects filesystem accounting that does not use the one versioned, writable-upper measurement contract.
func (usage ContainerFilesystemUsage) Validate() error {
	if usage.Method != FilesystemUsageMethodUniqueInodeLstatV1 {
		return fmt.Errorf("filesystem usage method must be %q", FilesystemUsageMethodUniqueInodeLstatV1)
	}
	if usage.Scope != FilesystemUsageScopeOverlayWritableUpper {
		return fmt.Errorf("filesystem usage scope must be %q", FilesystemUsageScopeOverlayWritableUpper)
	}
	if usage.Inodes == 0 {
		return errors.New("filesystem usage must include at least the writable upper root inode")
	}
	if usage.AllocatedBytes%512 != 0 {
		return errors.New("filesystem allocated bytes must use the stat blocks 512-byte unit")
	}
	return nil
}

// Validate rejects unverified, non-OverlayFS, empty, or path-bearing mount profiles.
func (profile ContainerFilesystemMountProfile) Validate() error {
	if profile.Filesystem != FilesystemMountProfileOverlay {
		return fmt.Errorf("filesystem mount profile filesystem must be %q", FilesystemMountProfileOverlay)
	}
	if !profile.ReadbackVerified {
		return errors.New("filesystem mount profile must carry verified mountinfo readback")
	}
	if profile.LowerdirCount == 0 || profile.LowerdirCount > FilesystemMountProfileMaximumLowerdirs {
		return fmt.Errorf("filesystem mount profile must contain between 1 and %d lower directories", FilesystemMountProfileMaximumLowerdirs)
	}
	expected := [...]string{"lowerdir", "upperdir", "workdir"}
	if len(profile.OptionNames) != len(expected) {
		return errors.New("filesystem mount profile option names must contain exactly lowerdir, upperdir, and workdir")
	}
	for index, option := range expected {
		if profile.OptionNames[index] != option {
			return errors.New("filesystem mount profile option names must be sorted, unique, and contain exactly lowerdir, upperdir, and workdir")
		}
	}
	return nil
}

// Validate rejects missing or path-like identities before a filesystem usage query reaches the daemon.
func (request GetContainerFilesystemUsageRequest) Validate() error {
	if err := ValidateResourceID("container_id", request.ContainerID); err != nil {
		return err
	}
	return ValidateResourceID("attempt_id", request.AttemptID)
}

// deriveResponseChainID folds validated diff IDs in order using the OCI chain
// identity rule; callers reject empty layer lists before invoking it.
func deriveResponseChainID(diffIDs []string) string {
	if len(diffIDs) == 0 {
		return ""
	}
	chainID := diffIDs[0]
	for _, diffID := range diffIDs[1:] {
		digest := sha256.Sum256([]byte(chainID + " " + diffID))
		chainID = "sha256:" + hex.EncodeToString(digest[:])
	}
	return chainID
}

// validateOpaqueResponseID rejects host paths and unbounded provider identifiers leaked into a public projection.
func validateOpaqueResponseID(field, value string) error {
	if value == "" || len(value) > 256 || strings.ContainsAny(value, `/\`) {
		return fmt.Errorf("%s must be a non-empty bounded opaque identifier", field)
	}
	for _, character := range value {
		if unicode.IsSpace(character) || unicode.IsControl(character) {
			return fmt.Errorf("%s must contain no whitespace or control characters", field)
		}
	}
	return nil
}

// validateResolvedLimits rejects ambiguous unlimited/value combinations and unenforceable numeric limits.
func validateResolvedLimits(limits ResolvedResourceLimits) error {
	if limits.WorkspaceStorage != nil {
		if err := limits.WorkspaceStorage.Validate(); err != nil {
			return err
		}
	}
	if limits.Storage != nil {
		if err := limits.Storage.Validate(); err != nil {
			return err
		}
	}
	if limits.IO != nil {
		if err := limits.IO.Validate(); err != nil {
			return err
		}
	}
	if err := validateWallTimeLimit(limits.WallTimeLimitMilliseconds); err != nil {
		return err
	}
	if err := validateOutputSpoolLimit(limits.OutputSpoolLimitBytes); err != nil {
		return err
	}
	if limits.CPUUnlimited {
		if limits.CPULimitMilli != nil {
			return errors.New("unlimited CPU must not also include a numeric limit")
		}
	} else if limits.CPULimitMilli == nil || *limits.CPULimitMilli < 10 {
		return errors.New("finite CPU limit must be at least 10 milli-CPU")
	}
	if limits.MemoryUnlimited {
		if limits.MemoryLimitBytes != nil {
			return errors.New("unlimited memory must not also include a numeric limit")
		}
	} else if limits.MemoryLimitBytes == nil || *limits.MemoryLimitBytes <= 0 {
		return errors.New("finite memory limit must be greater than zero")
	}
	if limits.PidsLimit <= 0 {
		return errors.New("pids limit must be greater than zero")
	}
	return nil
}

// validateResponseConditions enforces complete, unique condition identities without trusting free-form messages.
func validateResponseConditions(conditions []Condition) error {
	seen := make(map[string]struct{}, len(conditions))
	for index, condition := range conditions {
		if strings.TrimSpace(condition.Type) == "" || strings.TrimSpace(condition.Reason) == "" {
			return fmt.Errorf("conditions[%d] requires non-empty type and reason", index)
		}
		if strings.ContainsRune(condition.Type, '\x00') || strings.ContainsRune(condition.Reason, '\x00') || strings.ContainsRune(condition.Message, '\x00') {
			return fmt.Errorf("conditions[%d] contains NUL", index)
		}
		if _, exists := seen[condition.Type]; exists {
			return fmt.Errorf("conditions[%d] duplicates condition type %q", index, condition.Type)
		}
		seen[condition.Type] = struct{}{}
	}
	return nil
}

// hasResponseCondition reports whether a validated response contains one named condition type.
func hasResponseCondition(conditions []Condition, conditionType string) bool {
	for _, condition := range conditions {
		if condition.Type == conditionType {
			return true
		}
	}
	return false
}

// validateLifecycleObservation accepts the empty initial state or requires one complete bounded event reference.
func validateLifecycleObservation(observation LifecycleObservation) error {
	if observation.OperationID == "" && observation.EventSequence == 0 && observation.Reason == "" {
		return nil
	}
	if err := ValidateOperationID(observation.OperationID); err != nil {
		return err
	}
	if observation.EventSequence == 0 || !validOperationReason(observation.Reason) {
		return errors.New("lifecycle observation requires a sequence and bounded reason")
	}
	return nil
}

// validateProcessIdentity accepts an absent identity or requires complete, bounded strong evidence.
func validateProcessIdentity(identity *ProcessIdentity) error {
	if identity == nil {
		return nil
	}
	if !identity.Verified {
		return errors.New("process identity must be verified")
	}
	if err := validateOpaqueProjectionText("process identity handle", identity.Handle); err != nil {
		return err
	}
	return validateOpaqueProjectionText("process identity evidence", identity.Evidence)
}

// validateOpaqueProjectionText requires bounded non-whitespace evidence while permitting public colon prefixes.
func validateOpaqueProjectionText(field, value string) error {
	if value == "" || len(value) > 256 || strings.TrimSpace(value) != value {
		return fmt.Errorf("%s must be non-empty and no longer than 256 bytes", field)
	}
	for _, character := range value {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return fmt.Errorf("%s must contain no whitespace or control characters", field)
		}
	}
	return nil
}

// validateStreamReferences rejects unbounded or unsafe public stream tokens while allowing absent stdin.
func validateStreamReferences(streams StreamReferences) error {
	for _, stream := range []struct {
		name  string
		value string
	}{
		{name: "stdin", value: streams.Stdin},
		{name: "stdout", value: streams.Stdout},
		{name: "stderr", value: streams.Stderr},
	} {
		if stream.value == "" {
			continue
		}
		if err := validateOpaqueProjectionText("stream "+stream.name, stream.value); err != nil {
			return err
		}
	}
	return nil
}

// validateOutcome enforces explicit presence, independent final wall-time facts, mutually exclusive exit facts, and monotonic duration evidence.
func validateOutcome(outcome Outcome) error {
	if outcome.WallTime != nil {
		if outcome.Presence == "pending" {
			return errors.New("pending outcome cannot contain wall-time result")
		}
		if err := outcome.WallTime.Validate(); err != nil {
			return err
		}
	}
	if outcome.OOM != "unknown" && outcome.OOM != "false" && outcome.OOM != "true" {
		return fmt.Errorf("invalid OOM evidence %q", outcome.OOM)
	}
	if outcome.RunningDurationNanoseconds != nil && *outcome.RunningDurationNanoseconds < 0 {
		return errors.New("running duration must not be negative")
	}
	switch outcome.Presence {
	case "pending":
		if outcome.ExitCode != nil || outcome.Signal != "" || outcome.FinishedAt != nil || outcome.RunningDurationNanoseconds != nil || outcome.OOM != "unknown" {
			return errors.New("pending outcome must not contain terminal facts")
		}
	case "not_applicable":
		if outcome.ExitCode != nil || outcome.Signal != "" || outcome.StartedAt != nil || outcome.FinishedAt != nil || outcome.RunningDurationNanoseconds != nil || outcome.OOM != "unknown" {
			return errors.New("not-applicable outcome must not contain process facts")
		}
	case "captured":
		if (outcome.ExitCode == nil) == (outcome.Signal == "") {
			return errors.New("captured outcome requires exactly one exit code or signal")
		}
		if outcome.ExitCode != nil && *outcome.ExitCode < 0 {
			return errors.New("captured exit code must not be negative")
		}
		if outcome.Signal != "" && (strings.TrimSpace(outcome.Signal) != outcome.Signal || strings.ContainsRune(outcome.Signal, '\x00')) {
			return errors.New("captured signal must be a non-empty safe name")
		}
		if outcome.StartedAt == nil || outcome.FinishedAt == nil || outcome.RunningDurationNanoseconds == nil {
			return errors.New("captured outcome requires start, finish, and duration evidence")
		}
	case "unknown":
		if outcome.ExitCode != nil || outcome.Signal != "" || outcome.RunningDurationNanoseconds != nil {
			return errors.New("unknown outcome must not invent exit or duration facts")
		}
	default:
		return fmt.Errorf("invalid outcome presence %q", outcome.Presence)
	}
	return nil
}

// Validate rejects operations outside the closed v1 type, target, state, stage, result, and reason vocabularies.
func (o Operation) Validate() error {
	if err := ValidateOperationID(o.ID); err != nil {
		return err
	}
	if !validOperationType(o.Type) {
		return fmt.Errorf("invalid operation type %q", o.Type)
	}
	if err := o.Target.Validate(); err != nil {
		return err
	}
	if !validOperationTypeTarget(o.Type, o.Target.Kind) {
		return fmt.Errorf("operation type %q cannot target %q", o.Type, o.Target.Kind)
	}
	if o.Fingerprint.Version != 1 || len(o.Fingerprint.SHA256) != 64 {
		return errors.New("operation fingerprint must use v1 and a 64-character SHA-256 digest")
	}
	for _, character := range o.Fingerprint.SHA256 {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return errors.New("operation fingerprint must use lowercase hexadecimal")
		}
	}
	if !validOperationState(o.State) || !validOperationStage(o.Stage) || !validOperationResult(o.Result) || !validOperationReason(o.Reason) {
		return errors.New("operation contains an invalid state, stage, result, or reason")
	}
	active := o.State == "pending" || o.State == "running"
	terminal := o.State == "succeeded" || o.State == "failed"
	if active && o.Result != "pending" {
		return errors.New("active operation must have a pending result")
	}
	if o.State == "succeeded" && o.Result != "succeeded" && o.Result != "noop" {
		return errors.New("succeeded operation must have a succeeded or noop result")
	}
	if o.State == "failed" && o.Result != "failed" {
		return errors.New("failed operation must have a failed result")
	}
	if (o.Result == "failed") == (o.Reason == "none") {
		return errors.New("operation result and reason are inconsistent")
	}
	if o.State == "pending" && o.Stage != "validate" {
		return errors.New("pending operation must remain at validate")
	}
	if o.State == "running" && (o.Stage == "validate" || o.Stage == "complete") {
		return errors.New("running operation must use a resumable stage")
	}
	if terminal && o.Stage != "complete" {
		return errors.New("terminal operation must use complete stage")
	}
	if len(o.Response) > 0 && !json.Valid(o.Response) {
		return errors.New("operation response must contain valid JSON")
	}
	return nil
}

// Validate rejects unsupported resource kinds or malformed public identities.
func (r ResourceRef) Validate() error {
	if r.Kind == "image" {
		return ValidateImageDigest("image_id", r.ID)
	}
	if r.Kind == "image_reference" {
		return ValidateImageReference("image_reference_id", r.ID)
	}
	if r.Kind != "sandbox" && r.Kind != "container" && r.Kind != "attempt" && r.Kind != "workspace" {
		return fmt.Errorf("invalid resource kind %q", r.Kind)
	}
	return ValidateResourceID(r.Kind+"_id", r.ID)
}

// validOperationType reports whether a lifecycle verb belongs to the closed v1 operation vocabulary.
func validOperationType(operationType string) bool {
	switch operationType {
	case "import", "create", "start", "state", "kill", "stop", "delete":
		return true
	default:
		return false
	}
}

// validOperationTypeTarget reports whether a v1 lifecycle verb can address the selected resource kind.
func validOperationTypeTarget(operationType, targetKind string) bool {
	switch operationType {
	case "import":
		return targetKind == "image"
	case "create":
		return targetKind == "sandbox" || targetKind == "container" || targetKind == "workspace"
	case "start":
		return targetKind == "container"
	case "state":
		return targetKind == "sandbox" || targetKind == "container" || targetKind == "attempt"
	case "kill":
		return targetKind == "container" || targetKind == "attempt"
	case "stop":
		return targetKind == "sandbox" || targetKind == "container"
	case "delete":
		return targetKind == "image" || targetKind == "image_reference" || targetKind == "sandbox" || targetKind == "container" || targetKind == "workspace"
	default:
		return false
	}
}

// validOperationState reports whether one durable state belongs to the closed v1 vocabulary.
func validOperationState(state string) bool {
	return state == "pending" || state == "running" || state == "succeeded" || state == "failed"
}

// validOperationStage reports whether one checkpoint belongs to the closed v1 lifecycle vocabulary.
func validOperationStage(stage string) bool {
	switch stage {
	case "validate", "persist_intent", "check_preconditions", "host_preflight", "image_import",
		"digest_verification", "layer_unpack", "prepare_cgroup",
		"prepare_start_gate", "prepare_streams", "executor_newborn", "executor_namespaces", "executor_namespace_pin",
		"create_process", "prepare_namespaces", "join_namespaces",
		"reserve_ip", "create_link", "attach_bridge", "configure_network", "configure_firewall", "verify_network",
		"snapshot_prepare", "overlay_mount", "bundle_prepare", "prepare_rootfs",
		"attach_cgroup", "admit_io", "release_start_gate", "signal_process", "observe_process",
		"teardown", "transition", "persist_state", "rollback", "persist_result", "complete":
		return true
	default:
		return false
	}
}

// validOperationResult reports whether one operation result belongs to the closed v1 vocabulary.
func validOperationResult(result string) bool {
	return result == "pending" || result == "succeeded" || result == "failed" || result == "noop"
}

// validOperationReason reports whether one low-cardinality reason belongs to the closed v1 vocabulary.
func validOperationReason(reason string) bool {
	switch reason {
	case "none", "invalid_request", "conflict", "not_found", "precondition", "internal", "cleanup":
		return true
	default:
		return false
	}
}

// Validate rejects unbounded or contradictory daemon binary identity metadata.
func (identity DaemonBuildIdentity) Validate() error {
	if identity.Source != DaemonBuildIdentitySource {
		return fmt.Errorf("daemon build identity source must be %q", DaemonBuildIdentitySource)
	}
	fields := []struct {
		name  string
		value string
	}{
		{"unavailable_reason", identity.UnavailableReason},
		{"go_version", identity.GoVersion},
		{"main_path", identity.MainPath},
		{"main_version", identity.MainVersion},
		{"main_sum", identity.MainSum},
		{"vcs", identity.VCS},
		{"vcs_revision", identity.VCSRevision},
		{"vcs_time", identity.VCSTime},
	}
	for _, field := range fields {
		if err := validateBuildIdentityField(field.name, field.value); err != nil {
			return err
		}
	}
	if identity.VCSTime != "" {
		if _, err := time.Parse(time.RFC3339, identity.VCSTime); err != nil {
			return errors.New("daemon build identity vcs_time must use RFC3339")
		}
	}
	if identity.Unavailable {
		if !validDaemonBuildUnavailableReason(identity.UnavailableReason) {
			return errors.New("daemon build identity unavailable_reason is outside the v1 vocabulary")
		}
		return nil
	}
	if identity.UnavailableReason != "" {
		return errors.New("available daemon build identity must omit unavailable_reason")
	}
	if !UsableVCSRevision(identity.VCSRevision) {
		return errors.New("available daemon build identity must include a usable VCS revision")
	}
	if identity.VCSModified == nil {
		return errors.New("available daemon build identity must include vcs_modified")
	}
	return nil
}

// validateBuildIdentityField keeps externally visible build metadata bounded and single-line.
func validateBuildIdentityField(name, value string) error {
	if len(value) > maximumBuildIdentityFieldBytes {
		return fmt.Errorf("daemon build identity %s must not exceed %d bytes", name, maximumBuildIdentityFieldBytes)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("daemon build identity %s must be valid UTF-8", name)
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return fmt.Errorf("daemon build identity %s must not contain control characters", name)
		}
	}
	return nil
}

// validDaemonBuildUnavailableReason reports whether one unavailable identity uses a bounded v1 reason.
func validDaemonBuildUnavailableReason(reason string) bool {
	switch reason {
	case DaemonBuildUnavailableNotConfigured, DaemonBuildUnavailableBuildInfo, DaemonBuildUnavailableRevision, DaemonBuildUnavailableModified:
		return true
	default:
		return false
	}
}

// Validate rejects ambiguous or path-bearing device evidence before it can qualify an experiment.
func (identity ManagedStorageDeviceIdentity) Validate(field string) error {
	if err := validateManagedStorageText(field+".model", identity.Model, maximumManagedStorageFieldBytes, true); err != nil {
		return err
	}
	switch identity.ModelSource {
	case ManagedStorageModelSourceSysfs, ManagedStorageModelSourceDeviceMapper, ManagedStorageModelSourceModalias:
		if strings.EqualFold(identity.Model, "unknown") || identity.Model == ManagedStorageModelNotApplicable {
			return fmt.Errorf("%s.model must contain observed device evidence", field)
		}
	case ManagedStorageModelSourceNotApplicable:
		if identity.Model != ManagedStorageModelNotApplicable {
			return fmt.Errorf("%s.model must be %q for a non-block filesystem", field, ManagedStorageModelNotApplicable)
		}
		if identity.Major != 0 {
			return fmt.Errorf("%s.major must be zero when a block-device model is not applicable", field)
		}
	default:
		return fmt.Errorf("%s.model_source is outside the v1 vocabulary", field)
	}
	return nil
}

// Validate rejects incomplete, non-canonical, or path-bearing filesystem evidence.
func (identity ManagedStorageLocationIdentity) Validate(field string) error {
	if err := validateManagedStorageToken(field+".filesystem", identity.Filesystem); err != nil {
		return err
	}
	if len(identity.MountOptions) == 0 || len(identity.MountOptions) > maximumManagedStorageOptions {
		return fmt.Errorf("%s.mount_options must contain 1..%d entries", field, maximumManagedStorageOptions)
	}
	readModeCount := 0
	previous := ""
	for index, option := range identity.MountOptions {
		if err := validateManagedStorageToken(fmt.Sprintf("%s.mount_options[%d]", field, index), option); err != nil {
			return err
		}
		if index > 0 && option <= previous {
			return fmt.Errorf("%s.mount_options must be sorted and unique", field)
		}
		if option == "ro" || option == "rw" {
			readModeCount++
		}
		previous = option
	}
	if readModeCount != 1 {
		return fmt.Errorf("%s.mount_options must contain exactly one of ro or rw", field)
	}
	if err := ValidateImageDigest(field+".super_options_sha256", identity.SuperOptionsSHA256); err != nil {
		return err
	}
	return identity.Device.Validate(field + ".device")
}

// Validate rejects unavailable contradictions, unsorted layout identities, and incomplete location evidence.
func (identity ManagedStorageIdentity) Validate() error {
	if identity.Source != ManagedStorageIdentitySource {
		return fmt.Errorf("managed storage identity source must be %q", ManagedStorageIdentitySource)
	}
	if identity.Unavailable {
		if identity.UnavailableReason != ManagedStorageUnavailableNotConfigured && identity.UnavailableReason != ManagedStorageUnavailableInspection {
			return errors.New("managed storage identity unavailable_reason is outside the v1 vocabulary")
		}
		if identity.ImageRoot != nil || len(identity.OCILayouts) != 0 {
			return errors.New("unavailable managed storage identity must omit location evidence")
		}
		return nil
	}
	if identity.UnavailableReason != "" {
		return errors.New("available managed storage identity must omit unavailable_reason")
	}
	if identity.ImageRoot == nil {
		return errors.New("available managed storage identity must include image_root")
	}
	if err := identity.ImageRoot.Validate("managed_storage.image_root"); err != nil {
		return err
	}
	if len(identity.OCILayouts) > maximumManagedStorageLayouts {
		return fmt.Errorf("managed_storage.oci_layouts must not exceed %d entries", maximumManagedStorageLayouts)
	}
	previous := ""
	for index, layout := range identity.OCILayouts {
		if err := ValidateResourceID(fmt.Sprintf("managed_storage.oci_layouts[%d].layout_id", index), layout.LayoutID); err != nil {
			return err
		}
		if index > 0 && layout.LayoutID <= previous {
			return errors.New("managed_storage.oci_layouts must be sorted by unique layout_id")
		}
		if err := layout.Storage.Validate(fmt.Sprintf("managed_storage.oci_layouts[%d].storage", index)); err != nil {
			return err
		}
		previous = layout.LayoutID
	}
	return nil
}

// Clone returns an alias-free copy of the original v1 daemon-build response.
func (response InfoResponse) Clone() InfoResponse {
	cloned := response
	if response.DaemonBuild.VCSModified != nil {
		modified := *response.DaemonBuild.VCSModified
		cloned.DaemonBuild.VCSModified = &modified
	}
	return cloned
}

// Clone returns an alias-free storage snapshot suitable for crossing daemon, client, and evaluator ownership boundaries.
func (response StorageInfoResponse) Clone() StorageInfoResponse {
	cloned := response
	if response.ManagedStorage.ImageRoot != nil {
		imageRoot := *response.ManagedStorage.ImageRoot
		imageRoot.MountOptions = append([]string(nil), response.ManagedStorage.ImageRoot.MountOptions...)
		cloned.ManagedStorage.ImageRoot = &imageRoot
	}
	if response.ManagedStorage.OCILayouts != nil {
		cloned.ManagedStorage.OCILayouts = make([]OCIManagedStorageIdentity, len(response.ManagedStorage.OCILayouts))
		for index, layout := range response.ManagedStorage.OCILayouts {
			cloned.ManagedStorage.OCILayouts[index] = layout
			cloned.ManagedStorage.OCILayouts[index].Storage.MountOptions = append([]string(nil), layout.Storage.MountOptions...)
		}
	}
	return cloned
}

// validateManagedStorageToken accepts only path-free kernel vocabulary suitable for deterministic sorting.
func validateManagedStorageToken(field, value string) error {
	if value == "" || len(value) > maximumManagedStorageFieldBytes || !utf8.ValidString(value) {
		return fmt.Errorf("%s must be non-empty valid UTF-8 no longer than %d bytes", field, maximumManagedStorageFieldBytes)
	}
	for _, character := range value {
		if character > unicode.MaxASCII || !(unicode.IsLetter(character) || unicode.IsDigit(character) || strings.ContainsRune("_.-", character)) {
			return fmt.Errorf("%s must be a path-free ASCII token", field)
		}
	}
	return nil
}

// validateManagedStorageText accepts printable model text while rejecting host-path separators and placeholders.
func validateManagedStorageText(field, value string, maximum int, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s must not be empty", field)
		}
		return nil
	}
	if len(value) > maximum || !utf8.ValidString(value) || strings.TrimSpace(value) != value || strings.ContainsAny(value, `/\\`) {
		return fmt.Errorf("%s must be bounded, path-free, and valid UTF-8", field)
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return fmt.Errorf("%s must not contain control characters", field)
		}
	}
	return nil
}

// UsableVCSRevision reports whether a VCS revision is present and not an explicit unknown placeholder.
func UsableVCSRevision(revision string) bool {
	trimmed := strings.TrimSpace(revision)
	return trimmed != "" && trimmed == revision && !strings.EqualFold(trimmed, "unknown")
}

// Validate rejects malformed daemon information before callers trust its build identity.
func (response InfoResponse) Validate() error {
	return response.DaemonBuild.Validate()
}

// Validate rejects malformed or path-bearing managed-storage provenance before callers trust it.
func (response StorageInfoResponse) Validate() error {
	return response.ManagedStorage.Validate()
}

// Validate rejects incomplete Sandbox responses and requires an attached mutation to target the returned Sandbox.
func (r SandboxResponse) Validate() error {
	if err := r.Sandbox.Validate(); err != nil {
		return err
	}
	if r.Operation == nil {
		return nil
	}
	if err := r.Operation.Validate(); err != nil {
		return err
	}
	if r.Operation.Target.Kind != "sandbox" || r.Operation.Target.ID != r.Sandbox.ID {
		return errors.New("Sandbox response operation targets a different resource")
	}
	if r.Sandbox.Status.LastObservation.OperationID != r.Operation.ID {
		return errors.New("Sandbox response operation does not match its latest observation")
	}
	return nil
}

// Validate rejects incomplete, duplicate, or non-deterministically ordered Sandbox list responses.
func (r SandboxListResponse) Validate() error {
	previous := ""
	for index, sandbox := range r.Sandboxes {
		if err := sandbox.Validate(); err != nil {
			return fmt.Errorf("sandboxes[%d]: %w", index, err)
		}
		if index > 0 && sandbox.ID <= previous {
			return errors.New("Sandbox list must be strictly ordered by ID")
		}
		previous = sandbox.ID
	}
	return nil
}

// Validate rejects incomplete Container responses and requires an attached mutation to target the returned Container.
func (r ContainerResponse) Validate() error {
	if err := r.Container.Validate(); err != nil {
		return err
	}
	if r.Operation == nil {
		return nil
	}
	if err := r.Operation.Validate(); err != nil {
		return err
	}
	if r.Operation.Target.Kind != "container" || r.Operation.Target.ID != r.Container.ID {
		return errors.New("Container response operation targets a different resource")
	}
	if r.Container.Status.LastObservation.OperationID != r.Operation.ID {
		return errors.New("Container response operation does not match its latest observation")
	}
	return nil
}

// Validate rejects incomplete, duplicate, or non-deterministically ordered Container list responses.
func (r ContainerListResponse) Validate() error {
	previous := ""
	for index, container := range r.Containers {
		if err := container.Validate(); err != nil {
			return fmt.Errorf("containers[%d]: %w", index, err)
		}
		if index > 0 && container.ID <= previous {
			return errors.New("Container list must be strictly ordered by ID")
		}
		previous = container.ID
	}
	return nil
}

// Validate rejects identity aliases, unsupported phases, unverified mounts, and non-canonical writable usage evidence.
func (response ContainerFilesystemUsageResponse) Validate() error {
	if err := ValidateResourceID("container_id", response.ContainerID); err != nil {
		return err
	}
	if err := ValidateResourceID("attempt_id", response.AttemptID); err != nil {
		return err
	}
	if err := ValidateImageDigest("image_digest", response.ImageDigest); err != nil {
		return err
	}
	if err := ValidateImageDigest("filesystem_instance_id", response.FilesystemInstanceID); err != nil {
		return err
	}
	if response.ContainerPhase != "created" && response.ContainerPhase != "stopped" {
		return errors.New("filesystem usage Container phase must be created or stopped")
	}
	if err := response.Usage.Validate(); err != nil {
		return err
	}
	return response.MountProfile.Validate()
}

// Validate rejects an incomplete Image response or a mutation operation targeting another digest.
func (response ImageResponse) Validate() error {
	if err := response.Image.Validate(); err != nil {
		return err
	}
	if response.Inventory != nil {
		if err := response.Inventory.Validate(); err != nil {
			return err
		}
	}
	if response.Operation == nil {
		return nil
	}
	if err := response.Operation.Validate(); err != nil {
		return err
	}
	if response.Operation.Target.Kind != "image" || response.Operation.Target.ID != response.Image.Digest {
		return errors.New("Image response operation targets a different digest")
	}
	return nil
}

// Validate rejects oversized, unordered, or non-resumable Image list pages.
func (response ImageListResponse) Validate() error {
	if len(response.Images) > maximumImageResponseCount {
		return fmt.Errorf("Image page must not exceed %d entries", maximumImageResponseCount)
	}
	previous := ""
	for index, image := range response.Images {
		if err := image.Validate(); err != nil {
			return fmt.Errorf("images[%d]: %w", index, err)
		}
		if index > 0 && image.Digest <= previous {
			return errors.New("Image list must be strictly ordered by digest")
		}
		previous = image.Digest
	}
	if len(response.Images) > 0 && response.NextAfterDigest != previous {
		return errors.New("Image continuation key must identify the last returned digest")
	}
	if len(response.Images) == 0 && response.NextAfterDigest != "" {
		return errors.New("empty Image page must omit its continuation key")
	}
	if response.HasMore && len(response.Images) == 0 {
		return errors.New("Image page cannot advertise more results without an Image")
	}
	return nil
}

// Validate rejects an absent or malformed operation lookup or mutation result.
func (r OperationResponse) Validate() error {
	return r.Operation.Validate()
}

// Validate rejects malformed, unbounded, or internally inconsistent public event facts.
func (e Event) Validate() error {
	if e.Sequence == 0 {
		return errors.New("event sequence must be greater than zero")
	}
	if err := ValidateOperationID(e.OperationID); err != nil {
		return err
	}
	if !validOperationType(e.Type) {
		return fmt.Errorf("invalid event operation type %q", e.Type)
	}
	if err := e.Target.Validate(); err != nil {
		return err
	}
	if !validOperationTypeTarget(e.Type, e.Target.Kind) {
		return fmt.Errorf("event operation type %q cannot target %q", e.Type, e.Target.Kind)
	}
	if len(e.Resources) == 0 || len(e.Resources) > maximumEventResourceCount {
		return fmt.Errorf("event resources must contain from 1 through %d identities", maximumEventResourceCount)
	}
	foundTarget := false
	seen := make(map[ResourceRef]struct{}, len(e.Resources))
	for index, resource := range e.Resources {
		if err := resource.Validate(); err != nil {
			return fmt.Errorf("event resources[%d]: %w", index, err)
		}
		if _, duplicate := seen[resource]; duplicate {
			return fmt.Errorf("event resources[%d] duplicates %s/%s", index, resource.Kind, resource.ID)
		}
		seen[resource] = struct{}{}
		foundTarget = foundTarget || resource == e.Target
	}
	if !foundTarget {
		return errors.New("event resources must include the primary target")
	}
	if !validOperationStage(e.Stage) || !validOperationResult(e.Result) || !validOperationReason(e.Reason) {
		return errors.New("event contains an invalid stage, result, or reason")
	}
	if (e.Result == "failed") == (e.Reason == "none") {
		return errors.New("event result and reason are inconsistent")
	}
	if e.OccurredAt.IsZero() {
		return errors.New("event occurrence time must not be zero")
	}
	if e.DurationNanoseconds != nil && *e.DurationNanoseconds < 0 {
		return errors.New("event duration must not be negative")
	}
	if e.ObservedGeneration > e.Generation {
		return errors.New("event observed generation must not exceed generation")
	}
	if len(e.Details) > maximumEventDetailsBytes {
		return fmt.Errorf("event details must not exceed %d bytes", maximumEventDetailsBytes)
	}
	if len(e.Details) > 0 && !json.Valid(e.Details) {
		return errors.New("event details must contain valid JSON")
	}
	return nil
}

// Validate rejects oversized, unordered, or non-resumable event pages.
func (r EventListResponse) Validate() error {
	if len(r.Events) > maximumEventResponseCount {
		return fmt.Errorf("event page must not exceed %d entries", maximumEventResponseCount)
	}
	var previous uint64
	for index, event := range r.Events {
		if err := event.Validate(); err != nil {
			return fmt.Errorf("events[%d]: %w", index, err)
		}
		if index > 0 && event.Sequence != previous+1 {
			return errors.New("event page must be contiguous by sequence")
		}
		previous = event.Sequence
	}
	if len(r.Events) > 0 {
		if r.NextResumeToken != NewResumeToken(previous) {
			return errors.New("event resume token does not identify the last event")
		}
	} else if _, err := ParseResumeToken(r.NextResumeToken); err != nil {
		return fmt.Errorf("invalid empty-page event resume token: %w", err)
	}
	if r.HasMore && len(r.Events) == 0 {
		return errors.New("event page cannot advertise more results without an event")
	}
	return nil
}

// Validate rejects malformed public workload-log data before a client trusts its ordering evidence.
func (f LogFrame) Validate() error {
	if err := ValidateResourceID("container_id", f.ContainerID); err != nil {
		return err
	}
	if err := ValidateResourceID("attempt_id", f.AttemptID); err != nil {
		return err
	}
	if f.Stream != "stdout" && f.Stream != "stderr" {
		return fmt.Errorf("invalid workload log stream %q", f.Stream)
	}
	if f.Cursor == 0 || f.Sequence == 0 {
		return errors.New("workload log cursor and sequence must be greater than zero")
	}
	if len(f.Payload) == 0 || len(f.Payload) > maximumLogPayloadBytes {
		return fmt.Errorf("workload log payload must contain from 1 through %d bytes", maximumLogPayloadBytes)
	}
	digest := sha256.Sum256(f.Payload)
	if f.PayloadSHA256 != hex.EncodeToString(digest[:]) {
		return errors.New("workload log payload checksum does not match payload")
	}
	return nil
}

// Validate rejects oversized, cross-Attempt, unordered, or non-resumable workload-log pages.
func (r LogListResponse) Validate() error {
	if len(r.Frames) > maximumLogResponseCount {
		return fmt.Errorf("workload log page must not exceed %d frames", maximumLogResponseCount)
	}
	var containerID, attemptID string
	var previousCursor uint64
	streamSequences := make(map[string]uint64, 2)
	for index, frame := range r.Frames {
		if err := frame.Validate(); err != nil {
			return fmt.Errorf("frames[%d]: %w", index, err)
		}
		if index == 0 {
			containerID, attemptID = frame.ContainerID, frame.AttemptID
		} else if frame.ContainerID != containerID || frame.AttemptID != attemptID {
			return errors.New("workload log page mixes Container Attempt identities")
		}
		if index > 0 && frame.Cursor != previousCursor+1 {
			return errors.New("workload log page must be contiguous by cursor")
		}
		if previous := streamSequences[frame.Stream]; previous != 0 && frame.Sequence != previous+1 {
			return errors.New("workload log page contains a non-contiguous stream sequence")
		}
		previousCursor = frame.Cursor
		streamSequences[frame.Stream] = frame.Sequence
	}
	if len(r.Frames) > 0 {
		expected, err := NewLogCursor(containerID, attemptID, previousCursor)
		if err != nil {
			return err
		}
		if r.NextCursor != expected {
			return errors.New("workload log cursor does not identify the last frame")
		}
	} else if len(r.NextCursor) > 512 {
		return errors.New("empty-page workload log cursor is unbounded")
	}
	if r.HasMore && len(r.Frames) == 0 {
		return errors.New("workload log page cannot advertise more results without a frame")
	}
	return nil
}
