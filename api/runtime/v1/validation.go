package v1

import (
	"encoding/base64"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	resumeTokenPrefix          = "v1:"
	logCursorPrefix            = "v1:log:"
	maxSandboxHostnameBytes    = 64
	maxSandboxDNSServers       = 3
	maximumNetworkPortMappings = 128
	maximumNetworkEgress       = 128
	maximumImageReferenceBytes = 512
)

// networkPortBinding is the host-wide collision key shared by control and preview mappings.
type networkPortBinding struct {
	protocol string
	port     uint32
}

// ValidateRead rejects missing request correlation or an operation ID on a read-only call.
func (c RequestContext) ValidateRead() error {
	if err := validateIdentifier("request_id", c.RequestID, false); err != nil {
		return err
	}
	if c.OperationID != "" {
		return NewError(CodeInvalidArgument, "operation_id", "must be omitted for a read-only request")
	}
	return nil
}

// ValidateMutation requires both transport and durable operation identities before side effects.
func (c RequestContext) ValidateMutation() error {
	if err := validateIdentifier("request_id", c.RequestID, false); err != nil {
		return err
	}
	return ValidateOperationID(c.OperationID)
}

// ValidateOperationID checks the stable client-generated idempotency identity used across retries.
func ValidateOperationID(value string) error {
	return validateIdentifier("operation_id", value, false)
}

// ValidateResourceID checks a path-safe stable Sandbox, Container, or Attempt identity.
func ValidateResourceID(field, value string) error {
	return validateIdentifier(field, value, true)
}

// ValidateImageDigest accepts only the lowercase algorithm-qualified SHA-256 subset implemented by M4A.
func ValidateImageDigest(field, value string) error {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return NewError(CodeInvalidArgument, field, "must use sha256 followed by 64 lowercase hexadecimal characters")
	}
	for _, character := range value[len("sha256:"):] {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return NewError(CodeInvalidArgument, field, "must use lowercase hexadecimal")
		}
	}
	return nil
}

// ValidateImageReference accepts registry-style separators while rejecting ambiguous or unbounded mutable keys.
func ValidateImageReference(field, value string) error {
	if value == "" || strings.TrimSpace(value) != value || len(value) > maximumImageReferenceBytes {
		return NewError(CodeInvalidArgument, field, "must be non-empty without surrounding whitespace and no longer than 512 bytes")
	}
	for _, character := range value {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return NewError(CodeInvalidArgument, field, "must not contain whitespace or control characters")
		}
	}
	return nil
}

// validateIdentifier enforces bounded, non-whitespace identifiers and optionally rejects path separators.
func validateIdentifier(field, value string, pathSafe bool) error {
	if value == "" || strings.TrimSpace(value) != value {
		return NewError(CodeInvalidArgument, field, "must be non-empty without surrounding whitespace")
	}
	if len(value) > 128 {
		return NewError(CodeInvalidArgument, field, "must not exceed 128 bytes")
	}
	for _, character := range value {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return NewError(CodeInvalidArgument, field, "contains unsupported whitespace or control characters")
		}
	}
	if pathSafe && strings.ContainsAny(value, "/:") {
		return NewError(CodeInvalidArgument, field, "must not contain a reserved path or action separator")
	}
	return nil
}

// Validate rejects malformed create input before the service persists Sandbox intent.
func (r CreateSandboxRequest) Validate() error {
	if err := ValidateResourceID("sandbox_id", r.SandboxID); err != nil {
		return err
	}
	if err := validateSandboxHostname(r.Spec.Hostname); err != nil {
		return err
	}
	if err := validateNetworkIntent("spec.network", r.Spec.Network); err != nil {
		return err
	}
	if err := validateSandboxDNS(r.Spec.DNS); err != nil {
		return err
	}
	for key, value := range r.Spec.Labels {
		if strings.TrimSpace(key) == "" || strings.ContainsRune(key, '\x00') || strings.ContainsRune(value, '\x00') {
			return NewError(CodeInvalidArgument, "spec.labels", "keys must be non-empty and labels must contain no NUL")
		}
	}
	return validateResources(r.Spec.Resources)
}

// validateNetworkIntent enforces the closed M4C topology and rejects host-binding ambiguity before persistence.
func validateNetworkIntent(field string, intent NetworkIntent) error {
	switch intent.Mode {
	case NetworkModeNone, NetworkModeLoopback:
		if len(intent.Attachments) != 0 || intent.RequestedAddress != "" || len(intent.ControlPortMappings) != 0 ||
			len(intent.PreviewPortMappings) != 0 || len(intent.EgressAllowlist) != 0 {
			return NewError(CodeInvalidArgument, field, "none and loopback forbid attachments, requested address, port mappings, and egress allowlist")
		}
		return nil
	case NetworkModeBridge:
		if len(intent.Attachments) != 1 {
			return NewError(CodeInvalidArgument, field+".attachments", "bridge requires exactly one network ID")
		}
		if err := validateOpaqueNetworkID(field+".attachments[0]", intent.Attachments[0]); err != nil {
			return err
		}
		if err := validateCanonicalIPv4(field+".requested_address", intent.RequestedAddress, true); err != nil {
			return err
		}
		if err := validateNetworkPortMappings(
			field, field+".control_port_mappings", intent.ControlPortMappings,
			field+".preview_port_mappings", intent.PreviewPortMappings,
		); err != nil {
			return err
		}
		return validateEgressAllowlist(field+".egress_allowlist", intent.EgressAllowlist)
	default:
		return NewError(CodeInvalidArgument, field+".mode", "must be none, loopback, or bridge")
	}
}

// validate rejects one mapping outside the canonical IPv4 TCP/UDP contract.
func (mapping PortMapping) validate(field string) error {
	if mapping.Protocol != "tcp" && mapping.Protocol != "udp" {
		return NewError(CodeInvalidArgument, field+".protocol", "must be tcp or udp")
	}
	if err := validateCanonicalIPv4(field+".host_address", mapping.HostAddress, true); err != nil {
		return err
	}
	if mapping.HostPort == 0 || mapping.HostPort > 65535 {
		return NewError(CodeInvalidArgument, field+".host_port", "must be between 1 and 65535")
	}
	if mapping.ContainerPort == 0 || mapping.ContainerPort > 65535 {
		return NewError(CodeInvalidArgument, field+".container_port", "must be between 1 and 65535")
	}
	return nil
}

// validateNetworkPortMappings validates both publication roles against one
// shared host-binding namespace. Control mappings require an explicit address;
// preview wildcard admission remains a provider configuration decision.
func validateNetworkPortMappings(rootField, controlField string, control []PortMapping, previewField string, preview []PortMapping) error {
	if len(control)+len(preview) > maximumNetworkPortMappings {
		return NewError(CodeInvalidArgument, rootField, fmt.Sprintf("control and preview port mappings must contain at most %d entries in total", maximumNetworkPortMappings))
	}
	seen := make(map[networkPortBinding]map[string]struct{}, len(control)+len(preview))
	if err := addPortMappings(controlField, control, false, seen); err != nil {
		return err
	}
	return addPortMappings(previewField, preview, true, seen)
}

// addPortMappings adds one publication role to a shared wildcard-aware collision index.
func addPortMappings(field string, mappings []PortMapping, allowWildcard bool, seen map[networkPortBinding]map[string]struct{}) error {
	for index, mapping := range mappings {
		mappingField := field + "[" + strconv.Itoa(index) + "]"
		if err := mapping.validate(mappingField); err != nil {
			return err
		}
		address := mapping.HostAddress
		if address == "0.0.0.0" {
			address = ""
		}
		if address == "" && !allowWildcard {
			return NewError(CodeInvalidArgument, mappingField+".host_address", "control mappings require an explicit non-wildcard IPv4 address")
		}
		key := networkPortBinding{protocol: mapping.Protocol, port: mapping.HostPort}
		addresses := seen[key]
		_, hasWildcard := addresses[""]
		_, hasAddress := addresses[address]
		if hasAddress || hasWildcard || (address == "" && len(addresses) != 0) {
			return NewError(CodeInvalidArgument, mappingField, "conflicts with an existing protocol, host address, and host port binding")
		}
		if addresses == nil {
			addresses = make(map[string]struct{})
			seen[key] = addresses
		}
		addresses[address] = struct{}{}
	}
	return nil
}

// validate rejects an egress entry that is not one exact canonical IPv4 TCP/UDP destination.
func (endpoint EgressEndpoint) validate(field string) error {
	if err := validateCanonicalIPv4(field+".ipv4_address", endpoint.IPv4Address, false); err != nil {
		return err
	}
	parsed := net.ParseIP(endpoint.IPv4Address)
	if endpoint.IPv4Address == "0.0.0.0" || endpoint.IPv4Address == "255.255.255.255" || (parsed != nil && parsed.IsMulticast()) {
		return NewError(CodeInvalidArgument, field+".ipv4_address", "must identify one unicast destination")
	}
	if endpoint.Protocol != "tcp" && endpoint.Protocol != "udp" {
		return NewError(CodeInvalidArgument, field+".protocol", "must be tcp or udp")
	}
	if endpoint.Port == 0 || endpoint.Port > 65535 {
		return NewError(CodeInvalidArgument, field+".port", "must be between 1 and 65535")
	}
	return nil
}

// validateEgressAllowlist requires bounded, unique exact destinations while
// accepting an empty slice as the explicit default-deny policy.
func validateEgressAllowlist(field string, endpoints []EgressEndpoint) error {
	if len(endpoints) > maximumNetworkEgress {
		return NewError(CodeInvalidArgument, field, fmt.Sprintf("must contain at most %d entries", maximumNetworkEgress))
	}
	seen := make(map[EgressEndpoint]struct{}, len(endpoints))
	for index, endpoint := range endpoints {
		endpointField := field + "[" + strconv.Itoa(index) + "]"
		if err := endpoint.validate(endpointField); err != nil {
			return err
		}
		if _, duplicate := seen[endpoint]; duplicate {
			return NewError(CodeInvalidArgument, endpointField, "duplicates an existing egress endpoint")
		}
		seen[endpoint] = struct{}{}
	}
	return nil
}

// validateOpaqueNetworkID rejects host paths and unbounded values at the daemon-managed network boundary.
func validateOpaqueNetworkID(field, value string) error {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value || !utf8.ValidString(value) || strings.ContainsAny(value, `/\:`) {
		return NewError(CodeInvalidArgument, field, "must be a non-empty bounded opaque network ID")
	}
	for _, character := range value {
		if unicode.IsSpace(character) || unicode.IsControl(character) {
			return NewError(CodeInvalidArgument, field, "must contain no whitespace or control characters")
		}
	}
	return nil
}

// validateCanonicalIPv4 accepts an optional empty value or requires canonical dotted-decimal IPv4 spelling.
func validateCanonicalIPv4(field, value string, allowEmpty bool) error {
	if value == "" && allowEmpty {
		return nil
	}
	parsed := net.ParseIP(value)
	if parsed == nil || parsed.To4() == nil || parsed.To4().String() != value {
		return NewError(CodeInvalidArgument, field, "must be a canonical IPv4 address literal")
	}
	return nil
}

// validateSandboxHostname accepts the empty API default or a UTF-8 value that
// fits the Linux UTS nodename field before lifecycle intent can be persisted.
func validateSandboxHostname(hostname string) error {
	if hostname == "" {
		return nil
	}
	if len(hostname) > maxSandboxHostnameBytes || !utf8.ValidString(hostname) || strings.ContainsRune(hostname, '\x00') {
		return NewError(CodeInvalidArgument, "spec.hostname", "must be valid UTF-8 without NUL and no longer than 64 bytes")
	}
	return nil
}

// validateSandboxDNS retains request spelling for operation fingerprints while
// bounding resolv.conf input to three parseable IP address literals.
func validateSandboxDNS(servers []string) error {
	if len(servers) > maxSandboxDNSServers {
		return NewError(CodeInvalidArgument, "spec.dns", "must contain no more than 3 servers")
	}
	for index, server := range servers {
		if net.ParseIP(server) == nil {
			return NewError(CodeInvalidArgument, fmt.Sprintf("spec.dns[%d]", index), "must be an IP address literal")
		}
	}
	return nil
}

// validateResources rejects non-positive values and requests greater than their matching limits.
func validateResources(resources Resources) error {
	if resources.Limits.WorkspaceStorage != nil {
		if err := resources.Limits.WorkspaceStorage.Validate(); err != nil {
			return NewError(CodeInvalidArgument, "spec.resources.limits.workspace_storage", err.Error())
		}
	}
	if resources.Limits.Storage != nil {
		if err := resources.Limits.Storage.Validate(); err != nil {
			return NewError(CodeInvalidArgument, "spec.resources.limits.storage", err.Error())
		}
	}
	if resources.Limits.IO != nil {
		if err := resources.Limits.IO.Validate(); err != nil {
			return NewError(CodeInvalidArgument, "spec.resources.limits.io", err.Error())
		}
	}
	if err := validateWallTimeLimit(resources.Limits.WallTimeLimitMilliseconds); err != nil {
		return err
	}
	if err := validateOutputSpoolLimit(resources.Limits.OutputSpoolLimitBytes); err != nil {
		return err
	}
	values := []struct {
		field string
		value *int64
	}{
		{"spec.resources.requests.cpu_request_milli", resources.Requests.CPURequestMilli},
		{"spec.resources.requests.memory_request_bytes", resources.Requests.MemoryRequestBytes},
		{"spec.resources.limits.cpu_limit_milli", resources.Limits.CPULimitMilli},
		{"spec.resources.limits.memory_limit_bytes", resources.Limits.MemoryLimitBytes},
		{"spec.resources.limits.pids_limit", resources.Limits.PidsLimit},
	}
	for _, value := range values {
		if value.value != nil && *value.value <= 0 {
			return NewError(CodeInvalidArgument, value.field, "must be greater than zero")
		}
	}
	if resources.Limits.CPULimitMilli != nil && *resources.Limits.CPULimitMilli < 10 {
		return NewError(CodeInvalidArgument, "spec.resources.limits.cpu_limit_milli", "must be at least 10")
	}
	if exceeds(resources.Requests.CPURequestMilli, resources.Limits.CPULimitMilli) {
		return NewError(CodeInvalidArgument, "spec.resources.requests.cpu_request_milli", "must not exceed its limit")
	}
	if exceeds(resources.Requests.MemoryRequestBytes, resources.Limits.MemoryLimitBytes) {
		return NewError(CodeInvalidArgument, "spec.resources.requests.memory_request_bytes", "must not exceed its limit")
	}
	return nil
}

// exceeds reports whether two present values violate request less than or equal to limit.
func exceeds(request, limit *int64) bool {
	return request != nil && limit != nil && *request > *limit
}

// Validate rejects malformed immutable process input and requires exactly one
// M3 prepared-rootfs identity or M4B verified Image digest, with compatible optional rootfs view and Workspace.
func (r CreateContainerRequest) Validate() error {
	if err := r.Process.Executor.validateImage(r.ImageDigest, r.RootFS); err != nil {
		return err
	}
	if err := r.Workspace.ValidateFor(r.ImageDigest, r.RootFS, r.Process); err != nil {
		return err
	}
	if err := r.RootfsView.ValidateFor(r.ImageDigest, r.RootFS, r.Process); err != nil {
		return err
	}
	if r.SandboxID != "" {
		if err := ValidateResourceID("sandbox_id", r.SandboxID); err != nil {
			return err
		}
	}
	if err := ValidateResourceID("container_id", r.ContainerID); err != nil {
		return err
	}
	if err := ValidateResourceID("attempt_id", r.AttemptID); err != nil {
		return err
	}
	if (r.ImageDigest == "") == (r.RootFS == "") {
		return NewError(CodeInvalidArgument, "rootfs", "exactly one of image_digest or rootfs must be supplied")
	}
	if r.ImageDigest != "" {
		if err := ValidateImageDigest("image_digest", r.ImageDigest); err != nil {
			return err
		}
		return r.Process.validate(true)
	} else if strings.TrimSpace(r.RootFS) == "" || strings.ContainsRune(r.RootFS, '\x00') {
		return NewError(CodeInvalidArgument, "rootfs", "must identify a prepared rootfs and contain no NUL")
	}
	return r.Process.Validate()
}

// Validate rejects ambiguous layout selection before an Image import operation is persisted.
func (r ImportImageRequest) Validate() error {
	if err := ValidateResourceID("layout_id", r.LayoutID); err != nil {
		return err
	}
	if r.ManifestDigest != "" {
		if err := ValidateImageDigest("manifest_digest", r.ManifestDigest); err != nil {
			return err
		}
	}
	if r.Reference != "" {
		if err := ValidateImageReference("reference", r.Reference); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks argv, environment, working directory, and termination input without shell parsing.
func (p ProcessSpec) Validate() error {
	return p.validate(false)
}

// validate applies the common public process contract and permits only a nil
// argv when a verified Image config will resolve the executable before launch.
// Optional security is checked for both requests and persisted response projections.
// Executor launches always supply explicit argv, cwd and restricted identity.
func (p ProcessSpec) validate(allowAbsentArgv bool) error {
	if p.Executor != nil {
		if err := p.Executor.Validate(); err != nil {
			return err
		}
		if p.Security == nil {
			return NewError(CodeInvalidArgument, "process.security", "Executor requires explicit restricted-v1 identity")
		}
		if len(p.Argv) == 0 || p.WorkingDirectory == "" {
			return NewError(CodeInvalidArgument, "process", "Executor requires explicit argv and working_directory; image defaults cannot supply them")
		}
	}
	if p.Security != nil {
		if err := p.Security.Validate(); err != nil {
			return err
		}
	}
	if p.Argv == nil && allowAbsentArgv {
		// Entrypoint/Cmd resolution happens inside the M4B filesystem provider.
	} else if len(p.Argv) == 0 || p.Argv[0] == "" {
		return NewError(CodeInvalidArgument, "process.argv", "must contain a non-empty executable")
	} else if !filepath.IsAbs(p.Argv[0]) || filepath.Clean(p.Argv[0]) != p.Argv[0] {
		return NewError(CodeInvalidArgument, "process.argv[0]", "must be a clean absolute executable path")
	}
	for _, argument := range p.Argv {
		if strings.ContainsRune(argument, '\x00') {
			return NewError(CodeInvalidArgument, "process.argv", "must not contain NUL")
		}
	}
	for index, variable := range p.Environment {
		if variable.Name == "" || strings.ContainsAny(variable.Name, "=\x00") || strings.ContainsRune(variable.Value, '\x00') {
			return NewError(CodeInvalidArgument, fmt.Sprintf("process.environment[%d]", index), "must be exec-safe structured data")
		}
	}
	if strings.ContainsRune(p.WorkingDirectory, '\x00') {
		return NewError(CodeInvalidArgument, "process.working_directory", "must contain no NUL")
	}
	if p.WorkingDirectory != "" && (!filepath.IsAbs(p.WorkingDirectory) || filepath.Clean(p.WorkingDirectory) != p.WorkingDirectory) {
		return NewError(CodeInvalidArgument, "process.working_directory", "must be empty or a clean absolute path")
	}
	if err := validateTerminationPolicy("process.termination", p.Termination, false); err != nil {
		return err
	}
	return nil
}

// Validate rejects unknown execution policies, root IDs, and the all-ones
// syscall sentinel without assigning defaults to absent numeric fields.
func (s ExecutionSecuritySpec) Validate() error {
	if s.Profile != "restricted-v1" {
		return NewError(CodeInvalidArgument, "process.security.profile", "must be restricted-v1")
	}
	if s.UID == 0 || s.UID == ^uint32(0) {
		return NewError(CodeInvalidArgument, "process.security.uid", "must be between 1 and 4294967294")
	}
	if s.GID == 0 || s.GID == ^uint32(0) {
		return NewError(CodeInvalidArgument, "process.security.gid", "must be between 1 and 4294967294")
	}
	return nil
}

// Validate rejects an incomplete graceful policy before a kill operation reaches a process provider.
func (r KillContainerRequest) Validate() error {
	if r.ContainerID != "" {
		if err := ValidateResourceID("container_id", r.ContainerID); err != nil {
			return err
		}
	}
	return validateTerminationPolicy("policy", r.Policy, true)
}

// validateTerminationPolicy requires both signal names together, preserves an explicit non-negative grace period, and optionally rejects an empty policy.
func validateTerminationPolicy(field string, policy TerminationPolicy, required bool) error {
	if policy.GracePeriodNanoseconds < 0 {
		return NewError(CodeInvalidArgument, field+".grace_period_ns", "must not be negative")
	}
	empty := policy.Signal == "" && policy.GracePeriodNanoseconds == 0 && policy.EscalationSignal == ""
	if empty && !required {
		return nil
	}
	if strings.TrimSpace(policy.Signal) == "" || strings.TrimSpace(policy.Signal) != policy.Signal || strings.ContainsRune(policy.Signal, '\x00') {
		return NewError(CodeInvalidArgument, field+".signal", "must be an explicit signal name")
	}
	if strings.TrimSpace(policy.EscalationSignal) == "" || strings.TrimSpace(policy.EscalationSignal) != policy.EscalationSignal || strings.ContainsRune(policy.EscalationSignal, '\x00') {
		return NewError(CodeInvalidArgument, field+".escalation_signal", "must be an explicit signal name")
	}
	return nil
}

// NewResumeToken encodes one event sequence as a versioned opaque paging position.
func NewResumeToken(sequence uint64) ResumeToken {
	if sequence == 0 {
		return ""
	}
	payload := resumeTokenPrefix + strconv.FormatUint(sequence, 10)
	return ResumeToken(base64.RawURLEncoding.EncodeToString([]byte(payload)))
}

// ParseResumeToken validates a canonical v1 token and returns its last observed sequence.
func ParseResumeToken(token ResumeToken) (uint64, error) {
	if token == "" {
		return 0, nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(string(token))
	if err != nil || !strings.HasPrefix(string(payload), resumeTokenPrefix) {
		return 0, NewError(CodeInvalidArgument, "after", "is not a valid v1 resume token")
	}
	sequence, err := strconv.ParseUint(strings.TrimPrefix(string(payload), resumeTokenPrefix), 10, 64)
	if err != nil || sequence == 0 || NewResumeToken(sequence) != token {
		return 0, NewError(CodeInvalidArgument, "after", "is not a canonical non-zero v1 resume token")
	}
	return sequence, nil
}

// NewLogCursor encodes one synchronized frame cursor and binds it to its Container/Attempt identity.
func NewLogCursor(containerID, attemptID string, cursor uint64) (LogCursor, error) {
	if err := ValidateResourceID("container_id", containerID); err != nil {
		return "", err
	}
	if err := ValidateResourceID("attempt_id", attemptID); err != nil {
		return "", err
	}
	if cursor == 0 {
		return "", NewError(CodeInvalidArgument, "log_cursor", "must identify a non-zero frame")
	}
	payload := logCursorPrefix + containerID + ":" + attemptID + ":" + strconv.FormatUint(cursor, 10)
	return LogCursor(base64.RawURLEncoding.EncodeToString([]byte(payload))), nil
}

// ParseLogCursor verifies canonical encoding and exact Container/Attempt binding before returning a frame position.
func ParseLogCursor(token LogCursor, containerID, attemptID string) (uint64, error) {
	if err := ValidateResourceID("container_id", containerID); err != nil {
		return 0, err
	}
	if err := ValidateResourceID("attempt_id", attemptID); err != nil {
		return 0, err
	}
	if token == "" {
		return 0, nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(string(token))
	if err != nil || !strings.HasPrefix(string(payload), logCursorPrefix) {
		return 0, NewError(CodeInvalidArgument, "after", "is not a valid v1 log cursor")
	}
	parts := strings.Split(strings.TrimPrefix(string(payload), logCursorPrefix), ":")
	if len(parts) != 3 || parts[0] != containerID || parts[1] != attemptID {
		return 0, NewError(CodeInvalidArgument, "after", "belongs to a different Container Attempt")
	}
	cursor, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil || cursor == 0 {
		return 0, NewError(CodeInvalidArgument, "after", "does not contain a non-zero cursor")
	}
	canonical, err := NewLogCursor(containerID, attemptID, cursor)
	if err != nil || canonical != token {
		return 0, NewError(CodeInvalidArgument, "after", "is not a canonical v1 log cursor")
	}
	return cursor, nil
}
