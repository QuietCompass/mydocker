package v1

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"mydocker/internal/strictjson"
)

const (
	// CapabilityManagedOCIIO identifies the wired managed-OCI I/O protocol, not
	// host readiness, hostile-I/O containment or completed native acceptance.
	CapabilityManagedOCIIO = "resources.io.managedoci"
	// CapabilitiesSchemaVersion identifies the independent discovery response contract.
	CapabilitiesSchemaVersion uint32 = 1
	// MaximumWaitMilliseconds bounds one observation request, not workload execution.
	MaximumWaitMilliseconds = 10000
	// CapabilityAttemptWait identifies bounded exact-Attempt terminal observation.
	CapabilityAttemptWait = "attempt.wait"
	// CapabilityEventsPage identifies resumable committed lifecycle event pagination.
	CapabilityEventsPage = "events.page"
	// CapabilityLogsPage identifies committed raw-log pagination without an EOF or quota promise.
	CapabilityLogsPage = "logs.page"
	// CapabilityQuotaLogsPage identifies exact-Attempt retained-output pages with same-snapshot quota status.
	CapabilityQuotaLogsPage = "logs.quota.page"
	// CapabilityQuotaLogsCompletion identifies independent four-state quota-output completion observations.
	CapabilityQuotaLogsCompletion = "logs.quota.completion"
)

// Capability advertises one implemented protocol revision; consumers must recognize both fields before using it.
type Capability struct {
	Name     string `json:"name"`
	Revision uint32 `json:"revision"`
}

// GetCapabilitiesRequest is an independent read that leaves the original Info response unchanged.
type GetCapabilitiesRequest struct{}

// CapabilitiesResponse reports available protocol contracts, never security acceptance or workload readiness.
type CapabilitiesResponse struct {
	SchemaVersion uint32       `json:"schema_version"`
	APIVersions   []string     `json:"api_versions"`
	Capabilities  []Capability `json:"capabilities"`
}

// Validate accepts bounded canonical discovery values, including unfamiliar capability names or revisions for forward negotiation.
func (response CapabilitiesResponse) Validate() error {
	if response.SchemaVersion != CapabilitiesSchemaVersion {
		return errors.New("unsupported capabilities schema version")
	}
	if len(response.APIVersions) == 0 || len(response.APIVersions) > 16 {
		return errors.New("capabilities must identify a bounded API version set")
	}
	versions := make(map[string]bool, len(response.APIVersions))
	for _, version := range response.APIVersions {
		if len(version) < 2 || len(version) > 10 || version[0] != 'v' {
			return errors.New("capabilities API version is not canonical")
		}
		number, err := strconv.ParseUint(version[1:], 10, 32)
		if err != nil || number == 0 || "v"+strconv.FormatUint(number, 10) != version || versions[version] {
			return errors.New("capabilities API versions must be canonical and unique")
		}
		versions[version] = true
	}
	if !versions[Version] || response.Capabilities == nil || len(response.Capabilities) > 128 {
		return errors.New("capabilities must include v1 and an explicit bounded capability list")
	}
	names := make(map[string]bool, len(response.Capabilities))
	for _, capability := range response.Capabilities {
		if !validCapabilityName(capability.Name) || capability.Revision == 0 || names[capability.Name] {
			return errors.New("capabilities require unique canonical names and positive revisions")
		}
		names[capability.Name] = true
	}
	return nil
}

// validCapabilityName limits discovery keys to bounded lowercase dotted identifiers without creating a closed feature vocabulary.
func validCapabilityName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if len(part) == 0 || part[0] < 'a' || part[0] > 'z' {
			return false
		}
		for _, character := range part {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') {
				return false
			}
		}
	}
	return true
}

// WaitContainerRequest observes one immutable Container/Attempt binding; zero wait requests an immediate snapshot.
type WaitContainerRequest struct {
	ContainerID      string `json:"-"`
	AttemptID        string `json:"-"`
	WaitMilliseconds int    `json:"-"`
}

// Validate bounds selectors and the observation budget before any state lookup or transport request.
func (request WaitContainerRequest) Validate() error {
	if err := ValidateResourceID("container_id", request.ContainerID); err != nil {
		return err
	}
	if err := ValidateResourceID("attempt_id", request.AttemptID); err != nil {
		return err
	}
	if request.WaitMilliseconds < 0 || request.WaitMilliseconds > MaximumWaitMilliseconds {
		return NewError(CodeInvalidArgument, "wait_ms", "must be from 0 through 10000")
	}
	return nil
}

// WaitContainerResponse returns a durable lifecycle snapshot; satisfaction does not imply successful exit or complete logs.
type WaitContainerResponse struct {
	Container Container `json:"container"`
	Satisfied bool      `json:"satisfied"`
}

// Validate requires satisfaction to match the stopped phase, preserving unknown and not-applicable outcomes verbatim.
func (response WaitContainerResponse) Validate() error {
	if err := response.Container.Validate(); err != nil {
		return fmt.Errorf("invalid wait Container snapshot: %w", err)
	}
	if response.Satisfied != (response.Container.Status.Phase == "stopped") {
		return errors.New("wait satisfaction must match the stopped Container phase")
	}
	return nil
}

// CapabilitySandboxWait identifies a bounded read of one retained Sandbox incarnation.
const CapabilitySandboxWait = "sandbox.wait"

// WaitSandboxRequest selects the original lifecycle Create, even when a deleted Sandbox ID has been reused.
type WaitSandboxRequest struct {
	SandboxID         string `json:"-"`
	CreateOperationID string `json:"-"`
	WaitMilliseconds  int    `json:"-"`
}

// Validate rejects ambiguous Sandbox identities and out-of-range observation budgets before transport or storage access.
func (r WaitSandboxRequest) Validate() error {
	if err := ValidateResourceID("sandbox_id", r.SandboxID); err != nil {
		return err
	}
	if err := validateIdentifier("create_operation_id", r.CreateOperationID, false); err != nil {
		return err
	}
	if r.WaitMilliseconds < 0 || r.WaitMilliseconds > MaximumWaitMilliseconds {
		return NewError(CodeInvalidArgument, "wait_ms", "must be from 0 through 10000")
	}
	return nil
}

// WaitSandboxResponse pairs the current durable phase with its verified originating Create operation ID.
type WaitSandboxResponse struct {
	Sandbox           Sandbox `json:"sandbox"`
	CreateOperationID string  `json:"create_operation_id"`
	Satisfied         bool    `json:"satisfied"`
}

// Validate checks the Sandbox snapshot and requires its stopped phase to agree with the observation result.
func (r WaitSandboxResponse) Validate() error {
	if err := r.Sandbox.Validate(); err != nil {
		return err
	}
	if err := validateIdentifier("create_operation_id", r.CreateOperationID, false); err != nil {
		return err
	}
	if r.Sandbox.Status.Phase == "absent" || r.Satisfied != (r.Sandbox.Status.Phase == "stopped") {
		return errors.New("Sandbox wait requires a retained Sandbox and satisfaction matching its stopped phase")
	}
	return nil
}

// UnmarshalJSON requires an explicit satisfaction boolean, including on a budget-expired Ready snapshot.
func (r *WaitSandboxResponse) UnmarshalJSON(raw []byte) error {
	var wire struct {
		Sandbox           Sandbox `json:"sandbox"`
		CreateOperationID string  `json:"create_operation_id"`
		Satisfied         *bool   `json:"satisfied"`
	}
	if err := strictjson.Decode(raw, &wire); err != nil {
		return err
	}
	if wire.Satisfied == nil {
		return errors.New("Sandbox wait response requires satisfied")
	}
	value := WaitSandboxResponse{Sandbox: wire.Sandbox, CreateOperationID: wire.CreateOperationID, Satisfied: *wire.Satisfied}
	if err := value.Validate(); err != nil {
		return err
	}
	*r = value
	return nil
}
