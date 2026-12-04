package v1

import (
	"encoding/json"
	"time"
)

const (
	// Version is the semantic identifier carried by every v1 API path.
	Version = "v1"
	// BasePath is the HTTP path prefix reserved for this schema version.
	BasePath = "/v1"
	// HeaderRequestID carries one transport-attempt correlation identity.
	HeaderRequestID = "X-Mydocker-Request-ID"
	// HeaderOperationID carries the caller-created durable mutation identity.
	HeaderOperationID = "X-Mydocker-Operation-ID"
	// MediaTypeJSON is the only request and response encoding accepted by v1.
	MediaTypeJSON = "application/json"
	// DaemonBuildIdentitySource identifies Go build metadata read from the running daemon binary.
	DaemonBuildIdentitySource = "daemon_binary_go_build_info"
	// DaemonBuildUnavailableNotConfigured identifies an explicitly uninjected service identity.
	DaemonBuildUnavailableNotConfigured = "not_configured"
	// DaemonBuildUnavailableBuildInfo identifies a binary without readable Go build metadata.
	DaemonBuildUnavailableBuildInfo = "build_info_unavailable"
	// DaemonBuildUnavailableRevision identifies build metadata without a usable VCS revision.
	DaemonBuildUnavailableRevision = "vcs_revision_unavailable"
	// DaemonBuildUnavailableModified identifies build metadata without a trustworthy dirty-worktree bit.
	DaemonBuildUnavailableModified = "vcs_modified_unavailable"
	// ManagedStorageIdentitySource identifies a daemon-startup snapshot derived from descriptor-bound statx mount IDs, stable mountinfo reads, and sysfs.
	ManagedStorageIdentitySource = "daemon_config_mountinfo_statx_sysfs_v1"
	// ManagedStorageUnavailableNotConfigured identifies a daemon without an M4 image root.
	ManagedStorageUnavailableNotConfigured = "image_root_not_configured"
	// ManagedStorageUnavailableInspection identifies a configured storage root whose bounded host facts could not be proven.
	ManagedStorageUnavailableInspection = "storage_inspection_failed"
	// ManagedStorageModelSourceSysfs identifies a block-device model read from sysfs.
	ManagedStorageModelSourceSysfs = "sysfs_block_device_model"
	// ManagedStorageModelSourceDeviceMapper identifies a device-mapper name read from sysfs when no hardware model is exposed.
	ManagedStorageModelSourceDeviceMapper = "sysfs_device_mapper_name"
	// ManagedStorageModelSourceModalias identifies a kernel device modalias used when a block driver exposes no model attribute.
	ManagedStorageModelSourceModalias = "sysfs_block_device_modalias"
	// ManagedStorageModelSourceNotApplicable identifies a filesystem without a backing sysfs block device.
	ManagedStorageModelSourceNotApplicable = "non_block_device_not_applicable"
	// ManagedStorageModelNotApplicable is the explicit model value for a filesystem without a block device.
	ManagedStorageModelNotApplicable = "not_applicable"
	// FilesystemUsageMethodUniqueInodeLstatV1 identifies the bounded, hard-link-aware lstat accounting algorithm.
	FilesystemUsageMethodUniqueInodeLstatV1 = "unique_inode_lstat_v1"
	// FilesystemUsageScopeOverlayWritableUpper limits usage accounting to one Attempt's writable OverlayFS upper directory.
	FilesystemUsageScopeOverlayWritableUpper = "overlay_writable_upper"
	// FilesystemMountProfileOverlay identifies the only filesystem admitted by the M4B Attempt mount profile.
	FilesystemMountProfileOverlay = "overlay"
	// FilesystemMountProfileMaximumLowerdirs matches the bounded OverlayFS input accepted by M4B.
	FilesystemMountProfileMaximumLowerdirs = uint64(128)
	// NetworkModeNone requests an isolated Sandbox network namespace with loopback kept down.
	NetworkModeNone = "none"
	// NetworkModeLoopback requests an isolated Sandbox network namespace with loopback configured up.
	NetworkModeLoopback = "loopback"
	// NetworkModeBridge requests one attachment to an opaque daemon-managed local network.
	NetworkModeBridge = "bridge"
	// NetworkPolicyWireRevision identifies the pre-release /v1 network member
	// set that separates control, preview, and egress authority. Revision 1's
	// generic port_mappings member is intentionally not migratable because its
	// authorization role is ambiguous. No release tag advertised revision 1;
	// after the first public release, another breaking change requires a new API
	// version rather than incrementing this in place.
	NetworkPolicyWireRevision uint32 = 2
)

// RequestContext identifies one transport attempt and, for mutations, the
// durable operation that must remain unchanged across transport retries.
type RequestContext struct {
	RequestID   string `json:"request_id"`
	OperationID string `json:"operation_id,omitempty"`
}

// PortMapping describes one bounded TCP/UDP host binding without exposing firewall implementation details.
type PortMapping struct {
	Protocol      string `json:"protocol"`
	HostAddress   string `json:"host_address,omitempty"`
	HostPort      uint32 `json:"host_port"`
	ContainerPort uint32 `json:"container_port"`
}

// EgressEndpoint identifies one exact IPv4 transport destination that bridge
// policy may permit. An empty allowlist therefore represents default-deny
// outbound policy rather than an implicit unrestricted network.
type EgressEndpoint struct {
	IPv4Address string `json:"ipv4_address"`
	Protocol    string `json:"protocol"`
	Port        uint32 `json:"port"`
}

// NetworkIntent describes the Sandbox networking request for none, loopback,
// or one bridge attachment under NetworkPolicyWireRevision. Control and
// preview publication remain separate authorization surfaces, while
// EgressAllowlist is exact and closed.
type NetworkIntent struct {
	Mode                string           `json:"mode"`
	Attachments         []string         `json:"attachments,omitempty"`
	RequestedAddress    string           `json:"requested_address,omitempty"`
	ControlPortMappings []PortMapping    `json:"control_port_mappings,omitempty"`
	PreviewPortMappings []PortMapping    `json:"preview_port_mappings,omitempty"`
	EgressAllowlist     []EgressEndpoint `json:"egress_allowlist,omitempty"`
}

// ResourceRequests records scheduling intent separately from enforced limits.
type ResourceRequests struct {
	CPURequestMilli    *int64 `json:"cpu_request_milli,omitempty"`
	MemoryRequestBytes *int64 `json:"memory_request_bytes,omitempty"`
}

// ResourceLimits records explicit cgroup, output and Attempt storage intent for
// a Sandbox; absent storage retains legacy behavior without allocating quota.
type ResourceLimits struct {
	Storage                   *StorageLimits `json:"storage,omitempty"`
	WorkspaceStorage          *StorageLimits `json:"workspace_storage,omitempty"`
	IO                        *IOPolicy      `json:"io,omitempty"`
	WallTimeLimitMilliseconds *int64         `json:"wall_time_limit_ms,omitempty"`
	OutputSpoolLimitBytes     *int64         `json:"output_spool_limit_bytes,omitempty"`
	CPULimitMilli             *int64         `json:"cpu_limit_milli,omitempty"`
	MemoryLimitBytes          *int64         `json:"memory_limit_bytes,omitempty"`
	PidsLimit                 *int64         `json:"pids_limit,omitempty"`
}

// Resources keeps requests and limits distinct throughout the public API.
type Resources struct {
	Requests ResourceRequests `json:"requests"`
	Limits   ResourceLimits   `json:"limits"`
}

// ResolvedResourceLimits projects the immutable limits actually attached to an Attempt.
type ResolvedResourceLimits struct {
	Storage                   *StoragePolicy          `json:"storage,omitempty"`
	WorkspaceStorage          *WorkspaceStoragePolicy `json:"workspace_storage,omitempty"`
	IO                        *IOPolicy               `json:"io,omitempty"`
	WallTimeLimitMilliseconds *int64                  `json:"wall_time_limit_ms,omitempty"`
	OutputSpoolLimitBytes     *int64                  `json:"output_spool_limit_bytes,omitempty"`
	CPUUnlimited              bool                    `json:"cpu_unlimited"`
	CPULimitMilli             *int64                  `json:"cpu_limit_milli"`
	MemoryUnlimited           bool                    `json:"memory_unlimited"`
	MemoryLimitBytes          *int64                  `json:"memory_limit_bytes"`
	PidsLimit                 int64                   `json:"pids_limit"`
}

// SandboxSpec is the immutable generation-one Sandbox input accepted by M3.
type SandboxSpec struct {
	Hostname  string            `json:"hostname,omitempty"`
	DNS       []string          `json:"dns,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	Network   NetworkIntent     `json:"network"`
	Resources Resources         `json:"resources"`
}

// Condition projects a bounded reconciliation fact without changing lifecycle phase.
type Condition struct {
	Type    string `json:"type"`
	Reason  string `json:"reason"`
	Message string `json:"message,omitempty"`
}

// LifecycleObservation links query state to the latest durable operation event.
type LifecycleObservation struct {
	OperationID   string `json:"operation_id,omitempty"`
	EventSequence uint64 `json:"event_sequence,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// NetworkAttachmentStatus projects one configured attachment without leaking
// host bridge, link, CIDR, rule, or path identities. Policy fields echo only
// the immutable public intent that was verified before readiness.
type NetworkAttachmentStatus struct {
	NetworkID           string           `json:"network_id"`
	Address             string           `json:"address"`
	Gateway             string           `json:"gateway"`
	ControlPortMappings []PortMapping    `json:"control_port_mappings,omitempty"`
	PreviewPortMappings []PortMapping    `json:"preview_port_mappings,omitempty"`
	EgressAllowlist     []EgressEndpoint `json:"egress_allowlist,omitempty"`
	Ready               bool             `json:"ready"`
}

// NetworkStatus projects the bounded Sandbox network result and its readiness.
type NetworkStatus struct {
	Mode        string                    `json:"mode,omitempty"`
	Attachments []NetworkAttachmentStatus `json:"attachments,omitempty"`
	Ready       bool                      `json:"ready"`
}

// SandboxStatus is the authoritative lifecycle and reconciliation projection.
type SandboxStatus struct {
	Phase              string               `json:"phase"`
	Generation         uint64               `json:"generation"`
	ObservedGeneration uint64               `json:"observed_generation"`
	Conditions         []Condition          `json:"conditions,omitempty"`
	CurrentContainerID *string              `json:"current_container_id,omitempty"`
	CurrentAttemptID   *string              `json:"current_attempt_id,omitempty"`
	Network            NetworkStatus        `json:"network"`
	LastObservation    LifecycleObservation `json:"last_observation"`
}

// Sandbox is the v1 projection of a stable workload environment.
type Sandbox struct {
	ID     string        `json:"id"`
	Spec   SandboxSpec   `json:"spec"`
	Status SandboxStatus `json:"status"`
}

// EnvVar preserves environment order and duplicate names without shell serialization.
type EnvVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// TerminationPolicy describes an explicit graceful signal and escalation plan.
type TerminationPolicy struct {
	Signal                 string `json:"signal,omitempty"`
	GracePeriodNanoseconds int64  `json:"grace_period_ns,omitempty"`
	EscalationSignal       string `json:"escalation_signal,omitempty"`
}

// ExecutionSecuritySpec requests one fixed built-in execution profile and
// numeric non-root identity; it exposes no arbitrary policy or limit overrides.
type ExecutionSecuritySpec struct {
	Profile string `json:"profile"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
}

// ProcessSpec keeps execution intent structured; omitted Security preserves
// legacy unrestricted behavior rather than silently selecting a policy. Executor
// is only a catalog selector; resolved executable and lease authority are private.
type ProcessSpec struct {
	Argv             []string               `json:"argv"`
	Environment      []EnvVar               `json:"environment,omitempty"`
	WorkingDirectory string                 `json:"working_directory,omitempty"`
	Termination      TerminationPolicy      `json:"termination,omitempty"`
	Security         *ExecutionSecuritySpec `json:"security,omitempty"`
	Executor         *ExecutorSpec          `json:"executor,omitempty"`
}

// StreamReferences names durable stream endpoints without exposing host descriptors.
type StreamReferences struct {
	Stdin  string `json:"stdin,omitempty"`
	Stdout string `json:"stdout,omitempty"`
	Stderr string `json:"stderr,omitempty"`
}

// Outcome projects explicit pending, captured, not-applicable, or unknown terminal facts.
type Outcome struct {
	Presence                   string          `json:"presence"`
	ExitCode                   *int32          `json:"exit_code,omitempty"`
	Signal                     string          `json:"signal,omitempty"`
	OOM                        string          `json:"oom"`
	StartedAt                  *time.Time      `json:"started_at,omitempty"`
	FinishedAt                 *time.Time      `json:"finished_at,omitempty"`
	RunningDurationNanoseconds *int64          `json:"running_duration_ns,omitempty"`
	WallTime                   *WallTimeResult `json:"wall_time,omitempty"`
}

// ProcessIdentity projects opaque strong identity evidence and deliberately omits a raw PID.
type ProcessIdentity struct {
	Verified bool   `json:"verified"`
	Handle   string `json:"handle,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// ContainerSpec is immutable Attempt input using exactly one prepared-rootfs
// identifier or verified Image manifest digest.
type ContainerSpec struct {
	Process     ProcessSpec              `json:"process"`
	ImageDigest string                   `json:"image_digest,omitempty"`
	RootFS      string                   `json:"rootfs,omitempty"`
	RootfsView  *AttemptRootfsViewSpec   `json:"rootfs_view,omitempty"`
	Workspace   *WorkspaceAttachmentSpec `json:"workspace,omitempty"`
	Limits      ResolvedResourceLimits   `json:"limits"`
}

// ContainerStatus is the API projection of the canonical Attempt status.
type ContainerStatus struct {
	Phase              string               `json:"phase"`
	Generation         uint64               `json:"generation"`
	ObservedGeneration uint64               `json:"observed_generation"`
	Conditions         []Condition          `json:"conditions,omitempty"`
	ProcessIdentity    *ProcessIdentity     `json:"process_identity,omitempty"`
	Streams            StreamReferences     `json:"streams"`
	Outcome            Outcome              `json:"outcome"`
	LastObservation    LifecycleObservation `json:"last_observation"`
}

// Container is the v1 user-visible aggregate for exactly one execution Attempt.
type Container struct {
	ID        string          `json:"id"`
	SandboxID string          `json:"sandbox_id"`
	AttemptID string          `json:"attempt_id"`
	Spec      ContainerSpec   `json:"spec"`
	Status    ContainerStatus `json:"status"`
}

// ImageDescriptor identifies one verified OCI manifest, config, or layer blob without exposing a host path.
type ImageDescriptor struct {
	MediaType string `json:"media_type"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

// Image is the v1 projection of one available manifest digest and its immutable unpacked chain.
type Image struct {
	Digest       string            `json:"digest"`
	Manifest     ImageDescriptor   `json:"manifest"`
	Config       ImageDescriptor   `json:"config"`
	Layers       []ImageDescriptor `json:"layers"`
	DiffIDs      []string          `json:"diff_ids"`
	ChainID      string            `json:"chain_id"`
	References   []string          `json:"references"`
	OS           string            `json:"os"`
	Architecture string            `json:"architecture"`
	Availability string            `json:"availability"`
	CreatedAt    time.Time         `json:"created_at"`
}

// ImageInventory is a path-free storage observation for one verified Image;
// byte counts use compressed descriptors and unique-inode final-chain usage.
type ImageInventory struct {
	ContentLogicalBytes    uint64 `json:"content_logical_bytes"`
	ContentUniqueBytes     uint64 `json:"content_unique_bytes"`
	UnpackedApparentBytes  uint64 `json:"unpacked_apparent_bytes"`
	UnpackedAllocatedBytes uint64 `json:"unpacked_allocated_bytes"`
	UnpackedInodes         uint64 `json:"unpacked_inodes"`
}

// ContainerFilesystemUsage reports path-free writable-layer accounting for one exact Container Attempt.
type ContainerFilesystemUsage struct {
	Method         string `json:"method"`
	Scope          string `json:"scope"`
	ApparentBytes  uint64 `json:"apparent_bytes"`
	AllocatedBytes uint64 `json:"allocated_bytes"`
	Inodes         uint64 `json:"inodes"`
}

// ContainerFilesystemMountProfile reports verified OverlayFS shape without exposing mount option values or host paths.
type ContainerFilesystemMountProfile struct {
	Filesystem       string   `json:"filesystem"`
	ReadbackVerified bool     `json:"readback_verified"`
	LowerdirCount    uint64   `json:"lowerdir_count"`
	OptionNames      []string `json:"option_names"`
}

// ResourceRef identifies a resource mentioned by an operation or event.
type ResourceRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// RequestFingerprint identifies the canonical request encoding bound to an operation ID.
type RequestFingerprint struct {
	Version uint32 `json:"version"`
	SHA256  string `json:"sha256"`
}

// Operation is the stable query projection of one durable lifecycle intent.
type Operation struct {
	ID          string             `json:"id"`
	Type        string             `json:"type"`
	Target      ResourceRef        `json:"target"`
	Fingerprint RequestFingerprint `json:"fingerprint"`
	State       string             `json:"state"`
	Stage       string             `json:"stage"`
	Result      string             `json:"result"`
	Reason      string             `json:"reason"`
	Response    json.RawMessage    `json:"response,omitempty"`
}

// Event is one globally ordered lifecycle stage fact suitable for paged resume.
// A missing duration means the daemon could not measure the stage in one process invocation.
type Event struct {
	Sequence            uint64          `json:"sequence"`
	OperationID         string          `json:"operation_id"`
	Type                string          `json:"type"`
	Target              ResourceRef     `json:"target"`
	Resources           []ResourceRef   `json:"resources"`
	Stage               string          `json:"stage"`
	Result              string          `json:"result"`
	Reason              string          `json:"reason"`
	OccurredAt          time.Time       `json:"occurred_at"`
	DurationNanoseconds *int64          `json:"duration_ns,omitempty"`
	Generation          uint64          `json:"generation,omitempty"`
	ObservedGeneration  uint64          `json:"observed_generation,omitempty"`
	Details             json.RawMessage `json:"details,omitempty"`
}

// CreateSandboxRequest creates generation-one immutable Sandbox intent.
type CreateSandboxRequest struct {
	SandboxID string      `json:"sandbox_id"`
	Spec      SandboxSpec `json:"spec"`
}

// StopSandboxRequest carries no mutable policy; operation identity is supplied in the header.
type StopSandboxRequest struct {
	SandboxID string `json:"-"`
}

// DeleteSandboxRequest carries no mutable policy; deletion remains operation-scoped.
type DeleteSandboxRequest struct {
	SandboxID string `json:"-"`
}

// GetSandboxRequest identifies one Sandbox through its escaped HTTP path segment.
type GetSandboxRequest struct {
	SandboxID string `json:"-"`
}

// ListSandboxesRequest represents the unfiltered deterministic v1 Sandbox collection.
type ListSandboxesRequest struct{}

// CreateContainerRequest creates one Container/Attempt pair under a Ready Sandbox.
type CreateContainerRequest struct {
	SandboxID   string                   `json:"-"`
	ContainerID string                   `json:"container_id"`
	AttemptID   string                   `json:"attempt_id"`
	Process     ProcessSpec              `json:"process"`
	ImageDigest string                   `json:"image_digest,omitempty"`
	RootFS      string                   `json:"rootfs,omitempty"`
	RootfsView  *AttemptRootfsViewSpec   `json:"rootfs_view,omitempty"`
	Workspace   *WorkspaceAttachmentSpec `json:"workspace,omitempty"`
}

// StartContainerRequest carries no mutable execution input after immutable create.
type StartContainerRequest struct {
	ContainerID string `json:"-"`
}

// KillContainerRequest carries the complete explicit graceful policy used for one strongly verified wrapper action.
type KillContainerRequest struct {
	ContainerID string            `json:"-"`
	Policy      TerminationPolicy `json:"policy"`
}

// DeleteContainerRequest carries no mutable policy; teardown remains operation-scoped.
type DeleteContainerRequest struct {
	ContainerID string `json:"-"`
}

// GetContainerRequest identifies one Container through its escaped HTTP path segment.
type GetContainerRequest struct {
	ContainerID string `json:"-"`
}

// GetContainerFilesystemUsageRequest binds a path Container identity to an exact query-only Attempt identity.
type GetContainerFilesystemUsageRequest struct {
	ContainerID string `json:"-"`
	AttemptID   string `json:"-"`
}

// ListContainersRequest scopes deterministic Container listing to one Sandbox.
type ListContainersRequest struct {
	SandboxID string `json:"-"`
}

// ImportImageRequest imports one selected manifest from a daemon-configured OCI Image Layout.
type ImportImageRequest struct {
	LayoutID       string `json:"layout_id"`
	ManifestDigest string `json:"manifest_digest,omitempty"`
	Reference      string `json:"reference,omitempty"`
}

// EnsureImageRequest identifies one immutable digest for a side-effect-free local completeness check.
type EnsureImageRequest struct {
	Digest string `json:"-"`
}

// GetImageRequest selects either one immutable digest or one mutable reference without changing state.
type GetImageRequest struct {
	Digest    string `json:"-"`
	Reference string `json:"-"`
}

// ListImagesRequest carries deterministic digest pagination decoded by the transport.
type ListImagesRequest struct {
	AfterDigest string `json:"-"`
	Limit       int    `json:"-"`
}

// RemoveImageRequest selects either one reference mapping or one unreferenced digest for explicit deletion.
type RemoveImageRequest struct {
	Digest    string `json:"-"`
	Reference string `json:"-"`
}

// GetOperationRequest identifies one retained operation without creating a new operation.
type GetOperationRequest struct {
	OperationID string `json:"-"`
}

// ListEventsRequest is the decoded event paging position passed to the daemon service.
type ListEventsRequest struct {
	AfterSequence uint64 `json:"-"`
	Limit         int    `json:"-"`
}

// GetInfoRequest represents the side-effect-free daemon information lookup.
type GetInfoRequest struct{}

// GetStorageInfoRequest represents the side-effect-free managed-storage provenance lookup.
type GetStorageInfoRequest struct{}

// DaemonBuildIdentity reports immutable Go and VCS metadata read from the running daemon binary.
type DaemonBuildIdentity struct {
	Source            string `json:"source"`
	Unavailable       bool   `json:"unavailable"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
	GoVersion         string `json:"go_version,omitempty"`
	MainPath          string `json:"main_path,omitempty"`
	MainVersion       string `json:"main_version,omitempty"`
	MainSum           string `json:"main_sum,omitempty"`
	VCS               string `json:"vcs,omitempty"`
	VCSRevision       string `json:"vcs_revision,omitempty"`
	VCSTime           string `json:"vcs_time,omitempty"`
	VCSModified       *bool  `json:"vcs_modified,omitempty"`
}

// ManagedStorageDeviceIdentity reports the mount device number and its bounded, path-free model evidence.
type ManagedStorageDeviceIdentity struct {
	Major       uint32 `json:"major"`
	Minor       uint32 `json:"minor"`
	Model       string `json:"model"`
	ModelSource string `json:"model_source"`
}

// ManagedStorageLocationIdentity reports one configured root's path-free filesystem and device facts.
type ManagedStorageLocationIdentity struct {
	Filesystem         string                       `json:"filesystem"`
	MountOptions       []string                     `json:"mount_options"`
	SuperOptionsSHA256 string                       `json:"super_options_sha256"`
	Device             ManagedStorageDeviceIdentity `json:"device"`
}

// OCIManagedStorageIdentity binds an opaque layout ID to its path-free storage facts.
type OCIManagedStorageIdentity struct {
	LayoutID string                         `json:"layout_id"`
	Storage  ManagedStorageLocationIdentity `json:"storage"`
}

// ManagedStorageIdentity is the immutable daemon-startup provenance for the image root and configured OCI layouts.
type ManagedStorageIdentity struct {
	Source            string                          `json:"source"`
	Unavailable       bool                            `json:"unavailable"`
	UnavailableReason string                          `json:"unavailable_reason,omitempty"`
	ImageRoot         *ManagedStorageLocationIdentity `json:"image_root,omitempty"`
	OCILayouts        []OCIManagedStorageIdentity     `json:"oci_layouts,omitempty"`
}

// InfoResponse returns the daemon binary identity using the original v1 wire schema.
type InfoResponse struct {
	DaemonBuild DaemonBuildIdentity `json:"daemon_build"`
}

// StorageInfoResponse returns path-free daemon-observed managed-storage provenance.
type StorageInfoResponse struct {
	ManagedStorage ManagedStorageIdentity `json:"managed_storage"`
}

// SandboxResponse returns one authoritative Sandbox and an optional mutation operation.
type SandboxResponse struct {
	Sandbox   Sandbox    `json:"sandbox"`
	Operation *Operation `json:"operation,omitempty"`
}

// SandboxListResponse returns a deterministic snapshot of all Sandboxes.
type SandboxListResponse struct {
	Sandboxes []Sandbox `json:"sandboxes"`
}

// ContainerResponse returns one Container/Attempt projection and an optional mutation operation.
type ContainerResponse struct {
	Container Container  `json:"container"`
	Operation *Operation `json:"operation,omitempty"`
}

// ContainerListResponse returns deterministic Container order within one Sandbox.
type ContainerListResponse struct {
	Containers []Container `json:"containers"`
}

// ContainerFilesystemUsageResponse returns path-free usage and mount evidence for one exact Image-backed Attempt.
type ContainerFilesystemUsageResponse struct {
	ContainerID          string                          `json:"container_id"`
	AttemptID            string                          `json:"attempt_id"`
	ImageDigest          string                          `json:"image_digest"`
	FilesystemInstanceID string                          `json:"filesystem_instance_id"`
	ContainerPhase       string                          `json:"container_phase"`
	Usage                ContainerFilesystemUsage        `json:"usage"`
	MountProfile         ContainerFilesystemMountProfile `json:"mount_profile"`
}

// ImageResponse returns one authoritative Image and an optional mutation operation.
type ImageResponse struct {
	Image     Image           `json:"image"`
	Inventory *ImageInventory `json:"inventory,omitempty"`
	Operation *Operation      `json:"operation,omitempty"`
}

// ImageListResponse returns one deterministic digest page and its exclusive continuation key.
type ImageListResponse struct {
	Images          []Image `json:"images"`
	NextAfterDigest string  `json:"next_after_digest,omitempty"`
	HasMore         bool    `json:"has_more"`
}

// OperationResponse returns a mutation result or direct operation lookup.
type OperationResponse struct {
	Operation Operation `json:"operation"`
}

// ResumeToken is an opaque v1 event position returned by the server.
type ResumeToken string

// EventListResponse returns an ordered page and the token needed to resume without overlap.
type EventListResponse struct {
	Events          []Event     `json:"events"`
	NextResumeToken ResumeToken `json:"next_resume_token,omitempty"`
	HasMore         bool        `json:"has_more"`
}

// LogFrame is one durable stdout or stderr append bound to an exact Container/Attempt pair.
// Payload uses Go JSON's standard base64 representation and exposes no host path or descriptor.
type LogFrame struct {
	ContainerID   string `json:"container_id"`
	AttemptID     string `json:"attempt_id"`
	Stream        string `json:"stream"`
	Cursor        uint64 `json:"cursor"`
	Sequence      uint64 `json:"sequence"`
	Payload       []byte `json:"payload"`
	PayloadSHA256 string `json:"payload_sha256"`
}

// LogCursor is an opaque position bound to one Container/Attempt log identity.
type LogCursor string

// ListLogsRequest is the decoded identity and paging position passed to the daemon service.
type ListLogsRequest struct {
	ContainerID string `json:"-"`
	AttemptID   string `json:"-"`
	AfterCursor uint64 `json:"-"`
	Limit       int    `json:"-"`
}

// LogListResponse returns ordered output frames and an identity-bound cursor for resuming.
type LogListResponse struct {
	Frames     []LogFrame `json:"frames"`
	NextCursor LogCursor  `json:"next_cursor,omitempty"`
	HasMore    bool       `json:"has_more"`
}
