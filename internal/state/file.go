package state

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
)

// CurrentFileSchemaVersion is the envelope written by FileStore. Read-only
// evidence consumers use it to reject history requiring migration by the writer.
const CurrentFileSchemaVersion = currentFileSchemaVersion

const (
	// legacyEventSchemaVersionV1 is the mandatory-duration event contract
	// embedded in FileStore schemas v1 and v2.
	legacyEventSchemaVersionV1 uint32 = 1
	// fileSchemaVersionV1 identifies the complete on-disk transaction envelope,
	// retained only for explicit migration of pre-retention snapshots.
	fileSchemaVersionV1 uint32 = 1
	// fileSchemaVersionV2 adds bounded operation/event retention metadata while
	// leaving embedded resource and operation record schemas unchanged.
	fileSchemaVersionV2 uint32 = 2
	// fileSchemaVersionV3 migrates legacy event duration zero placeholders to
	// unavailable evidence and adopts the independent event schema version.
	fileSchemaVersionV3 uint32 = 3
	// fileSchemaVersionV4 adds the non-nil ordered Image record collection while
	// preserving all v3 retention and independent event-schema semantics.
	fileSchemaVersionV4 uint32 = 4
	// fileSchemaVersionV5 enables image-backed Container specs plus their
	// snapshot, OverlayFS, and bundle ownership/recovery vocabulary. Its JSON
	// field set is intentionally identical to v4; the version changes which
	// already-decodable values are valid.
	fileSchemaVersionV5 uint32 = 5
	// fileSchemaVersionV6 adds the non-nil ordered network-allocation collection
	// and enables bridge intent/status plus M4C network ownership vocabulary.
	fileSchemaVersionV6 uint32 = 6
	// fileSchemaVersionV7 adds an optional original create binding and exact
	// failed-create rollback proof to ContainerAttempt records. Older schemas
	// derive only uniquely verifiable active create bindings and never infer a
	// completed rollback proof or deletion authority.
	fileSchemaVersionV7 uint32 = 7
	// fileSchemaVersionV8 replaces the ambiguous generic port-mapping field with
	// separate control/preview publications and an exact default-deny egress
	// allowlist. Earlier snapshots may migrate only when they contain no legacy
	// generic port mapping, avoiding an implicit permission upgrade.
	fileSchemaVersionV8 uint32 = 8
	// fileSchemaVersionV9 enables explicit fixed execution-security intent.
	// Historical nil policies retain their unrestricted semantics and digests.
	fileSchemaVersionV9 uint32 = 9
	// fileSchemaVersionV10 adds immutable rootfs-view intent without defaulting historical Attempts to new mounts.
	fileSchemaVersionV10 uint32 = 10
	// fileSchemaVersionV11 adds independent Workspace data and exclusive attachment journals.
	fileSchemaVersionV11 uint32 = 11
	// fileSchemaVersionV12 adds pre-effect namespace authority and independently durable Workspace cleanup observations.
	fileSchemaVersionV12 uint32 = 12
	// fileSchemaVersionV13 adds explicit encoded output-spool policy without changing legacy nil intent.
	fileSchemaVersionV13 uint32 = 13
	// fileSchemaVersionV14 adds immutable Attempt wall-time intent, without timer or outcome evidence.
	fileSchemaVersionV14 uint32 = 14
	// fileSchemaVersionV15 adds final wall-time outcome evidence bound to immutable Attempt intent.
	fileSchemaVersionV15 uint32 = 15
	// fileSchemaVersionV16 adds explicit managed I/O policy and immutable pre-effect evidence.
	fileSchemaVersionV16 uint32 = 16
	// fileSchemaVersionV17 adds immutable Executor admission and permanent Sandbox identity reservations.
	fileSchemaVersionV17 uint32 = 17
	// fileSchemaVersionV18 adds same-instance Executor I/O observations.
	fileSchemaVersionV18 uint32 = 18
	// currentFileSchemaVersion is written by every new or migrated snapshot.
	// fileSchemaVersionV19 binds quota-backed Workspace sources to their allocator originals.
	fileSchemaVersionV19 uint32 = 19

	currentFileSchemaVersion = fileSchemaVersionV19
	// MaxEnvelopeBytes bounds startup allocation and every encoded state commit;
	// oversized state fails closed before JSON decoding or atomic replacement.
	MaxEnvelopeBytes int64 = 64 << 20
	// filePermission restricts durable lifecycle metadata to the daemon owner.
	filePermission os.FileMode = 0o600
	// fileLockSuffix identifies the stable lock anchored in the state directory's
	// parent so replacing the final directory cannot create a second lock domain.
	fileLockSuffix = ".state.lock"
	// temporaryNameAttempts bounds collision retries without weakening the
	// O_EXCL creation contract used for directory-relative state snapshots.
	temporaryNameAttempts = 128
)

// fileIdentity is the immutable filesystem identity retained across path
// checks so a same-name replacement cannot silently become daemon state.
type fileIdentity struct {
	device uint64
	inode  uint64
}

// fileEnvelope is the checksummed top-level disk format. Payload remains a
// pointer so strict loading can distinguish a missing payload from an empty one.
type fileEnvelope struct {
	SchemaVersion uint32       `json:"schema_version"`
	Payload       *filePayload `json:"payload"`
	PayloadSHA256 string       `json:"payload_sha256"`
}

// filePayload serializes the full Store commit unit as ordered arrays, allowing
// strict recovery to detect duplicate durable identities instead of map overwrite.
type filePayload struct {
	ExecutorIdentityLeases        []ExecutorIdentityLease     `json:"executor_identity_leases"`
	executorIdentityLeasesPresent bool                        `json:"-"`
	executorPresent               bool                        `json:"-"`
	Sandboxes                     []SandboxRecord             `json:"sandboxes"`
	ContainerAttempts             []ContainerAttemptRecord    `json:"container_attempts"`
	Images                        []ImageRecord               `json:"images"`
	NetworkAllocations            []NetworkAllocationRecord   `json:"network_allocations"`
	Workspaces                    []WorkspaceRecord           `json:"workspaces"`
	WorkspaceAttachments          []WorkspaceAttachmentRecord `json:"workspace_attachments"`
	Operations                    []OperationRecord           `json:"operations"`
	Events                        []operation.Event           `json:"events"`
	LastEventSequence             EventSequence               `json:"last_event_sequence"`
	FirstEventSequence            EventSequence               `json:"first_event_sequence,omitempty"`
	TerminalOperationSequences    []terminalOperationSequence `json:"terminal_operation_sequences,omitempty"`
	LastTerminalOperationSequence uint64                      `json:"last_terminal_operation_sequence,omitempty"`
	RetiredOperations             []retiredOperation          `json:"retired_operations,omitempty"`
	imagesPresent                 bool                        `json:"-"`
	networkAllocationsPresent     bool                        `json:"-"`
	m4cSandboxFieldsPresent       bool                        `json:"-"`
	m4cPolicyFieldsPresent        bool                        `json:"-"`
	executionSecurityPresent      bool                        `json:"-"`
	rootfsViewPresent             bool                        `json:"-"`
	workspacesPresent             bool                        `json:"-"`
	workspaceAttachmentsPresent   bool                        `json:"-"`
	workspaceVocabularyPresent    bool                        `json:"-"`
	wallTimePresent               bool                        `json:"-"`
	wallTimeResultPresent         bool                        `json:"-"`
	outputQuotaPresent            bool                        `json:"-"`
	workspaceKernelPresent        bool                        `json:"-"`
	ioPresent                     bool                        `json:"-"`
}

// UnmarshalJSON preserves milestone field presence while using the repository's
// strict decoder for duplicate and unknown members, including optional rootfs-view vocabulary, throughout the payload.
func (p *filePayload) UnmarshalJSON(encoded []byte) error {
	type wirePayload filePayload
	var wire wirePayload
	if err := strictjson.Decode(encoded, &wire); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		return err
	}
	*p = filePayload(wire)
	_, p.executorIdentityLeasesPresent = fields["executor_identity_leases"]
	var executorErr error
	p.executorPresent, executorErr = payloadWireUsesExecutor(fields)
	if executorErr != nil {
		return executorErr
	}
	_, p.imagesPresent = fields["images"]
	_, p.networkAllocationsPresent = fields["network_allocations"]
	p.m4cSandboxFieldsPresent = sandboxWireUsesM4CFields(fields["sandboxes"])
	p.m4cPolicyFieldsPresent = payloadWireUsesM4CPolicyFields(fields)
	p.executionSecurityPresent = payloadWireUsesExecutionSecurity(fields)
	p.rootfsViewPresent = payloadWireUsesRootfsView(fields)
	_, p.workspacesPresent = fields["workspaces"]
	_, p.workspaceAttachmentsPresent = fields["workspace_attachments"]
	p.workspaceVocabularyPresent = payloadWireUsesWorkspace(fields)
	p.workspaceKernelPresent = payloadWireUsesWorkspaceKernel(fields)
	p.wallTimePresent = payloadWireUsesWallTime(fields)
	p.wallTimeResultPresent = payloadWireUsesWallTimeResult(fields)
	p.outputQuotaPresent = payloadWireUsesOutputQuota(fields)
	p.ioPresent = payloadWireUsesIO(fields)
	return nil
}

// legacyFilePayload is the exact v1-v3 JSON field vocabulary used to verify
// historical checksums without injecting the v4 images member into old bytes.
type legacyFilePayload struct {
	Sandboxes                     []legacySandboxRecord          `json:"sandboxes"`
	ContainerAttempts             []legacyContainerAttemptRecord `json:"container_attempts"`
	Operations                    []OperationRecord              `json:"operations"`
	Events                        []operation.Event              `json:"events"`
	LastEventSequence             EventSequence                  `json:"last_event_sequence"`
	FirstEventSequence            EventSequence                  `json:"first_event_sequence,omitempty"`
	TerminalOperationSequences    []terminalOperationSequence    `json:"terminal_operation_sequences,omitempty"`
	LastTerminalOperationSequence uint64                         `json:"last_terminal_operation_sequence,omitempty"`
	RetiredOperations             []retiredOperation             `json:"retired_operations,omitempty"`
}

// imageFilePayload is the exact v4-v5 top-level vocabulary. Its Sandbox
// projection also removes nested M4C fields before historical checksum work.
type imageFilePayload struct {
	Sandboxes                     []legacySandboxRecord          `json:"sandboxes"`
	ContainerAttempts             []legacyContainerAttemptRecord `json:"container_attempts"`
	Images                        []ImageRecord                  `json:"images"`
	Operations                    []OperationRecord              `json:"operations"`
	Events                        []operation.Event              `json:"events"`
	LastEventSequence             EventSequence                  `json:"last_event_sequence"`
	FirstEventSequence            EventSequence                  `json:"first_event_sequence,omitempty"`
	TerminalOperationSequences    []terminalOperationSequence    `json:"terminal_operation_sequences,omitempty"`
	LastTerminalOperationSequence uint64                         `json:"last_terminal_operation_sequence,omitempty"`
	RetiredOperations             []retiredOperation             `json:"retired_operations,omitempty"`
}

// networkFilePayload is the exact v6 top-level and nested field vocabulary;
// unlike v7 it cannot carry failed-create rollback deletion authority.
type networkFilePayload struct {
	Sandboxes                     []SandboxRecord                `json:"sandboxes"`
	ContainerAttempts             []legacyContainerAttemptRecord `json:"container_attempts"`
	Images                        []ImageRecord                  `json:"images"`
	NetworkAllocations            []NetworkAllocationRecord      `json:"network_allocations"`
	Operations                    []OperationRecord              `json:"operations"`
	Events                        []operation.Event              `json:"events"`
	LastEventSequence             EventSequence                  `json:"last_event_sequence"`
	FirstEventSequence            EventSequence                  `json:"first_event_sequence,omitempty"`
	TerminalOperationSequences    []terminalOperationSequence    `json:"terminal_operation_sequences,omitempty"`
	LastTerminalOperationSequence uint64                         `json:"last_terminal_operation_sequence,omitempty"`
	RetiredOperations             []retiredOperation             `json:"retired_operations,omitempty"`
}

// legacyContainerAttemptRecord reproduces the Container/Attempt envelope
// written through file schema v6, before exact rollback-proof pinning existed.
type legacyContainerAttemptRecord struct {
	SchemaVersion    SchemaVersion           `json:"schema_version"`
	Revision         Revision                `json:"revision"`
	ContainerAttempt domain.ContainerAttempt `json:"container_attempt"`
	HostResources    []ownership.Receipt     `json:"host_resources,omitempty"`
}

// legacySandboxRecord reproduces the pre-M4C Sandbox JSON field set while
// retaining the state envelope and host inventory ordering used on disk.
type legacySandboxRecord struct {
	SchemaVersion SchemaVersion       `json:"schema_version"`
	Revision      Revision            `json:"revision"`
	Sandbox       legacySandbox       `json:"sandbox"`
	HostResources []ownership.Receipt `json:"host_resources,omitempty"`
}

// legacySandbox reproduces the aggregate shape written through schema v5.
type legacySandbox struct {
	SchemaVersion uint32              `json:"schema_version"`
	ID            domain.SandboxID    `json:"id"`
	Spec          legacySandboxSpec   `json:"spec"`
	Status        legacySandboxStatus `json:"status"`
}

// legacySandboxSpec omits RequestedAddress and PortMappings, which first
// became valid bridge intent in file schema v6.
type legacySandboxSpec struct {
	Hostname  string              `json:"hostname,omitempty"`
	DNS       []string            `json:"dns,omitempty"`
	Labels    map[string]string   `json:"labels,omitempty"`
	Network   legacyNetworkIntent `json:"network"`
	Resources domain.Resources    `json:"resources"`
}

// legacyNetworkIntent is the exact pre-M4C persisted network intent shape.
type legacyNetworkIntent struct {
	Mode        string   `json:"mode,omitempty"`
	Attachments []string `json:"attachments,omitempty"`
}

// legacySandboxStatus omits the M4C public network projection while retaining
// every earlier lifecycle field in its historical JSON order.
type legacySandboxStatus struct {
	Phase              domain.SandboxPhase         `json:"phase"`
	Generation         domain.Generation           `json:"generation"`
	ObservedGeneration domain.Generation           `json:"observed_generation"`
	Conditions         []domain.Condition          `json:"conditions,omitempty"`
	CurrentContainerID *domain.ContainerID         `json:"current_container_id,omitempty"`
	CurrentAttemptID   *domain.AttemptID           `json:"current_attempt_id,omitempty"`
	LastObservation    domain.LifecycleObservation `json:"last_observation"`
}

// sandboxWireUsesM4CFields detects explicit nested members that would be lost
// when schema v1-v5 checksums project decoded Sandboxes onto their old wire.
func sandboxWireUsesM4CFields(encoded json.RawMessage) bool {
	if len(encoded) == 0 {
		return false
	}
	var records []struct {
		Sandbox json.RawMessage `json:"sandbox"`
	}
	if err := json.Unmarshal(encoded, &records); err != nil {
		return true
	}
	for _, record := range records {
		var sandboxFields map[string]json.RawMessage
		if err := json.Unmarshal(record.Sandbox, &sandboxFields); err != nil {
			return true
		}
		var statusFields map[string]json.RawMessage
		if err := json.Unmarshal(sandboxFields["status"], &statusFields); err != nil {
			return true
		}
		if _, exists := statusFields["network"]; exists {
			return true
		}
		var specFields map[string]json.RawMessage
		if err := json.Unmarshal(sandboxFields["spec"], &specFields); err != nil {
			return true
		}
		var networkFields map[string]json.RawMessage
		if err := json.Unmarshal(specFields["network"], &networkFields); err != nil {
			return true
		}
		if _, exists := networkFields["requested_address"]; exists {
			return true
		}
		if _, exists := networkFields["port_mappings"]; exists {
			return true
		}
		if rawObjectHasAny(networkFields, "control_port_mappings", "preview_port_mappings", "egress_allowlist") {
			return true
		}
	}
	return false
}

// payloadWireUsesM4CPolicyFields detects even explicit empty v8 policy members
// before historical snapshots can be migrated under a newer permission model.
func payloadWireUsesM4CPolicyFields(fields map[string]json.RawMessage) bool {
	var sandboxes []struct {
		Sandbox struct {
			Spec struct {
				Network map[string]json.RawMessage `json:"network"`
			} `json:"spec"`
			Status struct {
				Network struct {
					Attachments []map[string]json.RawMessage `json:"attachments"`
				} `json:"network"`
			} `json:"status"`
		} `json:"sandbox"`
	}
	if encoded := fields["sandboxes"]; len(encoded) != 0 {
		if err := json.Unmarshal(encoded, &sandboxes); err != nil {
			return true
		}
		for _, record := range sandboxes {
			if rawObjectHasAny(record.Sandbox.Spec.Network, "control_port_mappings", "preview_port_mappings", "egress_allowlist") {
				return true
			}
			for _, attachment := range record.Sandbox.Status.Network.Attachments {
				if rawObjectHasAny(attachment, "control_port_mappings", "preview_port_mappings", "egress_allowlist") {
					return true
				}
			}
		}
	}
	var allocations []map[string]json.RawMessage
	if encoded := fields["network_allocations"]; len(encoded) != 0 {
		if err := json.Unmarshal(encoded, &allocations); err != nil {
			return true
		}
		for _, allocation := range allocations {
			if rawObjectHasAny(allocation, "control_port_mappings", "preview_port_mappings", "egress_allowlist") {
				return true
			}
		}
	}
	return false
}

// rawObjectHasAny reports whether an already decoded JSON object explicitly
// contains at least one member from a closed schema vocabulary.
func rawObjectHasAny(fields map[string]json.RawMessage, names ...string) bool {
	for _, name := range names {
		if _, exists := fields[name]; exists {
			return true
		}
	}
	return false
}

// terminalOperationSequence serializes full terminal operation replay order as
// an array so duplicate IDs can be rejected instead of overwritten on load.
type terminalOperationSequence struct {
	OperationID operation.OperationID `json:"operation_id"`
	Sequence    uint64                `json:"sequence"`
}

// historicalGenerationState tracks generation monotonicity within one retained
// target incarnation and permits a reset only after a successful delete boundary.
type historicalGenerationState struct {
	Generation         uint64
	ObservedGeneration uint64
	Deleted            bool
}

// filePrimitives isolates the write, sync, and rename commit boundary so fault
// tests can inject deterministic storage failures without altering production defaults.
type filePrimitives struct {
	mkdirAll      func(string, os.FileMode) error
	lstat         func(string) (os.FileInfo, error)
	ownerUID      func(string, os.FileInfo) (uint32, error)
	effectiveUID  func() uint32
	chmodFile     func(*os.File, os.FileMode) error
	writeFile     func(*os.File, []byte) error
	syncFile      func(*os.File) error
	closeFile     func(*os.File) error
	renameAt      func(*os.File, string, string) error
	openDirectory func(string) (*os.File, error)
	syncDirectory func(*os.File) error
	removeAt      func(*os.File, string) error
}

// FileStore is the production single-daemon Store. Each successful Update is
// one checksummed atomic file replacement completed before in-memory visibility;
// a post-rename durability error poisons the instance until Close and reopen.
// FileStore owns mutexes and descriptors and must not be copied by value.
type FileStore struct {
	mu              sync.RWMutex
	data            memoryData
	path            string
	directoryPath   string
	stateName       string
	lockPath        string
	stateIdentity   fileIdentity
	files           filePrimitives
	directoryHandle *os.File
	lockHandle      *os.File
	retention       RetentionPolicy
	poisoned        error
	closed          bool
	discovery       *fileStoreDiscovery
}

var _ Store = (*FileStore)(nil)
var _ io.Closer = (*FileStore)(nil)

// NewFileStore opens or creates one owner-only durable state file and holds its
// exclusive daemon lock until Close. Existing content is never repaired implicitly.
func NewFileStore(path string) (*FileStore, error) {
	return newFileStoreWithRetentionAndPrimitives(path, DefaultRetentionPolicy(), defaultFilePrimitives())
}

// NewFileStoreWithRetention opens production durability machinery with an
// explicit bounded policy, primarily for focused compaction and restart tests.
func NewFileStoreWithRetention(path string, policy RetentionPolicy) (*FileStore, error) {
	return newFileStoreWithRetentionAndPrimitives(path, policy, defaultFilePrimitives())
}

// defaultFilePrimitives binds FileStore durability operations to the operating
// system; test-only constructors may replace individual functions explicitly.
func defaultFilePrimitives() filePrimitives {
	return filePrimitives{
		mkdirAll:      os.MkdirAll,
		lstat:         os.Lstat,
		ownerUID:      ownerUIDFromFileInfo,
		effectiveUID:  currentEffectiveUID,
		chmodFile:     (*os.File).Chmod,
		writeFile:     writeEntireFile,
		syncFile:      (*os.File).Sync,
		closeFile:     (*os.File).Close,
		renameAt:      renameStateFileAt,
		openDirectory: openDirectoryNoFollow,
		syncDirectory: (*os.File).Sync,
		removeAt:      removeStateFileAt,
	}
}

// validateFilePrimitives rejects an incomplete fault-injection seam before any
// filesystem mutation, preventing a nil function from creating ambiguous state.
func validateFilePrimitives(files filePrimitives) error {
	if files.mkdirAll == nil || files.lstat == nil || files.ownerUID == nil ||
		files.effectiveUID == nil || files.chmodFile == nil || files.writeFile == nil ||
		files.syncFile == nil || files.closeFile == nil || files.renameAt == nil ||
		files.openDirectory == nil || files.syncDirectory == nil || files.removeAt == nil {
		return fmt.Errorf("incomplete file primitives: %w", ErrInvalidRecord)
	}
	return nil
}

// newFileStoreWithPrimitives constructs a FileStore through injectable storage
// operations; production callers use NewFileStore and tests use this fault seam.
func newFileStoreWithPrimitives(path string, files filePrimitives) (*FileStore, error) {
	return newFileStoreWithRetentionAndPrimitives(path, DefaultRetentionPolicy(), files)
}

// newFileStoreWithRetentionAndPrimitives combines deterministic retention and
// fault-injectable storage while preserving the production constructor path.
func newFileStoreWithRetentionAndPrimitives(path string, policy RetentionPolicy, files filePrimitives) (*FileStore, error) {
	if err := validateFilePrimitives(files); err != nil {
		return nil, err
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("state file path is empty: %w", ErrInvalidRecord)
	}
	absolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("resolve state file path: %w", err)
	}
	directoryPath := filepath.Dir(absolute)
	if err := ensureStateDirectory(directoryPath, files); err != nil {
		return nil, err
	}
	lockPath := stateLockPath(absolute)
	lockHandle, err := acquireStateFileLock(lockPath, absolute, files)
	if err != nil {
		return nil, err
	}
	directoryHandle, err := openLockedStateDirectory(directoryPath, absolute, files)
	if err != nil {
		return nil, errors.Join(err, releaseStateFileLock(lockHandle))
	}
	stateName := filepath.Base(absolute)
	data, stateIdentity, exists, loadedSchema, err := loadFileData(directoryHandle, stateName, absolute, files)
	if err != nil {
		return nil, errors.Join(err, releaseLockedStateDirectory(directoryHandle), releaseStateFileLock(lockHandle))
	}
	if !exists {
		var renamed bool
		stateIdentity, renamed, err = persistFileData(directoryHandle, stateName, absolute, data, files)
		persistErr := err
		if persistErr != nil {
			if renamed {
				persistErr = errors.Join(ErrDurabilityUncertain, persistErr)
			}
			return nil, errors.Join(
				fmt.Errorf("initialize state file: %w", persistErr),
				releaseLockedStateDirectory(directoryHandle),
				releaseStateFileLock(lockHandle),
			)
		}
	} else {
		changed, retentionErr := data.applyRetention(policy)
		if retentionErr != nil {
			return nil, errors.Join(retentionErr, releaseLockedStateDirectory(directoryHandle), releaseStateFileLock(lockHandle))
		}
		if validationErr := data.validate(); validationErr != nil {
			return nil, errors.Join(validationErr, releaseLockedStateDirectory(directoryHandle), releaseStateFileLock(lockHandle))
		}
		persisted := false
		if changed || loadedSchema != currentFileSchemaVersion {
			var renamed bool
			stateIdentity, renamed, err = persistFileData(directoryHandle, stateName, absolute, data, files)
			if err != nil {
				if renamed {
					err = errors.Join(ErrDurabilityUncertain, err)
				}
				return nil, errors.Join(fmt.Errorf("migrate retained state: %w", err), releaseLockedStateDirectory(directoryHandle), releaseStateFileLock(lockHandle))
			}
			persisted = true
		}
		if !persisted {
			if syncErr := syncOpenStateDirectory(directoryHandle, files); syncErr != nil {
				uncertain := errors.Join(ErrDurabilityUncertain, fmt.Errorf("confirm existing state directory durability: %w", syncErr))
				return nil, errors.Join(uncertain, releaseLockedStateDirectory(directoryHandle), releaseStateFileLock(lockHandle))
			}
		}
	}
	store := &FileStore{
		data:            data,
		path:            absolute,
		directoryPath:   directoryPath,
		stateName:       stateName,
		lockPath:        lockPath,
		stateIdentity:   stateIdentity,
		files:           files,
		directoryHandle: directoryHandle,
		lockHandle:      lockHandle,
		retention:       policy,
	}
	if err := store.validateFilesystemIdentity(); err != nil {
		return nil, errors.Join(err, releaseLockedStateDirectory(directoryHandle), releaseStateFileLock(lockHandle))
	}
	return store, nil
}

// stateLockPath derives a stable lock in the final directory's parent; that
// anchor survives replacement of the directory containing the state file.
func stateLockPath(statePath string) string {
	directory := filepath.Dir(statePath)
	directoryName := filepath.Base(directory)
	if directory == string(filepath.Separator) {
		directoryName = "root"
	}
	if len(directoryName) > 48 {
		directoryName = directoryName[:48]
	}
	digest := sha256.Sum256([]byte(statePath))
	name := fmt.Sprintf(".%s-%s%s", directoryName, hex.EncodeToString(digest[:]), fileLockSuffix)
	return filepath.Join(filepath.Dir(directory), name)
}

// acquireStateFileLock opens, verifies, locks, and re-verifies the stable
// anchor so a symlink, foreign owner, or open-versus-path inode swap fails closed.
func acquireStateFileLock(lockPath, statePath string, files filePrimitives) (*os.File, error) {
	fd, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, uint32(filePermission))
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("state lock %q is a symlink: %w", lockPath, ErrInvalidRecord)
		}
		return nil, fmt.Errorf("open state lock %q: %w", lockPath, err)
	}
	handle := os.NewFile(uintptr(fd), lockPath)
	info, err := handle.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("inspect state lock %q: %w", lockPath, err), handle.Close())
	}
	if err := validateOwnedRegularFile(lockPath, info, files); err != nil {
		return nil, errors.Join(
			err,
			handle.Close(),
		)
	}
	if err := validatePathMatchesHandle(lockPath, handle, files); err != nil {
		return nil, errors.Join(err, handle.Close())
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		closeErr := handle.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, errors.Join(fmt.Errorf("lock state path %q: %w", statePath, ErrFileStoreLocked), closeErr)
		}
		return nil, errors.Join(fmt.Errorf("lock state path %q: %w", statePath, err), closeErr)
	}
	if err := validatePathMatchesHandle(lockPath, handle, files); err != nil {
		return nil, errors.Join(err, releaseStateFileLock(handle))
	}
	return handle, nil
}

// releaseStateFileLock unlocks and closes the stable lock inode without
// unlinking it, avoiding a split-lock race with a concurrently opening daemon.
func releaseStateFileLock(handle *os.File) error {
	if handle == nil {
		return nil
	}
	unlockErr := unix.Flock(int(handle.Fd()), unix.LOCK_UN)
	closeErr := handle.Close()
	if unlockErr != nil {
		unlockErr = fmt.Errorf("unlock state file: %w", unlockErr)
	}
	if closeErr != nil {
		closeErr = fmt.Errorf("close state lock: %w", closeErr)
	}
	return errors.Join(unlockErr, closeErr)
}

// openLockedStateDirectory holds the final directory inode and an advisory
// directory lock, then proves the canonical path still names that exact inode.
func openLockedStateDirectory(directory, statePath string, files filePrimitives) (*os.File, error) {
	handle, err := files.openDirectory(directory)
	if err != nil {
		return nil, fmt.Errorf("open state directory %q: %w", directory, err)
	}
	info, err := handle.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("inspect state directory %q: %w", directory, err), handle.Close())
	}
	if err := validateOwnedDirectory(directory, info, true, files); err != nil {
		return nil, errors.Join(err, handle.Close())
	}
	if err := unix.Flock(int(handle.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		closeErr := handle.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, errors.Join(fmt.Errorf("lock state directory for %q: %w", statePath, ErrFileStoreLocked), closeErr)
		}
		return nil, errors.Join(fmt.Errorf("lock state directory for %q: %w", statePath, err), closeErr)
	}
	if err := validatePathMatchesHandle(directory, handle, files); err != nil {
		return nil, errors.Join(err, releaseLockedStateDirectory(handle))
	}
	return handle, nil
}

// releaseLockedStateDirectory releases the inode-level lock and directory
// descriptor retained by FileStore; the directory itself is never removed.
func releaseLockedStateDirectory(handle *os.File) error {
	if handle == nil {
		return nil
	}
	unlockErr := unix.Flock(int(handle.Fd()), unix.LOCK_UN)
	closeErr := handle.Close()
	if unlockErr != nil {
		unlockErr = fmt.Errorf("unlock state directory: %w", unlockErr)
	}
	if closeErr != nil {
		closeErr = fmt.Errorf("close state directory: %w", closeErr)
	}
	return errors.Join(unlockErr, closeErr)
}

// ensureStateDirectory creates the selected parent, durably records each newly
// created path component, and rejects an unsafe final storage directory.
func ensureStateDirectory(directory string, files filePrimitives) error {
	missing, err := missingDirectoryChain(directory, files)
	if err != nil {
		return err
	}
	existing := directory
	if len(missing) > 0 {
		existing = filepath.Dir(missing[len(missing)-1])
	}
	if err := validateStateDirectoryTree(existing, files); err != nil {
		return err
	}
	if err := files.mkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create state directory %q: %w", directory, err)
	}
	if err := validateStateDirectoryTree(directory, files); err != nil {
		return err
	}
	for _, created := range missing {
		if err := syncStateDirectory(filepath.Dir(created), files); err != nil {
			return fmt.Errorf("persist state directory %q: %w", created, err)
		}
	}
	return nil
}

// validateStateDirectoryTree rejects symlinks, foreign-owned mutable ancestors,
// and any group/world-writable component before a pathname is trusted.
func validateStateDirectoryTree(directory string, files filePrimitives) error {
	paths, err := absoluteDirectoryChain(directory)
	if err != nil {
		return err
	}
	for index, path := range paths {
		info, err := files.lstat(path)
		if err != nil {
			return fmt.Errorf("inspect state directory component %q: %w", path, err)
		}
		if err := validateOwnedDirectory(path, info, index == len(paths)-1, files); err != nil {
			return err
		}
	}
	return nil
}

// absoluteDirectoryChain expands one Linux absolute directory from the root to
// its final component so every traversal boundary receives the same validation.
func absoluteDirectoryChain(directory string) ([]string, error) {
	clean := filepath.Clean(directory)
	if !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("state directory %q is not absolute: %w", directory, ErrInvalidRecord)
	}
	paths := []string{string(filepath.Separator)}
	if clean == string(filepath.Separator) {
		return paths, nil
	}
	current := string(filepath.Separator)
	for _, component := range strings.Split(strings.TrimPrefix(clean, string(filepath.Separator)), string(filepath.Separator)) {
		current = filepath.Join(current, component)
		paths = append(paths, current)
	}
	return paths, nil
}

// missingDirectoryChain lists absent path components from deepest to shallowest
// so syncing each parent after MkdirAll durably links the complete new hierarchy.
func missingDirectoryChain(directory string, files filePrimitives) ([]string, error) {
	var missing []string
	current := filepath.Clean(directory)
	for {
		_, err := files.lstat(current)
		if err == nil {
			return missing, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("inspect state directory ancestor %q: %w", current, err)
		}
		missing = append(missing, current)
		parent := filepath.Dir(current)
		if parent == current {
			return nil, fmt.Errorf("no existing ancestor for state directory %q: %w", directory, ErrInvalidRecord)
		}
		current = parent
	}
}

// currentEffectiveUID captures the kernel identity whose exclusive ownership
// is required for the final state directory, state file, and lock anchor.
func currentEffectiveUID() uint32 {
	return uint32(os.Geteuid())
}

// ownerUIDFromFileInfo extracts Linux st_uid without trusting path text or
// permission bits; tests replace this seam to model a foreign owner safely.
func ownerUIDFromFileInfo(path string, info os.FileInfo) (uint32, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return 0, fmt.Errorf("filesystem metadata for %q has no Linux stat owner: %w", path, ErrInvalidRecord)
	}
	return stat.Uid, nil
}

// identityFromFileInfo extracts the device/inode pair used to reject same-name
// replacements after a descriptor has already been opened and validated.
func identityFromFileInfo(path string, info os.FileInfo) (fileIdentity, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return fileIdentity{}, fmt.Errorf("filesystem metadata for %q has no Linux identity: %w", path, ErrInvalidRecord)
	}
	return fileIdentity{device: uint64(stat.Dev), inode: stat.Ino}, nil
}

// validateOwnedDirectory enforces traversal safety for every state ancestor;
// the final directory must be owned by euid, while a non-root test process may
// traverse root-owned non-writable system ancestors such as / and /home.
func validateOwnedDirectory(path string, info os.FileInfo, final bool, files filePrimitives) error {
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state directory component %q is not a real directory: %w", path, ErrInvalidRecord)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("state directory component %q is group/world writable (%#o): %w", path, info.Mode().Perm(), ErrInvalidRecord)
	}
	owner, err := files.ownerUID(path, info)
	if err != nil {
		return err
	}
	effective := files.effectiveUID()
	trustedRootAncestor := !final && effective != 0 && owner == 0
	if owner != effective && !trustedRootAncestor {
		return fmt.Errorf("state directory component %q owner uid is %d, want euid %d: %w", path, owner, effective, ErrInvalidRecord)
	}
	return nil
}

// validateOwnedRegularFile requires an exact euid-owned 0600 regular inode for
// durable state and locks, including when a rootful daemon can read foreign files.
func validateOwnedRegularFile(path string, info os.FileInfo, files filePrimitives) error {
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state file %q is not a regular file: %w", path, ErrInvalidRecord)
	}
	if info.Mode().Perm() != filePermission {
		return fmt.Errorf("state file %q permissions are %#o, want %#o: %w", path, info.Mode().Perm(), filePermission, ErrInvalidRecord)
	}
	owner, err := files.ownerUID(path, info)
	if err != nil {
		return err
	}
	if effective := files.effectiveUID(); owner != effective {
		return fmt.Errorf("state file %q owner uid is %d, want euid %d: %w", path, owner, effective, ErrInvalidRecord)
	}
	return nil
}

// validatePathMatchesHandle proves a canonical path still refers to the open
// inode and that both views retain the daemon's required ownership.
func validatePathMatchesHandle(path string, handle *os.File, files filePrimitives) error {
	handleInfo, err := handle.Stat()
	if err != nil {
		return fmt.Errorf("inspect open filesystem object %q: %w", path, err)
	}
	pathInfo, err := files.lstat(path)
	if err != nil {
		return fmt.Errorf("inspect canonical filesystem object %q: %w: %w", path, ErrInvalidRecord, err)
	}
	handleOwner, err := files.ownerUID(path, handleInfo)
	if err != nil {
		return err
	}
	pathOwner, err := files.ownerUID(path, pathInfo)
	if err != nil {
		return err
	}
	if effective := files.effectiveUID(); handleOwner != effective || pathOwner != effective {
		return fmt.Errorf("filesystem object %q owner changed from required euid %d: %w", path, effective, ErrInvalidRecord)
	}
	if !os.SameFile(handleInfo, pathInfo) {
		return fmt.Errorf("filesystem object %q no longer names the locked inode: %w", path, ErrInvalidRecord)
	}
	return nil
}

// validateNamedStateIdentity uses fstatat without following symlinks to ensure
// the held state directory still names the exact owner-only state inode.
func validateNamedStateIdentity(directory *os.File, name, path string, expected fileIdentity, files filePrimitives) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(int(directory.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("inspect state file %q relative to locked directory: %w: %w", path, ErrInvalidRecord, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || os.FileMode(stat.Mode).Perm() != filePermission {
		return fmt.Errorf("state file %q is not an owner-only regular inode: %w", path, ErrInvalidRecord)
	}
	if effective := files.effectiveUID(); stat.Uid != effective {
		return fmt.Errorf("state file %q owner uid is %d, want euid %d: %w", path, stat.Uid, effective, ErrInvalidRecord)
	}
	actual := fileIdentity{device: uint64(stat.Dev), inode: stat.Ino}
	if actual != expected {
		return fmt.Errorf("state file %q inode changed outside FileStore: %w", path, ErrInvalidRecord)
	}
	return nil
}

// openDirectoryNoFollow obtains a directory descriptor without allowing the
// final path component to redirect state operations through a symlink.
func openDirectoryNoFollow(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// renameStateFileAt atomically replaces the state name within the already
// validated and locked directory, eliminating final-directory path traversal.
func renameStateFileAt(directory *os.File, oldName, newName string) error {
	return unix.Renameat(int(directory.Fd()), oldName, int(directory.Fd()), newName)
}

// removeStateFileAt removes only a temporary basename from the held directory;
// ENOENT remains harmless to deferred best-effort cleanup.
func removeStateFileAt(directory *os.File, name string) error {
	return unix.Unlinkat(int(directory.Fd()), name, 0)
}

// loadFileData reads one existing owner-only regular file and validates every
// envelope, record, graph, and ordering invariant before returning live state.
func loadFileData(directory *os.File, name, path string, files filePrimitives) (memoryData, fileIdentity, bool, uint32, error) {
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return newMemoryData(), fileIdentity{}, false, currentFileSchemaVersion, nil
	}
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return memoryData{}, fileIdentity{}, false, 0, fmt.Errorf("state file %q is a symlink: %w", path, ErrInvalidRecord)
		}
		return memoryData{}, fileIdentity{}, false, 0, fmt.Errorf("open state file %q: %w", path, err)
	}
	handle := os.NewFile(uintptr(fd), path)
	info, err := handle.Stat()
	if err != nil {
		return memoryData{}, fileIdentity{}, false, 0, errors.Join(fmt.Errorf("inspect state file %q: %w", path, err), handle.Close())
	}
	if err := validateOwnedRegularFile(path, info, files); err != nil {
		return memoryData{}, fileIdentity{}, false, 0, errors.Join(err, handle.Close())
	}
	if info.Size() < 0 || info.Size() > MaxEnvelopeBytes {
		return memoryData{}, fileIdentity{}, false, 0, errors.Join(
			fmt.Errorf("state file %q size %d exceeds maximum %d: %w", path, info.Size(), MaxEnvelopeBytes, ErrInvalidRecord),
			handle.Close(),
		)
	}
	identity, err := identityFromFileInfo(path, info)
	if err != nil {
		return memoryData{}, fileIdentity{}, false, 0, errors.Join(err, handle.Close())
	}
	encoded, err := io.ReadAll(io.LimitReader(handle, MaxEnvelopeBytes+1))
	if err != nil {
		return memoryData{}, fileIdentity{}, false, 0, errors.Join(fmt.Errorf("read state file %q: %w", path, err), handle.Close())
	}
	if int64(len(encoded)) > MaxEnvelopeBytes {
		return memoryData{}, fileIdentity{}, false, 0, errors.Join(
			fmt.Errorf("state file %q grew beyond maximum %d while reading: %w", path, MaxEnvelopeBytes, ErrInvalidRecord),
			handle.Close(),
		)
	}
	if err := handle.Close(); err != nil {
		return memoryData{}, fileIdentity{}, false, 0, fmt.Errorf("close state file %q: %w", path, err)
	}
	if err := validateNamedStateIdentity(directory, name, path, identity, files); err != nil {
		return memoryData{}, fileIdentity{}, false, 0, err
	}
	envelope, err := decodeFileEnvelope(encoded)
	if err != nil {
		return memoryData{}, fileIdentity{}, false, 0, fmt.Errorf("load state file %q: %w", path, err)
	}
	data, err := memoryDataFromPayload(*envelope.Payload, envelope.SchemaVersion)
	if err != nil {
		return memoryData{}, fileIdentity{}, false, 0, fmt.Errorf("load state file %q: %w", path, err)
	}
	return data, identity, true, envelope.SchemaVersion, nil
}

// decodeFileEnvelope rejects noncanonical, duplicate, unknown, non-UTF-8, or
// trailing JSON before validating schema, payload presence, and checksum.
func decodeFileEnvelope(encoded []byte) (fileEnvelope, error) {
	var envelope fileEnvelope
	if err := strictjson.Decode(encoded, &envelope); err != nil {
		return fileEnvelope{}, fmt.Errorf("decode persistence envelope: %w: %w", ErrInvalidRecord, err)
	}
	if envelope.SchemaVersion != fileSchemaVersionV1 && envelope.SchemaVersion != fileSchemaVersionV2 &&
		envelope.SchemaVersion != fileSchemaVersionV3 && envelope.SchemaVersion != fileSchemaVersionV4 &&
		envelope.SchemaVersion != fileSchemaVersionV5 && envelope.SchemaVersion != fileSchemaVersionV6 &&
		envelope.SchemaVersion != fileSchemaVersionV7 && envelope.SchemaVersion != fileSchemaVersionV8 &&
		envelope.SchemaVersion != fileSchemaVersionV9 && envelope.SchemaVersion != fileSchemaVersionV10 && envelope.SchemaVersion != fileSchemaVersionV11 && envelope.SchemaVersion != fileSchemaVersionV12 && envelope.SchemaVersion != fileSchemaVersionV13 && envelope.SchemaVersion != fileSchemaVersionV14 && envelope.SchemaVersion != fileSchemaVersionV15 && envelope.SchemaVersion != fileSchemaVersionV16 && envelope.SchemaVersion != fileSchemaVersionV17 && envelope.SchemaVersion != fileSchemaVersionV18 && envelope.SchemaVersion != fileSchemaVersionV19 {
		return fileEnvelope{}, fmt.Errorf("file schema %d: %w", envelope.SchemaVersion, ErrUnsupportedSchema)
	}
	if envelope.Payload == nil {
		return fileEnvelope{}, fmt.Errorf("persistence envelope payload is missing: %w", ErrInvalidRecord)
	}
	digest, err := filePayloadDigestForSchema(*envelope.Payload, envelope.SchemaVersion)
	if err != nil {
		return fileEnvelope{}, err
	}
	if envelope.PayloadSHA256 != digest {
		return fileEnvelope{}, fmt.Errorf("persistence payload checksum mismatch: %w", ErrInvalidRecord)
	}
	return envelope, nil
}

// filePayloadDigest computes the canonical lowercase SHA-256 used to detect
// syntactically valid on-disk corruption before any records become visible.
func filePayloadDigest(payload filePayload) (string, error) {
	return filePayloadDigestForSchema(payload, currentFileSchemaVersion)
}

// filePayloadDigestForSchema computes a checksum using the exact payload field
// vocabulary of the enclosing file schema so old snapshots remain interpretable
// even after later schemas add nested network, execution-security, and rootfs-view fields.
func filePayloadDigestForSchema(payload filePayload, fileSchema uint32) (string, error) {
	if fileSchema <= fileSchemaVersionV16 {
		payload = filePayloadWithoutExecutor(payload)
	}
	if fileSchema <= fileSchemaVersionV15 {
		payload = filePayloadWithoutIO(payload)
	}
	if fileSchema <= fileSchemaVersionV14 {
		payload = filePayloadWithoutWallTimeResult(payload)
	}
	if fileSchema <= fileSchemaVersionV13 {
		payload = filePayloadWithoutWallTime(payload)
	}
	if fileSchema <= fileSchemaVersionV12 {
		payload = filePayloadWithoutOutputQuota(payload)
	}
	if fileSchema <= fileSchemaVersionV11 {
		payload = filePayloadWithoutWorkspaceKernel(payload)
	}
	if fileSchema <= fileSchemaVersionV10 {
		payload = filePayloadWithoutWorkspace(payload)
	}
	if fileSchema >= fileSchemaVersionV1 && fileSchema <= fileSchemaVersionV9 {
		payload = filePayloadWithoutRootfsView(payload)
	}
	if fileSchema >= fileSchemaVersionV1 && fileSchema <= fileSchemaVersionV8 {
		payload = filePayloadWithoutExecutionSecurity(payload)
	}
	var value any = payload
	if fileSchema >= fileSchemaVersionV11 && fileSchema <= fileSchemaVersionV16 {
		value = preExecutorPayload(payload)
	}
	if fileSchema == fileSchemaVersionV1 || fileSchema == fileSchemaVersionV2 || fileSchema == fileSchemaVersionV3 {
		value = legacyFilePayloadFromCurrent(payload)
	} else if fileSchema == fileSchemaVersionV4 || fileSchema == fileSchemaVersionV5 {
		value = imageFilePayloadFromCurrent(payload)
	} else if fileSchema == fileSchemaVersionV6 {
		value = networkFilePayloadFromCurrent(payload)
	} else if fileSchema != fileSchemaVersionV7 && fileSchema != fileSchemaVersionV8 && fileSchema != fileSchemaVersionV9 && fileSchema != fileSchemaVersionV10 && fileSchema != fileSchemaVersionV11 && fileSchema != fileSchemaVersionV12 && fileSchema != fileSchemaVersionV13 && fileSchema != fileSchemaVersionV14 && fileSchema != fileSchemaVersionV15 && fileSchema != fileSchemaVersionV16 && fileSchema != fileSchemaVersionV17 && fileSchema != fileSchemaVersionV18 && fileSchema != fileSchemaVersionV19 {
		return "", fmt.Errorf("file schema %d: %w", fileSchema, ErrUnsupportedSchema)
	}
	if fileSchema >= fileSchemaVersionV7 && fileSchema <= fileSchemaVersionV10 {
		value = preWorkspacePayload(payload)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode persistence checksum payload: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// legacyFilePayloadFromCurrent projects a decoded payload onto the exact v1-v3
// field set used both by historical checksum verification and migration tests.
func legacyFilePayloadFromCurrent(payload filePayload) legacyFilePayload {
	return legacyFilePayload{
		Sandboxes:                     legacySandboxRecords(payload.Sandboxes),
		ContainerAttempts:             legacyContainerAttemptRecords(payload.ContainerAttempts),
		Operations:                    payload.Operations,
		Events:                        payload.Events,
		LastEventSequence:             payload.LastEventSequence,
		FirstEventSequence:            payload.FirstEventSequence,
		TerminalOperationSequences:    payload.TerminalOperationSequences,
		LastTerminalOperationSequence: payload.LastTerminalOperationSequence,
		RetiredOperations:             payload.RetiredOperations,
	}
}

// imageFilePayloadFromCurrent projects a decoded payload onto the exact v4-v5
// top-level and nested field set used for checksum verification and migration.
func imageFilePayloadFromCurrent(payload filePayload) imageFilePayload {
	return imageFilePayload{
		Sandboxes:                     legacySandboxRecords(payload.Sandboxes),
		ContainerAttempts:             legacyContainerAttemptRecords(payload.ContainerAttempts),
		Images:                        payload.Images,
		Operations:                    payload.Operations,
		Events:                        payload.Events,
		LastEventSequence:             payload.LastEventSequence,
		FirstEventSequence:            payload.FirstEventSequence,
		TerminalOperationSequences:    payload.TerminalOperationSequences,
		LastTerminalOperationSequence: payload.LastTerminalOperationSequence,
		RetiredOperations:             payload.RetiredOperations,
	}
}

// networkFilePayloadFromCurrent projects a decoded payload onto the exact v6
// vocabulary so its historical checksum excludes the v7 proof member.
func networkFilePayloadFromCurrent(payload filePayload) networkFilePayload {
	return networkFilePayload{
		Sandboxes:                     payload.Sandboxes,
		ContainerAttempts:             legacyContainerAttemptRecords(payload.ContainerAttempts),
		Images:                        payload.Images,
		NetworkAllocations:            payload.NetworkAllocations,
		Operations:                    payload.Operations,
		Events:                        payload.Events,
		LastEventSequence:             payload.LastEventSequence,
		FirstEventSequence:            payload.FirstEventSequence,
		TerminalOperationSequences:    payload.TerminalOperationSequences,
		LastTerminalOperationSequence: payload.LastTerminalOperationSequence,
		RetiredOperations:             payload.RetiredOperations,
	}
}

// legacyContainerAttemptRecords strips v7 deletion authority while deeply
// copying the historical pair and receipt fields used for old checksums.
func legacyContainerAttemptRecords(records []ContainerAttemptRecord) []legacyContainerAttemptRecord {
	projected := make([]legacyContainerAttemptRecord, len(records))
	for index, record := range records {
		clone := record.Clone()
		projected[index] = legacyContainerAttemptRecord{
			SchemaVersion: clone.SchemaVersion, Revision: clone.Revision,
			ContainerAttempt: clone.ContainerAttempt, HostResources: cloneReceipts(clone.HostResources),
		}
	}
	return projected
}

// legacySandboxRecords deeply projects Sandbox records without borrowing
// mutable slices, maps, conditions, current-reference pointers, or receipts.
func legacySandboxRecords(records []SandboxRecord) []legacySandboxRecord {
	projected := make([]legacySandboxRecord, len(records))
	for index, record := range records {
		clone := record.Clone()
		sandbox := clone.Sandbox
		projected[index] = legacySandboxRecord{
			SchemaVersion: clone.SchemaVersion,
			Revision:      clone.Revision,
			Sandbox: legacySandbox{
				SchemaVersion: sandbox.SchemaVersion,
				ID:            sandbox.ID,
				Spec: legacySandboxSpec{
					Hostname: sandbox.Spec.Hostname,
					DNS:      append([]string(nil), sandbox.Spec.DNS...),
					Labels:   cloneStringMap(sandbox.Spec.Labels),
					Network: legacyNetworkIntent{
						Mode:        sandbox.Spec.Network.Mode,
						Attachments: append([]string(nil), sandbox.Spec.Network.Attachments...),
					},
					Resources: sandbox.Spec.Resources.Clone(),
				},
				Status: legacySandboxStatus{
					Phase:              sandbox.Status.Phase,
					Generation:         sandbox.Status.Generation,
					ObservedGeneration: sandbox.Status.ObservedGeneration,
					Conditions:         append([]domain.Condition(nil), sandbox.Status.Conditions...),
					CurrentContainerID: cloneContainerIDPointer(sandbox.Status.CurrentContainerID),
					CurrentAttemptID:   cloneAttemptIDPointer(sandbox.Status.CurrentAttemptID),
					LastObservation:    sandbox.Status.LastObservation,
				},
			},
			HostResources: cloneReceipts(clone.HostResources),
		}
	}
	return projected
}

// cloneStringMap makes the historical checksum projection independent from
// caller-owned label mutations while preserving nil versus non-nil emptiness.
func cloneStringMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	clone := make(map[string]string, len(values))
	for key, value := range values {
		clone[key] = value
	}
	return clone
}

// cloneContainerIDPointer copies an optional historical current Container ID.
func cloneContainerIDPointer(value *domain.ContainerID) *domain.ContainerID {
	if value == nil {
		return nil
	}
	clone := *value
	return &clone
}

// cloneAttemptIDPointer copies an optional historical current Attempt ID.
func cloneAttemptIDPointer(value *domain.AttemptID) *domain.AttemptID {
	if value == nil {
		return nil
	}
	clone := *value
	return &clone
}

// memoryDataFromPayload rebuilds identity maps with duplicate detection, then
// enforces schema-specific retention metadata, event continuity, and graph invariants.
func memoryDataFromPayload(payload filePayload, fileSchema uint32) (memoryData, error) {
	if payload.Sandboxes == nil || payload.ContainerAttempts == nil || payload.Operations == nil || payload.Events == nil {
		return memoryData{}, fmt.Errorf("persistence payload collections must be present: %w", ErrInvalidRecord)
	}
	if fileSchema != fileSchemaVersionV1 && fileSchema != fileSchemaVersionV2 &&
		fileSchema != fileSchemaVersionV3 && fileSchema != fileSchemaVersionV4 &&
		fileSchema != fileSchemaVersionV5 && fileSchema != fileSchemaVersionV6 &&
		fileSchema != fileSchemaVersionV7 && fileSchema != fileSchemaVersionV8 && fileSchema != fileSchemaVersionV9 && fileSchema != fileSchemaVersionV10 && fileSchema != fileSchemaVersionV11 && fileSchema != fileSchemaVersionV12 && fileSchema != fileSchemaVersionV13 && fileSchema != fileSchemaVersionV14 && fileSchema != fileSchemaVersionV15 && fileSchema != fileSchemaVersionV16 && fileSchema != fileSchemaVersionV17 && fileSchema != fileSchemaVersionV18 && fileSchema != fileSchemaVersionV19 {
		return memoryData{}, fmt.Errorf("file schema %d: %w", fileSchema, ErrUnsupportedSchema)
	}
	if fileSchema == fileSchemaVersionV4 || fileSchema == fileSchemaVersionV5 || fileSchema == fileSchemaVersionV6 ||
		fileSchema == fileSchemaVersionV7 || fileSchema == fileSchemaVersionV8 || fileSchema == fileSchemaVersionV9 || fileSchema == fileSchemaVersionV10 || fileSchema == fileSchemaVersionV11 || fileSchema == fileSchemaVersionV12 || fileSchema == fileSchemaVersionV13 || fileSchema == fileSchemaVersionV14 || fileSchema == fileSchemaVersionV15 || fileSchema == fileSchemaVersionV16 || fileSchema == fileSchemaVersionV17 || fileSchema == fileSchemaVersionV18 || fileSchema == fileSchemaVersionV19 {
		if !payload.imagesPresent || payload.Images == nil {
			return memoryData{}, fmt.Errorf("file schema v%d is missing its non-null images collection: %w", fileSchema, ErrInvalidRecord)
		}
	} else if payload.imagesPresent {
		return memoryData{}, fmt.Errorf("file schema v%d contains the v4 images field: %w", fileSchema, ErrInvalidRecord)
	}
	if fileSchema == fileSchemaVersionV6 || fileSchema == fileSchemaVersionV7 || fileSchema == fileSchemaVersionV8 || fileSchema == fileSchemaVersionV9 || fileSchema == fileSchemaVersionV10 || fileSchema == fileSchemaVersionV11 || fileSchema == fileSchemaVersionV12 || fileSchema == fileSchemaVersionV13 || fileSchema == fileSchemaVersionV14 || fileSchema == fileSchemaVersionV15 || fileSchema == fileSchemaVersionV16 || fileSchema == fileSchemaVersionV17 || fileSchema == fileSchemaVersionV18 || fileSchema == fileSchemaVersionV19 {
		if !payload.networkAllocationsPresent || payload.NetworkAllocations == nil {
			return memoryData{}, fmt.Errorf("file schema v%d is missing its non-null network_allocations collection: %w", fileSchema, ErrInvalidRecord)
		}
	} else if payload.networkAllocationsPresent {
		return memoryData{}, fmt.Errorf("file schema v%d contains the v6 network_allocations field: %w", fileSchema, ErrInvalidRecord)
	}
	if err := validateWorkspacePayloadSchema(payload, fileSchema); err != nil {
		return memoryData{}, err
	}
	if err := validateFileSchemaVocabulary(payload, fileSchema); err != nil {
		return memoryData{}, err
	}
	data := newMemoryData()
	if err := loadExecutorIdentityPayload(&data, payload); err != nil {
		return memoryData{}, err
	}
	if err := loadWorkspacePayload(&data, payload); err != nil {
		return memoryData{}, err
	}
	for _, record := range payload.Sandboxes {
		if record.Revision == 0 {
			return memoryData{}, fmt.Errorf("sandbox %q has zero revision: %w", record.Sandbox.ID, ErrInvalidRecord)
		}
		if err := validateSandboxRecord(record); err != nil {
			return memoryData{}, err
		}
		id := record.Sandbox.ID
		if _, exists := data.sandboxes[id]; exists {
			return memoryData{}, fmt.Errorf("duplicate sandbox %q: %w", id, ErrInvalidRecord)
		}
		data.sandboxes[id] = record.Clone()
	}
	attempts := make(map[domain.AttemptID]domain.ContainerID, len(payload.ContainerAttempts))
	for _, record := range payload.ContainerAttempts {
		if record.Revision == 0 {
			return memoryData{}, fmt.Errorf("container %q has zero revision: %w", record.ContainerAttempt.Container.ID, ErrInvalidRecord)
		}
		if err := validateContainerAttemptRecord(record); err != nil {
			return memoryData{}, err
		}
		id := record.ContainerAttempt.Container.ID
		if _, exists := data.containerAttempts[id]; exists {
			return memoryData{}, fmt.Errorf("duplicate container %q: %w", id, ErrInvalidRecord)
		}
		attemptID := record.ContainerAttempt.Attempt.ID
		if owner, exists := attempts[attemptID]; exists {
			return memoryData{}, fmt.Errorf("attempt %q belongs to containers %q and %q: %w", attemptID, owner, id, ErrInvalidRecord)
		}
		attempts[attemptID] = id
		data.containerAttempts[id] = record.Clone()
	}
	referenceOwners := make(map[string]string)
	for _, record := range payload.Images {
		digest := record.Image.Digest()
		if record.Revision == 0 {
			return memoryData{}, fmt.Errorf("image %q has zero revision: %w", digest, ErrInvalidRecord)
		}
		if err := validateImageRecord(record); err != nil {
			return memoryData{}, err
		}
		if _, exists := data.images[digest]; exists {
			return memoryData{}, fmt.Errorf("duplicate image digest %q: %w", digest, ErrInvalidRecord)
		}
		for _, reference := range record.Image.References {
			if owner, exists := referenceOwners[reference]; exists {
				return memoryData{}, fmt.Errorf("duplicate image reference %q on %q and %q: %w",
					reference, owner, digest, ErrInvalidRecord)
			}
			referenceOwners[reference] = digest
		}
		data.images[digest] = record.Clone()
	}
	for _, record := range payload.NetworkAllocations {
		if record.Revision == 0 {
			return memoryData{}, fmt.Errorf("network allocation %q/%q has zero revision: %w",
				record.NetworkID, record.SandboxID, ErrInvalidRecord)
		}
		if err := record.Validate(); err != nil {
			return memoryData{}, err
		}
		key := record.key()
		if _, exists := data.networkAllocations[key]; exists {
			return memoryData{}, fmt.Errorf("duplicate network allocation %q/%q: %w",
				record.NetworkID, record.SandboxID, ErrInvalidRecord)
		}
		data.networkAllocations[key] = record.Clone()
	}
	for _, record := range payload.Operations {
		if record.Revision == 0 {
			return memoryData{}, fmt.Errorf("operation %q has zero revision: %w", record.Operation.ID, ErrInvalidRecord)
		}
		if err := validateOperationRecord(record); err != nil {
			return memoryData{}, err
		}
		id := record.Operation.ID
		if _, exists := data.operations[id]; exists {
			return memoryData{}, fmt.Errorf("duplicate operation %q: %w", id, ErrInvalidRecord)
		}
		data.operations[id] = record.Clone()
	}
	if err := validateLoadedActiveOperations(data.operations); err != nil {
		return memoryData{}, err
	}
	if fileSchema < fileSchemaVersionV7 {
		if err := migrateLegacyActiveContainerCreateBindings(&data); err != nil {
			return memoryData{}, err
		}
	}
	if fileSchema == fileSchemaVersionV1 {
		if payload.FirstEventSequence != 0 || len(payload.TerminalOperationSequences) != 0 ||
			payload.LastTerminalOperationSequence != 0 || len(payload.RetiredOperations) != 0 {
			return memoryData{}, fmt.Errorf("file schema v1 contains retention metadata: %w", ErrInvalidRecord)
		}
	} else {
		if payload.FirstEventSequence == 0 {
			return memoryData{}, fmt.Errorf("retention-aware file schema is missing first event sequence: %w", ErrInvalidRecord)
		}
		data.firstEventSequence = payload.FirstEventSequence
		data.lastTerminalOperationSequence = payload.LastTerminalOperationSequence
		for _, entry := range payload.TerminalOperationSequences {
			if entry.OperationID == "" || entry.Sequence == 0 {
				return memoryData{}, fmt.Errorf("terminal operation order contains an empty identity or sequence: %w", ErrInvalidRecord)
			}
			if _, exists := data.terminalOperationSequences[entry.OperationID]; exists {
				return memoryData{}, fmt.Errorf("duplicate terminal operation order for %q: %w", entry.OperationID, ErrInvalidRecord)
			}
			record, exists := data.operations[entry.OperationID]
			if !exists || !record.Operation.State.Terminal() {
				return memoryData{}, fmt.Errorf("terminal operation order references non-terminal operation %q: %w", entry.OperationID, ErrInvalidRecord)
			}
			data.terminalOperationSequences[entry.OperationID] = entry.Sequence
		}
		for _, retired := range payload.RetiredOperations {
			if err := retired.validate(); err != nil {
				return memoryData{}, err
			}
			if _, exists := data.retiredOperations[retired.OperationIDSHA256]; exists {
				return memoryData{}, fmt.Errorf("duplicate retired operation digest %q: %w", retired.OperationIDSHA256, ErrInvalidRecord)
			}
			data.retiredOperations[retired.OperationIDSHA256] = retired
		}
		for id := range data.operations {
			if _, exists := data.retiredOperations[operationIDDigest(id)]; exists {
				return memoryData{}, fmt.Errorf("operation %q collides with a retired identity: %w", id, ErrInvalidRecord)
			}
		}
	}
	events, err := migrateFileEvents(payload.Events, fileSchema)
	if err != nil {
		return memoryData{}, err
	}
	historicalGenerations := make(map[operation.Target]historicalGenerationState)
	for index, event := range events {
		if err := validateEvent(event); err != nil {
			return memoryData{}, err
		}
		firstExpected := EventSequence(1)
		if fileSchema != fileSchemaVersionV1 {
			firstExpected = payload.FirstEventSequence
		}
		if index == 0 && event.Sequence != firstExpected {
			return memoryData{}, fmt.Errorf("first event sequence is %d, want %d: %w", event.Sequence, firstExpected, ErrInvalidRecord)
		}
		if index > 0 {
			if err := event.ValidateAfter(events[index-1]); err != nil {
				return memoryData{}, fmt.Errorf("event ordering: %w: %v", ErrInvalidRecord, err)
			}
		}
		if record, exists := data.operations[event.OperationID]; exists {
			if event.Type != record.Operation.Type || !event.Target.Equal(record.Operation.Target) {
				return memoryData{}, fmt.Errorf("event sequence %d does not match operation %q binding: %w", event.Sequence, event.OperationID, ErrInvalidRecord)
			}
		} else {
			retired, exists := data.retiredOperationFor(event.OperationID)
			if !exists || event.Type != retired.Type || !event.Target.Equal(retired.Target) {
				return memoryData{}, fmt.Errorf("event sequence %d references unknown or mismatched operation %q: %w", event.Sequence, event.OperationID, ErrInvalidRecord)
			}
		}
		if err := validateHistoricalEventGeneration(event, historicalGenerations); err != nil {
			return memoryData{}, fmt.Errorf("event sequence %d generation: %w", event.Sequence, err)
		}
		data.events = append(data.events, event.Clone())
	}
	data.lastEventSequence = payload.LastEventSequence
	if len(data.events) == 0 {
		if fileSchema == fileSchemaVersionV1 && payload.LastEventSequence != 0 {
			return memoryData{}, fmt.Errorf("empty v1 event log has last sequence %d: %w", payload.LastEventSequence, ErrInvalidRecord)
		}
		if fileSchema != fileSchemaVersionV1 && data.firstEventSequence != data.nextAvailableEventSequence() {
			return memoryData{}, fmt.Errorf("empty event suffix starts at %d after high watermark %d: %w",
				data.firstEventSequence, data.lastEventSequence, ErrInvalidRecord)
		}
	} else if payload.LastEventSequence != data.events[len(data.events)-1].Sequence {
		return memoryData{}, fmt.Errorf("last event sequence %d does not match final event %d: %w",
			payload.LastEventSequence, data.events[len(data.events)-1].Sequence, ErrInvalidRecord)
	}
	if fileSchema == fileSchemaVersionV1 {
		data.firstEventSequence = data.nextAvailableEventSequence()
		if _, err := data.assignTerminalSequences(); err != nil {
			return memoryData{}, err
		}
	}
	if err := data.validate(); err != nil {
		return memoryData{}, err
	}
	return data, nil
}

// migrateLegacyActiveContainerCreateBindings reconstructs only the identity
// that an exact active Container create and its Creating pair mutually prove.
// It never manufactures terminal rollback evidence; ambiguous or orphaned
// active state makes reopening fail closed.
func migrateLegacyActiveContainerCreateBindings(data *memoryData) error {
	activeCreates := make(map[domain.ContainerID]OperationRecord)
	for _, record := range data.operations {
		value := record.Operation
		if !value.State.Active() || value.Type != operation.TypeCreate || value.Target.Kind != operation.TargetContainer {
			continue
		}
		if value.State != operation.StateRunning || operationStageRank(value.Stage) < operationStageRank(operation.StagePersistIntent) {
			return fmt.Errorf("legacy active Container create %q was not durably published before pair state: %w", value.ID, ErrInvalidRecord)
		}
		containerID := domain.ContainerID(value.Target.ID)
		if previous, exists := activeCreates[containerID]; exists {
			return fmt.Errorf("legacy Container %q has active creates %q and %q: %w",
				containerID, previous.Operation.ID, value.ID, ErrInvalidRecord)
		}
		activeCreates[containerID] = record.Clone()
	}

	containerIDs := make([]domain.ContainerID, 0, len(data.containerAttempts))
	for containerID := range data.containerAttempts {
		containerIDs = append(containerIDs, containerID)
	}
	sort.Slice(containerIDs, func(i, j int) bool { return containerIDs[i] < containerIDs[j] })
	for _, containerID := range containerIDs {
		record := data.containerAttempts[containerID]
		if record.ContainerAttempt.Attempt.Phase != domain.AttemptCreating {
			continue
		}
		create, exists := activeCreates[containerID]
		if !exists {
			return fmt.Errorf("legacy active Container %q has no exact active create operation: %w", containerID, ErrInvalidRecord)
		}
		if len(record.HostResources) != 0 {
			return fmt.Errorf("legacy active Container %q already owns adopted host resources: %w", containerID, ErrInvalidRecord)
		}
		binding, err := NewContainerCreateBinding(record.ContainerAttempt, create.Operation.ID, create.Operation.Fingerprint)
		if err != nil {
			return fmt.Errorf("legacy active Container %q create binding: %w", containerID, err)
		}
		if err := validateContainerCreateBindingOperation(binding, create); err != nil {
			return fmt.Errorf("legacy active Container %q create operation: %w", containerID, err)
		}
		record.CreateBinding = &binding
		record.FailedCreateRollbackProof = nil
		data.containerAttempts[containerID] = record
		delete(activeCreates, containerID)
	}
	if len(activeCreates) != 0 {
		containerIDs = containerIDs[:0]
		for containerID := range activeCreates {
			containerIDs = append(containerIDs, containerID)
		}
		sort.Slice(containerIDs, func(i, j int) bool { return containerIDs[i] < containerIDs[j] })
		containerID := containerIDs[0]
		return fmt.Errorf("legacy active Container create %q has no matching Creating pair: %w",
			activeCreates[containerID].Operation.ID, ErrInvalidRecord)
	}
	return nil
}

// validateFileSchemaVocabulary prevents historical envelopes from smuggling
// milestone values through structs whose embedded schema numbers did not
// change. Each legacy snapshot is checked before it can be rewritten as v16;
// Workspace, security and rootfs-view vocabulary include explicit null and retained replay responses.
func validateFileSchemaVocabulary(payload filePayload, fileSchema uint32) error {
	if err := validateExecutorPayloadSchema(payload, fileSchema); err != nil {
		return err
	}
	if fileSchema < fileSchemaVersionV18 {
		for _, pair := range payload.ContainerAttempts {
			if pair.IOIntent != nil && pair.IOIntent.Actor != nil {
				return fmt.Errorf("actor I/O requires file schema v18: %w", ErrInvalidRecord)
			}
		}
		for _, op := range payload.Operations {
			if op.IOIntent != nil && op.IOIntent.Actor != nil {
				return fmt.Errorf("actor I/O requires file schema v18: %w", ErrInvalidRecord)
			}
		}
	}
	if fileSchema <= fileSchemaVersionV15 && payloadUsesIO(payload) {
		return fmt.Errorf("file schema v%d forbids I/O vocabulary: %w", fileSchema, ErrInvalidRecord)
	}
	if fileSchema <= fileSchemaVersionV14 && payloadUsesWallTimeResult(payload) {
		return fmt.Errorf("file schema v%d forbids wall-time outcome vocabulary: %w", fileSchema, ErrInvalidRecord)
	}
	if fileSchema <= fileSchemaVersionV13 && payloadUsesWallTime(payload) {
		return fmt.Errorf("file schema v%d forbids wall time vocabulary: %w", fileSchema, ErrInvalidRecord)
	}
	if fileSchema <= fileSchemaVersionV12 && payloadUsesOutputQuota(payload) {
		return fmt.Errorf("file schema v%d forbids output quota vocabulary: %w", fileSchema, ErrInvalidRecord)
	}
	if err := validateWorkspacePayloadSchema(payload, fileSchema); err != nil {
		return err
	}
	if fileSchema == fileSchemaVersionV10 || fileSchema == fileSchemaVersionV11 || fileSchema == fileSchemaVersionV12 || fileSchema == fileSchemaVersionV13 || fileSchema == fileSchemaVersionV14 || fileSchema == fileSchemaVersionV15 || fileSchema == fileSchemaVersionV16 || fileSchema == fileSchemaVersionV17 || fileSchema == fileSchemaVersionV18 || fileSchema == fileSchemaVersionV19 {
		return nil
	}
	if err := rejectLegacyRootfsView(payload, fileSchema); err != nil {
		return err
	}
	if fileSchema == fileSchemaVersionV9 {
		return nil
	}
	if err := rejectLegacyExecutionSecurity(payload, fileSchema); err != nil {
		return err
	}
	if fileSchema == fileSchemaVersionV8 {
		return nil
	}
	if fileSchema == fileSchemaVersionV6 || fileSchema == fileSchemaVersionV7 {
		if err := rejectM4CPolicyVocabulary(payload, fileSchema); err != nil {
			return err
		}
	}
	if fileSchema == fileSchemaVersionV7 {
		return nil
	}
	for index, record := range payload.ContainerAttempts {
		if record.createBindingPresent || record.rollbackProofPresent {
			return fmt.Errorf("file schema v%d container attempt %d contains v7 create-binding or rollback-proof vocabulary: %w",
				fileSchema, index, ErrInvalidRecord)
		}
	}
	if fileSchema == fileSchemaVersionV6 {
		return nil
	}
	if err := rejectM4CVocabulary(payload, fileSchema); err != nil {
		return err
	}
	if fileSchema == fileSchemaVersionV5 {
		return nil
	}
	if err := rejectM4BVocabulary(payload, fileSchema); err != nil {
		return err
	}
	if fileSchema == fileSchemaVersionV4 {
		return nil
	}
	for index, record := range payload.Operations {
		if record.HostProfile == HostProfileStorageM4A || operationUsesM4AVocabulary(record.Operation.Type, record.Operation.Target, record.Operation.Stage) {
			return fmt.Errorf("file schema v%d operation %d uses M4A vocabulary: %w", fileSchema, index, ErrInvalidRecord)
		}
	}
	for index, event := range payload.Events {
		if operationUsesM4AVocabulary(event.Type, event.Target, event.Stage) {
			return fmt.Errorf("file schema v%d event %d uses M4A vocabulary: %w", fileSchema, index, ErrInvalidRecord)
		}
	}
	for index, retired := range payload.RetiredOperations {
		if retired.Type == operation.TypeImport || imageOperationTarget(retired.Target.Kind) {
			return fmt.Errorf("file schema v%d retired operation %d uses M4A vocabulary: %w", fileSchema, index, ErrInvalidRecord)
		}
	}
	return nil
}

// rejectM4CPolicyVocabulary prevents v6/v7 files from opting into the v8
// control, preview, or egress authorization model, including explicit empty
// members whose semantic presence would otherwise disappear through omitempty.
func rejectM4CPolicyVocabulary(payload filePayload, fileSchema uint32) error {
	if payload.m4cPolicyFieldsPresent {
		return fmt.Errorf("file schema v%d contains explicit M4C policy fields: %w", fileSchema, ErrInvalidRecord)
	}
	for index, record := range payload.Sandboxes {
		intent := record.Sandbox.Spec.Network
		if len(intent.ControlPortMappings) != 0 || len(intent.PreviewPortMappings) != 0 || len(intent.EgressAllowlist) != 0 {
			return fmt.Errorf("file schema v%d sandbox %d uses v8 M4C policy intent: %w", fileSchema, index, ErrInvalidRecord)
		}
		for attachmentIndex, attachment := range record.Sandbox.Status.Network.Attachments {
			if len(attachment.ControlPortMappings) != 0 || len(attachment.PreviewPortMappings) != 0 || len(attachment.EgressAllowlist) != 0 {
				return fmt.Errorf("file schema v%d sandbox %d attachment %d uses v8 M4C policy status: %w",
					fileSchema, index, attachmentIndex, ErrInvalidRecord)
			}
		}
	}
	for index, record := range payload.NetworkAllocations {
		if len(record.ControlPortMappings) != 0 || len(record.PreviewPortMappings) != 0 || len(record.EgressAllowlist) != 0 {
			return fmt.Errorf("file schema v%d network allocation %d uses v8 M4C policy: %w", fileSchema, index, ErrInvalidRecord)
		}
	}
	return nil
}

// rejectM4CVocabulary rejects bridge intent/status and every explicit nested
// field first persisted by schema v6, even when an added field carries a zero
// value that would disappear from the historical checksum projection.
func rejectM4CVocabulary(payload filePayload, fileSchema uint32) error {
	if payload.m4cSandboxFieldsPresent {
		return fmt.Errorf("file schema v%d contains explicit M4C Sandbox fields: %w", fileSchema, ErrInvalidRecord)
	}
	for index, record := range payload.Sandboxes {
		network := record.Sandbox.Spec.Network
		if network.Mode == domain.NetworkModeBridge || network.RequestedAddress != "" ||
			len(network.ControlPortMappings) != 0 || len(network.PreviewPortMappings) != 0 || len(network.EgressAllowlist) != 0 {
			return fmt.Errorf("file schema v%d sandbox %d uses M4C bridge intent: %w", fileSchema, index, ErrInvalidRecord)
		}
		status := record.Sandbox.Status.Network
		if status.Mode != "" || len(status.Attachments) != 0 || status.Ready {
			return fmt.Errorf("file schema v%d sandbox %d uses M4C network status: %w", fileSchema, index, ErrInvalidRecord)
		}
		for receiptIndex, receipt := range record.HostResources {
			if receiptUsesM4CVocabulary(receipt) {
				return fmt.Errorf("file schema v%d sandbox %d host receipt %d uses M4C vocabulary: %w",
					fileSchema, index, receiptIndex, ErrInvalidRecord)
			}
		}
	}
	for index, record := range payload.ContainerAttempts {
		for receiptIndex, receipt := range record.HostResources {
			if receiptUsesM4CVocabulary(receipt) {
				return fmt.Errorf("file schema v%d container attempt %d host receipt %d uses M4C vocabulary: %w",
					fileSchema, index, receiptIndex, ErrInvalidRecord)
			}
		}
	}
	for index, record := range payload.Operations {
		if networkM4CStage(record.Operation.Stage) {
			return fmt.Errorf("file schema v%d operation %d uses an M4C stage: %w", fileSchema, index, ErrInvalidRecord)
		}
		for receiptIndex, receipt := range record.Receipts {
			if receiptUsesM4CVocabulary(receipt) {
				return fmt.Errorf("file schema v%d operation %d receipt %d uses M4C vocabulary: %w",
					fileSchema, index, receiptIndex, ErrInvalidRecord)
			}
		}
		for rollbackIndex, rollbackRecord := range record.Rollback {
			if inverseUsesM4CVocabulary(rollbackRecord.Descriptor.Action, rollbackRecord.Descriptor.Metadata) {
				return fmt.Errorf("file schema v%d operation %d rollback %d uses an M4C inverse: %w",
					fileSchema, index, rollbackIndex, ErrInvalidRecord)
			}
		}
		for releaseIndex, release := range record.Releases {
			if receiptUsesM4CVocabulary(release.Resource) {
				return fmt.Errorf("file schema v%d operation %d release %d uses M4C vocabulary: %w",
					fileSchema, index, releaseIndex, ErrInvalidRecord)
			}
		}
	}
	for index, event := range payload.Events {
		if networkM4CStage(event.Stage) {
			return fmt.Errorf("file schema v%d event %d uses an M4C stage: %w", fileSchema, index, ErrInvalidRecord)
		}
	}
	return nil
}

// receiptUsesM4CVocabulary recognizes both sides of the closed network
// provider/kind matrix so malformed cross-provider values cannot evade the
// historical file-schema boundary.
func receiptUsesM4CVocabulary(receipt ownership.Receipt) bool {
	return receipt.Provider == ownership.ProviderNetwork ||
		receipt.Kind == ownership.KindNetworkAllocation ||
		receipt.Kind == ownership.KindNetworkLink ||
		receipt.Kind == ownership.KindBridgeAttachment ||
		receipt.Kind == ownership.KindNetworkConfiguration ||
		receipt.Kind == ownership.KindFirewallRules
}

// inverseUsesM4CVocabulary recognizes every network cleanup action and any
// generic descriptor metadata carrying an M4C receipt identity.
func inverseUsesM4CVocabulary(action string, metadata json.RawMessage) bool {
	switch ownership.Action(action) {
	case ownership.ActionReleaseNetworkAllocation, ownership.ActionDeleteNetworkLink,
		ownership.ActionDetachBridge, ownership.ActionRemoveNetworkConfiguration,
		ownership.ActionRemoveFirewallRules:
		return true
	}
	var marker struct {
		Provider ownership.Provider `json:"provider"`
		Kind     ownership.Kind     `json:"kind"`
	}
	if len(metadata) == 0 || json.Unmarshal(metadata, &marker) != nil {
		return false
	}
	return receiptUsesM4CVocabulary(ownership.Receipt{Provider: marker.Provider, Kind: marker.Kind})
}

// networkM4CStage identifies the allocation-to-readback checkpoints first
// enabled by schema v6 bridge-network lifecycle persistence.
func networkM4CStage(stage operation.Stage) bool {
	switch stage {
	case operation.StageReserveIP, operation.StageCreateLink, operation.StageAttachBridge,
		operation.StageConfigureNetwork, operation.StageConfigureFirewall, operation.StageVerifyNetwork:
		return true
	default:
		return false
	}
}

// rejectM4BVocabulary rejects every durable value first enabled by schema v5:
// image-backed Container specs, filesystem ownership/inverses/releases, and
// snapshot-to-bundle operation checkpoints.
func rejectM4BVocabulary(payload filePayload, fileSchema uint32) error {
	for index, record := range payload.Sandboxes {
		for receiptIndex, receipt := range record.HostResources {
			if receiptUsesM4BVocabulary(receipt) {
				return fmt.Errorf("file schema v%d sandbox %d host receipt %d uses M4B vocabulary: %w", fileSchema, index, receiptIndex, ErrInvalidRecord)
			}
		}
	}
	for index, record := range payload.ContainerAttempts {
		if record.ContainerAttempt.Container.Spec.ImageDigest != "" {
			return fmt.Errorf("file schema v%d container attempt %d uses an image-backed spec: %w", fileSchema, index, ErrInvalidRecord)
		}
		for receiptIndex, receipt := range record.HostResources {
			if receiptUsesM4BVocabulary(receipt) {
				return fmt.Errorf("file schema v%d container attempt %d host receipt %d uses M4B vocabulary: %w", fileSchema, index, receiptIndex, ErrInvalidRecord)
			}
		}
	}
	for index, record := range payload.Operations {
		if storageM4BStage(record.Operation.Stage) {
			return fmt.Errorf("file schema v%d operation %d uses an M4B stage: %w", fileSchema, index, ErrInvalidRecord)
		}
		for receiptIndex, receipt := range record.Receipts {
			if receiptUsesM4BVocabulary(receipt) {
				return fmt.Errorf("file schema v%d operation %d receipt %d uses M4B vocabulary: %w", fileSchema, index, receiptIndex, ErrInvalidRecord)
			}
		}
		for rollbackIndex, rollbackRecord := range record.Rollback {
			if inverseUsesM4BVocabulary(rollbackRecord.Descriptor.Action, rollbackRecord.Descriptor.Metadata) {
				return fmt.Errorf("file schema v%d operation %d rollback %d uses an M4B inverse: %w", fileSchema, index, rollbackIndex, ErrInvalidRecord)
			}
		}
		for releaseIndex, release := range record.Releases {
			if receiptUsesM4BVocabulary(release.Resource) {
				return fmt.Errorf("file schema v%d operation %d release %d uses M4B vocabulary: %w", fileSchema, index, releaseIndex, ErrInvalidRecord)
			}
		}
	}
	for index, event := range payload.Events {
		if storageM4BStage(event.Stage) {
			return fmt.Errorf("file schema v%d event %d uses an M4B stage: %w", fileSchema, index, ErrInvalidRecord)
		}
	}
	return nil
}

// receiptUsesM4BVocabulary recognizes both sides of the closed provider/kind
// matrix so even an internally inconsistent historical receipt fails at the
// file-schema boundary instead of being interpreted as older state.
func receiptUsesM4BVocabulary(receipt ownership.Receipt) bool {
	return receipt.Provider == ownership.ProviderFilesystem ||
		receipt.Kind == ownership.KindSnapshot ||
		receipt.Kind == ownership.KindOverlayMount ||
		receipt.Kind == ownership.KindBundle
}

// inverseUsesM4BVocabulary recognizes the cleanup verbs and embedded receipt
// identity introduced with the filesystem provider, including when a generic
// descriptor action would otherwise leave its metadata uninterpreted.
func inverseUsesM4BVocabulary(action string, metadata json.RawMessage) bool {
	switch ownership.Action(action) {
	case ownership.ActionRemoveSnapshot, ownership.ActionUnmountOverlay, ownership.ActionRemoveBundle:
		return true
	}
	var marker struct {
		Provider ownership.Provider `json:"provider"`
		Kind     ownership.Kind     `json:"kind"`
	}
	if len(metadata) == 0 || json.Unmarshal(metadata, &marker) != nil {
		return false
	}
	return marker.Provider == ownership.ProviderFilesystem ||
		marker.Kind == ownership.KindSnapshot ||
		marker.Kind == ownership.KindOverlayMount ||
		marker.Kind == ownership.KindBundle
}

// storageM4BStage identifies the filesystem checkpoints whose persistence is
// first enabled by the schema-v5 image-backed Container boundary.
func storageM4BStage(stage operation.Stage) bool {
	return stage == operation.StageSnapshotPrepare || stage == operation.StageOverlayMount || stage == operation.StageBundlePrepare
}

// operationUsesM4AVocabulary identifies every operation/event value first
// introduced with the v4 Image persistence boundary.
func operationUsesM4AVocabulary(operationType operation.Type, target operation.Target, stage operation.Stage) bool {
	return operationType == operation.TypeImport || imageOperationTarget(target.Kind) || storageM4AStage(stage)
}

// migrateFileEvents upgrades the legacy event-v1 duration contract only after
// the enclosing legacy envelope checksum has been verified. Historical zero
// values were placeholders, so v1/v2 files convert them to unavailable evidence.
func migrateFileEvents(events []operation.Event, fileSchema uint32) ([]operation.Event, error) {
	migrated := make([]operation.Event, len(events))
	for index, event := range events {
		clone := event.Clone()
		if fileSchema == fileSchemaVersionV1 || fileSchema == fileSchemaVersionV2 {
			if clone.SchemaVersion != legacyEventSchemaVersionV1 {
				return nil, fmt.Errorf("legacy event %d schema %d: %w", index, clone.SchemaVersion, ErrUnsupportedSchema)
			}
			clone.SchemaVersion = operation.EventSchemaVersion
			if clone.Duration != nil && *clone.Duration == 0 {
				clone.Duration = nil
			}
		} else if clone.SchemaVersion != operation.EventSchemaVersion {
			return nil, fmt.Errorf("current event %d schema %d: %w", index, clone.SchemaVersion, ErrUnsupportedSchema)
		}
		migrated[index] = clone
	}
	return migrated, nil
}

// validateHistoricalEventGeneration rejects generation regression inside one
// retained resource incarnation while allowing a create to restart at 1/0 only
// after that target's successful terminal delete. The current resource's exact
// last projection is checked separately by memoryData.validate.
func validateHistoricalEventGeneration(event operation.Event, states map[operation.Target]historicalGenerationState) error {
	if event.Target.Kind == operation.TargetImageReference {
		if event.Type == operation.TypeDelete && event.Generation == 0 && event.ObservedGeneration == 0 {
			return nil
		}
		return fmt.Errorf("image reference selector event must be a delete at generation 0/0: %w", ErrInvalidRecord)
	}
	if event.Target.Kind == operation.TargetImage {
		if event.Generation == 1 && event.ObservedGeneration == 1 {
			states[event.Target] = historicalGenerationState{
				Generation: 1, ObservedGeneration: 1, Deleted: isSuccessfulDeleteEvent(event),
			}
			return nil
		}
		if (event.Type == operation.TypeImport || event.Type == operation.TypeDelete) &&
			event.Generation == 0 && event.ObservedGeneration == 0 {
			states[event.Target] = historicalGenerationState{Deleted: isSuccessfulDeleteEvent(event)}
			return nil
		}
		return fmt.Errorf("image event must describe a published 1/1 image or unpublished 0/0 import/delete: %w", ErrInvalidRecord)
	}
	previous, exists := states[event.Target]
	if !exists {
		states[event.Target] = historicalGenerationState{
			Generation: event.Generation, ObservedGeneration: event.ObservedGeneration,
			Deleted: isSuccessfulDeleteEvent(event),
		}
		return nil
	}
	if previous.Deleted {
		if event.Type == operation.TypeDelete {
			states[event.Target] = historicalGenerationState{
				Generation: event.Generation, ObservedGeneration: event.ObservedGeneration,
				Deleted: isSuccessfulDeleteEvent(event),
			}
			return nil
		}
		if event.Type != operation.TypeCreate {
			return fmt.Errorf("event after successful delete is %q instead of create: %w", event.Type, ErrInvalidRecord)
		}
		states[event.Target] = historicalGenerationState{
			Generation: event.Generation, ObservedGeneration: event.ObservedGeneration,
			Deleted: isSuccessfulDeleteEvent(event),
		}
		return nil
	}
	if event.Generation < previous.Generation || event.ObservedGeneration < previous.ObservedGeneration {
		return fmt.Errorf("event generation %d/%d regresses within an incarnation from %d/%d: %w",
			event.Generation, event.ObservedGeneration, previous.Generation, previous.ObservedGeneration, ErrInvalidRecord)
	}
	states[event.Target] = historicalGenerationState{
		Generation: event.Generation, ObservedGeneration: event.ObservedGeneration,
		Deleted: isSuccessfulDeleteEvent(event),
	}
	return nil
}

// isSuccessfulDeleteEvent identifies the only retained lifecycle boundary that
// permits a later create operation to reuse the same public resource ID with a
// fresh generation-one incarnation.
func isSuccessfulDeleteEvent(event operation.Event) bool {
	return event.Type == operation.TypeDelete && event.Stage == operation.StageComplete &&
		(event.Result == operation.ResultSucceeded || event.Result == operation.ResultNoop)
}

// validateLoadedActiveOperations detects duplicate active target ownership that
// normal PutOperation calls reject but a corrupted disk payload could contain.
func validateLoadedActiveOperations(records map[operation.OperationID]OperationRecord) error {
	active := make(map[operation.Target]operation.OperationID)
	for id, record := range records {
		if !record.Operation.State.Active() {
			continue
		}
		target := record.Operation.Target
		if owner, exists := active[target]; exists {
			return fmt.Errorf("target %s/%s has active operations %q and %q: %w",
				target.Kind, target.ID, owner, id, ErrInvariantViolation)
		}
		active[target] = id
	}
	return nil
}

// filePayloadFromMemory produces deterministic ordered, deeply copied arrays so
// identical committed state has one stable checksum and byte representation.
func filePayloadFromMemory(data memoryData) filePayload {
	payload := filePayload{
		ExecutorIdentityLeases:        make([]ExecutorIdentityLease, 0, len(data.executorIdentityLeases)),
		executorIdentityLeasesPresent: true,
		Sandboxes:                     make([]SandboxRecord, 0, len(data.sandboxes)),
		ContainerAttempts:             make([]ContainerAttemptRecord, 0, len(data.containerAttempts)),
		Images:                        make([]ImageRecord, 0, len(data.images)),
		NetworkAllocations:            make([]NetworkAllocationRecord, 0, len(data.networkAllocations)),
		Workspaces:                    make([]WorkspaceRecord, 0, len(data.workspaces)),
		WorkspaceAttachments:          make([]WorkspaceAttachmentRecord, 0, len(data.workspaceAttachments)),
		workspacesPresent:             true, workspaceAttachmentsPresent: true,
		Operations:                    make([]OperationRecord, 0, len(data.operations)),
		Events:                        make([]operation.Event, 0, len(data.events)),
		LastEventSequence:             data.lastEventSequence,
		FirstEventSequence:            data.firstEventSequence,
		TerminalOperationSequences:    make([]terminalOperationSequence, 0, len(data.terminalOperationSequences)),
		LastTerminalOperationSequence: data.lastTerminalOperationSequence,
		RetiredOperations:             make([]retiredOperation, 0, len(data.retiredOperations)),
		imagesPresent:                 true,
		networkAllocationsPresent:     true,
	}
	view := &memoryView{data: &data}
	payload.ExecutorIdentityLeases, _ = view.ListExecutorIdentityLeases()
	payload.Workspaces, _ = view.ListWorkspaces("")
	payload.WorkspaceAttachments, _ = view.ListWorkspaceAttachments()
	sandboxIDs := make([]domain.SandboxID, 0, len(data.sandboxes))
	for id := range data.sandboxes {
		sandboxIDs = append(sandboxIDs, id)
	}
	sort.Slice(sandboxIDs, func(i, j int) bool { return sandboxIDs[i] < sandboxIDs[j] })
	for _, id := range sandboxIDs {
		payload.Sandboxes = append(payload.Sandboxes, data.sandboxes[id].Clone())
	}
	containerIDs := make([]domain.ContainerID, 0, len(data.containerAttempts))
	for id := range data.containerAttempts {
		containerIDs = append(containerIDs, id)
	}
	sort.Slice(containerIDs, func(i, j int) bool { return containerIDs[i] < containerIDs[j] })
	for _, id := range containerIDs {
		payload.ContainerAttempts = append(payload.ContainerAttempts, data.containerAttempts[id].Clone())
	}
	imageDigests := make([]string, 0, len(data.images))
	for digest := range data.images {
		imageDigests = append(imageDigests, digest)
	}
	sort.Strings(imageDigests)
	for _, digest := range imageDigests {
		payload.Images = append(payload.Images, data.images[digest].Clone())
	}
	for _, key := range sortNetworkAllocationKeys(data.networkAllocations) {
		payload.NetworkAllocations = append(payload.NetworkAllocations, data.networkAllocations[key].Clone())
	}
	operationIDs := make([]operation.OperationID, 0, len(data.operations))
	for id := range data.operations {
		operationIDs = append(operationIDs, id)
	}
	sort.Slice(operationIDs, func(i, j int) bool { return operationIDs[i] < operationIDs[j] })
	for _, id := range operationIDs {
		payload.Operations = append(payload.Operations, data.operations[id].Clone())
	}
	terminalIDs := make([]operation.OperationID, 0, len(data.terminalOperationSequences))
	for id := range data.terminalOperationSequences {
		terminalIDs = append(terminalIDs, id)
	}
	sort.Slice(terminalIDs, func(i, j int) bool { return terminalIDs[i] < terminalIDs[j] })
	for _, id := range terminalIDs {
		payload.TerminalOperationSequences = append(payload.TerminalOperationSequences, terminalOperationSequence{
			OperationID: id,
			Sequence:    data.terminalOperationSequences[id],
		})
	}
	retiredDigests := make([]string, 0, len(data.retiredOperations))
	for digest := range data.retiredOperations {
		retiredDigests = append(retiredDigests, digest)
	}
	sort.Strings(retiredDigests)
	for _, digest := range retiredDigests {
		payload.RetiredOperations = append(payload.RetiredOperations, data.retiredOperations[digest])
	}
	for _, event := range data.events {
		payload.Events = append(payload.Events, event.Clone())
	}
	return payload
}

// encodeFileData wraps one full transaction snapshot with its independent file
// schema and compact JSON so canonical terminal response bytes remain unchanged.
func encodeFileData(data memoryData) ([]byte, error) {
	payload := filePayloadFromMemory(data)
	digest, err := filePayloadDigest(payload)
	if err != nil {
		return nil, err
	}
	envelope := fileEnvelope{SchemaVersion: currentFileSchemaVersion, Payload: &payload, PayloadSHA256: digest}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("encode persistence envelope: %w", err)
	}
	encoded = append(encoded, '\n')
	if int64(len(encoded)) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("encoded state envelope size %d exceeds maximum %d: %w", len(encoded), MaxEnvelopeBytes, ErrRetentionCapacity)
	}
	return encoded, nil
}

// persistFileData encodes and replaces one complete snapshot, returning its new
// inode identity and whether rename crossed the fail-stop durability boundary.
func persistFileData(directory *os.File, name, path string, candidate memoryData, files filePrimitives) (fileIdentity, bool, error) {
	encoded, err := encodeFileData(candidate)
	if err != nil {
		return fileIdentity{}, false, err
	}
	return replaceStateFile(directory, name, path, encoded, files)
}

// replaceStateFile writes and syncs an owner-only temporary file in the target
// directory, atomically renames it, and reports rename completion separately
// when the following directory durability confirmation fails.
func replaceStateFile(directory *os.File, name, path string, encoded []byte, files filePrimitives) (fileIdentity, bool, error) {
	prefix := "." + name + ".tmp-"
	temporary, temporaryName, err := createTemporaryStateFile(directory, prefix, path)
	if err != nil {
		return fileIdentity{}, false, fmt.Errorf("create state temporary file: %w", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = files.closeFile(temporary)
		}
		_ = files.removeAt(directory, temporaryName)
	}()
	if err := files.chmodFile(temporary, filePermission); err != nil {
		return fileIdentity{}, false, fmt.Errorf("set state temporary permissions: %w", err)
	}
	if err := files.writeFile(temporary, encoded); err != nil {
		return fileIdentity{}, false, fmt.Errorf("write state temporary file: %w", err)
	}
	if err := files.syncFile(temporary); err != nil {
		return fileIdentity{}, false, fmt.Errorf("sync state temporary file: %w", err)
	}
	temporaryInfo, err := temporary.Stat()
	if err != nil {
		return fileIdentity{}, false, fmt.Errorf("inspect synced state temporary file: %w", err)
	}
	if err := validateOwnedRegularFile(temporary.Name(), temporaryInfo, files); err != nil {
		return fileIdentity{}, false, err
	}
	identity, err := identityFromFileInfo(temporary.Name(), temporaryInfo)
	if err != nil {
		return fileIdentity{}, false, err
	}
	if err := files.closeFile(temporary); err != nil {
		closed = true
		return fileIdentity{}, false, fmt.Errorf("close state temporary file: %w", err)
	}
	closed = true
	if err := files.renameAt(directory, temporaryName, name); err != nil {
		return fileIdentity{}, false, fmt.Errorf("replace state file: %w", err)
	}
	if err := validateStateDirectoryTree(filepath.Dir(path), files); err != nil {
		return identity, true, err
	}
	if err := validatePathMatchesHandle(filepath.Dir(path), directory, files); err != nil {
		return identity, true, err
	}
	if err := validateNamedStateIdentity(directory, name, path, identity, files); err != nil {
		return identity, true, err
	}
	if err := syncOpenStateDirectory(directory, files); err != nil {
		return identity, true, err
	}
	if err := validatePathMatchesHandle(filepath.Dir(path), directory, files); err != nil {
		return identity, true, err
	}
	return identity, true, nil
}

// createTemporaryStateFile creates one unpredictable O_EXCL basename through
// the held directory fd so a replaced pathname cannot redirect the snapshot.
func createTemporaryStateFile(directory *os.File, prefix, statePath string) (*os.File, string, error) {
	for attempt := 0; attempt < temporaryNameAttempts; attempt++ {
		var random [12]byte
		if _, err := cryptorand.Read(random[:]); err != nil {
			return nil, "", fmt.Errorf("generate temporary state name: %w", err)
		}
		name := prefix + hex.EncodeToString(random[:])
		fd, err := unix.Openat(
			int(directory.Fd()),
			name,
			unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
			uint32(filePermission),
		)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return os.NewFile(uintptr(fd), filepath.Join(filepath.Dir(statePath), name)), name, nil
	}
	return nil, "", fmt.Errorf("temporary state name collision limit reached")
}

// syncOpenStateDirectory commits a directory-relative rename through the same
// inode FileStore locked, preserving the existing post-rename uncertainty rule.
func syncOpenStateDirectory(directory *os.File, files filePrimitives) error {
	if err := files.syncDirectory(directory); err != nil {
		return fmt.Errorf("sync state directory: %w", err)
	}
	return nil
}

// syncStateDirectory makes the rename durable in the parent directory before
// FileStore publishes the corresponding in-memory candidate.
func syncStateDirectory(directory string, files filePrimitives) error {
	handle, err := files.openDirectory(directory)
	if err != nil {
		return fmt.Errorf("open state directory for sync: %w", err)
	}
	if err := files.syncDirectory(handle); err != nil {
		_ = files.closeFile(handle)
		return fmt.Errorf("sync state directory: %w", err)
	}
	if err := files.closeFile(handle); err != nil {
		return fmt.Errorf("close synced state directory: %w", err)
	}
	return nil
}

// writeEntireFile handles short writes explicitly so a successful primitive
// call means every encoded byte reached the temporary file before fsync.
func writeEntireFile(file *os.File, encoded []byte) error {
	for len(encoded) > 0 {
		written, err := file.Write(encoded)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		encoded = encoded[written:]
	}
	return nil
}

// unavailableError returns the fail-stop reason that prevents callbacks after
// Close or a post-rename durability failure; callers must reopen before use.
func (s *FileStore) unavailableError() error {
	if s.closed {
		return ErrFileStoreClosed
	}
	return s.poisoned
}

// validateFilesystemIdentity rechecks every pathname-to-inode binding retained
// by FileStore so lock, directory, state, owner, or mode replacement fails stop.
func (s *FileStore) validateFilesystemIdentity() error {
	if err := validateStateDirectoryTree(s.directoryPath, s.files); err != nil {
		return err
	}
	if err := validatePathMatchesHandle(s.directoryPath, s.directoryHandle, s.files); err != nil {
		return err
	}
	lockInfo, err := s.files.lstat(s.lockPath)
	if err != nil {
		return fmt.Errorf("inspect state lock %q: %w: %w", s.lockPath, ErrInvalidRecord, err)
	}
	if err := validateOwnedRegularFile(s.lockPath, lockInfo, s.files); err != nil {
		return err
	}
	if err := validatePathMatchesHandle(s.lockPath, s.lockHandle, s.files); err != nil {
		return err
	}
	return validateNamedStateIdentity(s.directoryHandle, s.stateName, s.path, s.stateIdentity, s.files)
}

// View holds a shared lock while the callback reads one consistent snapshot;
// startup discovery exposes its frozen in-memory migration/retention projection
// and rechecks original disk bytes/identities before and after the callback.
// Returned records are copies and the Reader closes with the callback.
func (s *FileStore) View(ctx context.Context, fn func(Reader) error) error {
	if fn == nil {
		return ErrNilCallback
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.RLock()
	if err := s.unavailableError(); err != nil {
		s.mu.RUnlock()
		return err
	}
	var identityErr error
	if s.discovery != nil {
		identityErr = s.verifyDiscoveredState(ctx)
	} else {
		identityErr = s.validateFilesystemIdentity()
	}
	if identityErr != nil {
		s.mu.RUnlock()
		return identityErr
	}
	view := &memoryView{data: &s.data, retention: s.retention}
	defer func() {
		view.close()
		s.mu.RUnlock()
	}()
	err := fn(view)
	if s.discovery != nil {
		err = errors.Join(err, s.verifyDiscoveredState(ctx))
	}
	return err
}

// Update refuses its callback until startup discovery is activated. Active
// stores validate a copy-on-write candidate and publish only after durable commit;
// a failure after rename poisons the instance because rollback is unknowable.
func (s *FileStore) Update(ctx context.Context, fn func(Tx) error) error {
	if fn == nil {
		return ErrNilCallback
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.unavailableError(); err != nil {
		return err
	}
	if s.discovery != nil {
		return ErrFileStoreNotActivated
	}
	if err := s.validateFilesystemIdentity(); err != nil {
		return err
	}
	candidate := s.data.clone()
	tx := &memoryView{data: &candidate, writable: true, retention: s.retention}
	defer tx.close()
	if err := fn(tx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := candidate.applyRetention(s.retention); err != nil {
		return err
	}
	if err := candidate.validate(); err != nil {
		return err
	}
	if err := s.validateFilesystemIdentity(); err != nil {
		return err
	}
	identity, renamed, err := persistFileData(s.directoryHandle, s.stateName, s.path, candidate, s.files)
	if err != nil {
		if renamed {
			s.poisoned = errors.Join(ErrDurabilityUncertain, err)
			return fmt.Errorf("persist state transaction after rename: %w", s.poisoned)
		}
		return fmt.Errorf("persist state transaction: %w", err)
	}
	s.stateIdentity = identity
	s.data = candidate
	return nil
}

// Close permanently disables this FileStore, closes any retained startup state
// FD and releases both daemon locks. It is idempotent, never removes the stable
// lock file, and affects every pointer alias of this non-copyable object.
func (s *FileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeFileStoreLocked()
}
