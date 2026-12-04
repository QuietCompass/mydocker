package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	"mydocker/internal/storagepolicy"
)

// ExecutorNewbornRequest is immutable pre-Snapshot intent for the filesystem
// actor's actual PID1 birth. It contains no final RuntimeConfig, host path,
// process identity, mount observation, or assertion that references are closed.
// The daemon must obtain CreateBinding and Executor from its durable admission
// transaction; validation here checks their joins, not catalog or lease ownership.
type ExecutorNewbornRequest struct {
	SchemaVersion             uint32                          `json:"schema_version"`
	Owner                     ownership.OwnerKey              `json:"owner"`
	CreateBinding             SnapshotCreateBinding           `json:"create_binding"`
	SandboxID                 domain.SandboxID                `json:"sandbox_id"`
	AttemptID                 domain.AttemptID                `json:"attempt_id"`
	ImageDigest               string                          `json:"image_digest"`
	ParentChainID             string                          `json:"parent_chain_id"`
	Process                   domain.ProcessSpec              `json:"process"`
	Executor                  domain.ExecutorBinding          `json:"executor"`
	Limits                    domain.ResolvedResourceLimits   `json:"limits"`
	RootfsView                *domain.AttemptRootfsViewSpec   `json:"rootfs_view"`
	WorkspaceIntent           *domain.WorkspaceAttachmentSpec `json:"workspace_intent,omitempty"`
	IO                        *domain.IOPolicy                `json:"io,omitempty"`
	WallTimeLimitMilliseconds *int64                          `json:"wall_time_limit_ms,omitempty"`
	OutputSpoolLimitBytes     *int64                          `json:"output_spool_limit_bytes,omitempty"`
	Cgroup                    ownership.Receipt               `json:"cgroup"`
	Gate                      ownership.Receipt               `json:"gate"`
	Streams                   ownership.Receipt               `json:"streams"`
	SandboxNamespaces         SandboxNamespaces               `json:"sandbox_namespaces"`
	DNS                       []string                        `json:"dns,omitempty"`
	Storage                   storagepolicy.Policy            `json:"storage"`
}

// Validate rejects crossed admission, create provenance, namespace dependencies
// and quota scope before the actor records intent or creates a child. A valid
// request remains intent only: its cgroup, namespace and artifact originals must
// be opened and rechecked by the live actor immediately before the clone effect.
func (request ExecutorNewbornRequest) Validate() error {
	if request.SchemaVersion != 1 || request.Owner.Generation != 1 {
		return errors.New("executor newborn requires schema 1")
	}
	snapshot := SnapshotRequest{Owner: request.Owner, SandboxID: request.SandboxID, AttemptID: request.AttemptID, ImageDigest: request.ImageDigest, CreateBinding: request.CreateBinding}
	if err := snapshot.Validate(); err != nil {
		return fmt.Errorf("executor newborn create binding: %w", err)
	}
	if err := domain.ValidateSHA256Digest("executor.parent_chain_id", request.ParentChainID); err != nil {
		return err
	}
	if err := request.Executor.ValidateFor(request.ImageDigest, request.Process); err != nil {
		return err
	}
	if err := request.Limits.Validate(); err != nil {
		return err
	}
	if err := validateDNSInput(request.DNS); err != nil {
		return err
	}
	if !reflect.DeepEqual(request.IO, request.Limits.IO) || !reflect.DeepEqual(request.WallTimeLimitMilliseconds, request.Limits.WallTimeLimitMilliseconds) || !reflect.DeepEqual(request.OutputSpoolLimitBytes, request.Limits.OutputSpoolLimitBytes) {
		return errors.New("executor newborn controls differ from resolved Sandbox limits")
	}
	if request.RootfsView == nil {
		return errors.New("executor newborn requires explicit image rootfs view")
	}
	if request.WorkspaceIntent != nil && request.Limits.WorkspaceStorage == nil {
		return errors.New("executor Workspace requires its independent Sandbox quota policy")
	}
	if err := request.WorkspaceIntent.ValidateFor(request.ImageDigest, "", request.Process); err != nil {
		return err
	}
	if err := request.Storage.Validate(); err != nil {
		return err
	}
	if request.Limits.Storage == nil || request.Storage != *request.Limits.Storage {
		return errors.New("executor newborn storage differs from resolved Sandbox limits")
	}
	if request.Storage.Scope != storagepolicy.AttemptUpperWork {
		return errors.New("executor newborn requires Attempt upper/work quota scope")
	}
	init := InitProcessRequest{Owner: request.Owner, SandboxID: request.SandboxID, AttemptID: request.AttemptID, Cgroup: request.Cgroup, Gate: request.Gate, Streams: request.Streams, SandboxNamespaces: request.SandboxNamespaces, Process: request.Process, RootfsView: request.RootfsView, ImageDigest: request.ImageDigest, IO: request.IO, WallTimeLimitMilliseconds: request.WallTimeLimitMilliseconds, OutputSpoolLimitBytes: request.OutputSpoolLimitBytes}
	if err := init.Validate(); err != nil {
		return fmt.Errorf("executor newborn dependencies: %w", err)
	}
	return nil
}

// EvidenceDigest binds every immutable birth field for same-incarnation replay.
// It is distinct from the public create request fingerprint and never authorizes
// reconstruction of a child, namespace, reservation, or snapshot after actor loss.
func (request ExecutorNewbornRequest) EvidenceDigest() (string, error) {
	if err := request.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Clone isolates mutable process, approved application policy, receipt maps and
// optional intent before the actor compares a replay or seals original birth.
func (request ExecutorNewbornRequest) Clone() ExecutorNewbornRequest {
	request.Executor = *request.Executor.Clone()
	request.Process = request.Process.Clone()
	request.DNS = append([]string(nil), request.DNS...)
	request.Limits = request.Limits.Clone()
	request.RootfsView = request.RootfsView.Clone()
	request.WorkspaceIntent = request.WorkspaceIntent.Clone()
	request.IO = request.IO.Clone()
	if request.WallTimeLimitMilliseconds != nil {
		value := *request.WallTimeLimitMilliseconds
		request.WallTimeLimitMilliseconds = &value
	}
	if request.OutputSpoolLimitBytes != nil {
		value := *request.OutputSpoolLimitBytes
		request.OutputSpoolLimitBytes = &value
	}
	request.Cgroup = request.Cgroup.Clone()
	request.Gate = request.Gate.Clone()
	request.Streams = request.Streams.Clone()
	request.SandboxNamespaces = SandboxNamespaces{UTS: request.SandboxNamespaces.UTS.Clone(), IPC: request.SandboxNamespaces.IPC.Clone(), Network: request.SandboxNamespaces.Network.Clone()}
	return request
}

// ExecutorActorReference addresses one existing in-memory owner at one exact
// filesystem actor incarnation. Serialized values cannot reacquire its FDs; the
// server must find the same live object and compare the full retained birth.
type ExecutorActorReference struct {
	SchemaVersion uint32             `json:"schema_version"`
	Incarnation   string             `json:"incarnation"`
	Owner         ownership.OwnerKey `json:"owner"`
	SandboxID     domain.SandboxID   `json:"sandbox_id"`
	AttemptID     domain.AttemptID   `json:"attempt_id"`
	BirthSHA256   string             `json:"birth_sha256"`
}

// ValidateFor checks replay routing against the original newborn request. The
// caller must separately verify the original actor process and authenticate the
// root-only connection; a matching digest alone grants no lifecycle authority.
func (reference ExecutorActorReference) ValidateFor(incarnation string, request ExecutorNewbornRequest) error {
	if reference.SchemaVersion != 1 || !validDigest(incarnation) || reference.Incarnation != incarnation || reference.Owner != request.Owner || reference.SandboxID != request.SandboxID || reference.AttemptID != request.AttemptID {
		return errors.New("executor actor reference differs from its live incarnation or owner")
	}
	digest, err := request.EvidenceDigest()
	if err != nil || reference.BirthSHA256 != digest {
		return errors.Join(errors.New("executor actor birth digest differs"), err)
	}
	return nil
}
