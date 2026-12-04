// Package executor resolves administrator-approved Executor launch intent;
// actual executable, identity and confinement proofs belong to the storage actor.
package executor

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/strictjson"
)

// Config is a node-admin document for a dedicated managed-identity node. The
// pool must be reserved exclusively outside this runtime too; a config document
// does not prove that external processes or administrators obey that boundary.
type Config struct {
	SchemaVersion uint32       `json:"schema_version"`
	Profile       string       `json:"profile"`
	IdentityPool  IdentityPool `json:"identity_pool"`
	Artifacts     []Artifact   `json:"artifacts"`
}

// IdentityPool limits requested host IDs before permanent Sandbox reservation;
// zero/all-ones IDs are forbidden and UID/GID availability is checked atomically.
type IdentityPool struct {
	UIDMin uint32 `json:"uid_min"`
	UIDMax uint32 `json:"uid_max"`
	GIDMin uint32 `json:"gid_min"`
	GIDMax uint32 `json:"gid_max"`
}

// Artifact fixes image digest, measured static executable and the complete
// launch environment. Only managed UID/GID and the opaque selector vary per lease.
type Artifact struct {
	ApplicationSpool *domain.ExecutorApplicationSpoolPolicy `json:"application_spool,omitempty"`
	ID               string                                 `json:"id"`
	ImageDigest      string                                 `json:"image_digest"`
	ExecutableSHA256 string                                 `json:"executable_sha256"`
	ABI              string                                 `json:"abi"`
	FilterFamily     string                                 `json:"filter_family"`
	Argv             []string                               `json:"argv"`
	Environment      []domain.EnvVar                        `json:"environment,omitempty"`
	WorkingDirectory string                                 `json:"working_directory"`
	Termination      domain.TerminationPolicy               `json:"termination,omitempty"`
}

// Catalog retains a deeply copied, immutable node approval set. Callers cannot
// add a new executable, launch environment or ABI through a public request.
type Catalog struct {
	pool      IdentityPool
	artifacts map[string]Artifact
}

// Decode parses a bounded strict administrator document, refusing duplicate,
// unknown or malformed fields without loading code or inspecting host processes.
func Decode(raw []byte) (*Catalog, error) {
	if len(raw) == 0 || len(raw) > 1<<20 {
		return nil, errors.New("Executor catalog must contain at most 1 MiB")
	}
	var config Config
	if err := strictjson.Decode(raw, &config); err != nil {
		return nil, err
	}
	return NewCatalog(config)
}

// NewCatalog validates and freezes explicit node approval without claiming the
// image executable or security environment has already been observed at runtime.
func NewCatalog(config Config) (*Catalog, error) {
	if config.SchemaVersion != 1 || config.Profile != "executor-dedicated-node-v1" {
		return nil, errors.New("unsupported Executor catalog profile or schema")
	}
	p := config.IdentityPool
	if p.UIDMin == 0 || p.GIDMin == 0 || p.UIDMin > p.UIDMax || p.GIDMin > p.GIDMax || p.UIDMax == ^uint32(0) || p.GIDMax == ^uint32(0) {
		return nil, errors.New("invalid dedicated identity pool")
	}
	if len(config.Artifacts) == 0 || len(config.Artifacts) > 256 {
		return nil, errors.New("Executor catalog requires 1 to 256 artifacts")
	}
	catalog := &Catalog{pool: p, artifacts: make(map[string]Artifact, len(config.Artifacts))}
	for _, artifact := range config.Artifacts {
		if _, exists := catalog.artifacts[artifact.ID]; exists {
			return nil, errors.New("duplicate Executor artifact ID")
		}
		process := artifact.process(p.UIDMin, p.GIDMin)
		digest, err := domain.ExecutorProcessDigest(process)
		if err != nil {
			return nil, err
		}
		binding := domain.ExecutorBinding{ApplicationSpool: artifact.ApplicationSpool.Clone(), Version: domain.ExecutorBindingVersion, ArtifactID: artifact.ID, ImageDigest: artifact.ImageDigest, ExecutablePath: process.Argv[0], ExecutableSHA256: artifact.ExecutableSHA256, ProcessSHA256: digest, ABI: artifact.ABI, FilterFamily: artifact.FilterFamily, UID: p.UIDMin, GID: p.GIDMin, IdentityLeaseID: "validation-only-unallocated"}
		if err := binding.ValidateFor(artifact.ImageDigest, process); err != nil {
			return nil, err
		}
		artifact.ApplicationSpool = artifact.ApplicationSpool.Clone()
		artifact.Argv = append([]string(nil), artifact.Argv...)
		artifact.Environment = append([]domain.EnvVar(nil), artifact.Environment...)
		catalog.artifacts[artifact.ID] = artifact
	}
	return catalog, nil
}

// process supplies only node-approved launch bytes plus the selected managed
// numeric identity; it never merges mutable Image defaults or arbitrary env.
func (artifact Artifact) process(uid, gid uint32) domain.ProcessSpec {
	return domain.ProcessSpec{Argv: append([]string(nil), artifact.Argv...), Environment: append([]domain.EnvVar(nil), artifact.Environment...), WorkingDirectory: artifact.WorkingDirectory, Termination: artifact.Termination, Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: uid, GID: gid}, Executor: &domain.ExecutorSpec{ArtifactID: artifact.ID}}
}

// Resolve binds exact approved launch intent to a separately reserved identity.
// The returned digest is not proof of static ELF bytes or a live kernel owner.
func (catalog *Catalog) Resolve(image string, process domain.ProcessSpec, leaseID string) (domain.ExecutorBinding, error) {
	if catalog == nil || process.Executor == nil || process.Security == nil {
		return domain.ExecutorBinding{}, errors.New("Executor catalog, selector and restricted identity are required")
	}
	if err := process.Validate(); err != nil {
		return domain.ExecutorBinding{}, err
	}
	if !catalog.ContainsIdentity(process.Security.UID, process.Security.GID) {
		return domain.ExecutorBinding{}, errors.New("Executor identity is outside the dedicated pool")
	}
	artifact, exists := catalog.artifacts[process.Executor.ArtifactID]
	if !exists || artifact.ImageDigest != image {
		return domain.ExecutorBinding{}, errors.New("Executor artifact or image is not approved")
	}
	expected := artifact.process(process.Security.UID, process.Security.GID)
	// JSON comparison gives nil/empty omitted environment its canonical wire
	// semantics while retaining argv order, duplicate validation and every value.
	got, err := json.Marshal(process)
	if err != nil {
		return domain.ExecutorBinding{}, err
	}
	want, err := json.Marshal(expected)
	if err != nil {
		return domain.ExecutorBinding{}, err
	}
	if !reflect.DeepEqual(got, want) {
		return domain.ExecutorBinding{}, errors.New("Executor launch differs from the approved artifact")
	}
	digest, err := domain.ExecutorProcessDigest(process)
	if err != nil {
		return domain.ExecutorBinding{}, err
	}
	binding := domain.ExecutorBinding{ApplicationSpool: artifact.ApplicationSpool.Clone(), Version: domain.ExecutorBindingVersion, ArtifactID: artifact.ID, ImageDigest: image, ExecutablePath: artifact.Argv[0], ExecutableSHA256: artifact.ExecutableSHA256, ProcessSHA256: digest, ABI: artifact.ABI, FilterFamily: artifact.FilterFamily, UID: process.Security.UID, GID: process.Security.GID, IdentityLeaseID: leaseID}
	if err := binding.ValidateFor(image, process); err != nil {
		return domain.ExecutorBinding{}, fmt.Errorf("resolved Executor intent: %w", err)
	}
	return binding, nil
}

// ContainsIdentity tests pool membership only; it never treats an unused number
// in this immutable config as an available or safely recyclable lease.
func (catalog *Catalog) ContainsIdentity(uid, gid uint32) bool {
	return catalog != nil && uid >= catalog.pool.UIDMin && uid <= catalog.pool.UIDMax && gid >= catalog.pool.GIDMin && gid <= catalog.pool.GIDMax
}

// ValidateApplicationSpools checks that every artifact advertised by a node
// using the storage actor can supply that actor's required inherited spool.
func (catalog *Catalog) ValidateApplicationSpools() error {
	if catalog == nil {
		return errors.New("storage actor requires its Executor catalog")
	}
	for id, artifact := range catalog.artifacts {
		if artifact.ApplicationSpool == nil {
			return fmt.Errorf("storage actor requires an approved application spool for Executor artifact %q", id)
		}
	}
	return nil
}
