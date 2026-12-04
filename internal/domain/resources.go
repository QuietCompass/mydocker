package domain

import (
	"mydocker/internal/outputquota"
	"mydocker/internal/storagepolicy"
)

const (
	// MinimumCPULimitMilli is the smallest quota representable by M2's fixed 100000-microsecond cpu.max period and the kernel's 1000-microsecond quota floor.
	MinimumCPULimitMilli int64 = 10
	// DefaultPidsLimit is the explicit safety limit copied into every ContainerSpec when the Sandbox omits PidsLimit.
	DefaultPidsLimit int64 = 1_024
)

// ResourceRequests describes scheduling intent and never local enforcement.
type ResourceRequests struct {
	CPURequestMilli    *int64 `json:"cpu_request_milli,omitempty"`
	MemoryRequestBytes *int64 `json:"memory_request_bytes,omitempty"`
}

// ResourceLimits separates cgroup enforcement, encoded output and fixed Attempt
// and persistent Workspace storage intent; the Sandbox owns each separate budget.
type ResourceLimits struct {
	Storage                   *storagepolicy.Limits `json:"storage,omitempty"`
	WorkspaceStorage          *storagepolicy.Limits `json:"workspace_storage,omitempty"`
	IO                        *IOPolicy             `json:"io,omitempty"`
	WallTimeLimitMilliseconds *int64                `json:"wall_time_limit_ms,omitempty"`
	OutputSpoolLimitBytes     *int64                `json:"output_spool_limit_bytes,omitempty"`
	CPULimitMilli             *int64                `json:"cpu_limit_milli,omitempty"`
	MemoryLimitBytes          *int64                `json:"memory_limit_bytes,omitempty"`
	PidsLimit                 *int64                `json:"pids_limit,omitempty"`
}

// ResolvedResourceLimits is immutable Container policy, including copied fixed
// Attempt and Workspace storage semantics, CPU/memory omission and pids limits.
// Nil CPU or memory values are valid only when their matching Unlimited field is true, so JSON persistence never hides a default.
type ResolvedResourceLimits struct {
	Storage                   *storagepolicy.Policy `json:"storage,omitempty"`
	WorkspaceStorage          *storagepolicy.Policy `json:"workspace_storage,omitempty"`
	IO                        *IOPolicy             `json:"io,omitempty"`
	WallTimeLimitMilliseconds *int64                `json:"wall_time_limit_ms,omitempty"`
	OutputSpoolLimitBytes     *int64                `json:"output_spool_limit_bytes,omitempty"`
	CPUUnlimited              bool                  `json:"cpu_unlimited"`
	CPULimitMilli             *int64                `json:"cpu_limit_milli"`
	MemoryUnlimited           bool                  `json:"memory_unlimited"`
	MemoryLimitBytes          *int64                `json:"memory_limit_bytes"`
	PidsLimit                 int64                 `json:"pids_limit"`
}

// Resources keeps scheduling requests and enforcement limits in separate fields.
type Resources struct {
	Requests ResourceRequests `json:"requests"`
	Limits   ResourceLimits   `json:"limits"`
}

// Validate enforces positive optional values, the M2 CPU quota floor, and request-not-greater-than-limit rules before persistence or provider work.
func (r Resources) Validate() error {
	if r.Limits.WorkspaceStorage != nil {
		if err := r.Limits.WorkspaceStorage.Validate(); err != nil {
			return NewError(CodeInvalidArgument, "workspace_storage", err.Error())
		}
	}
	if r.Limits.Storage != nil {
		if err := r.Limits.Storage.Validate(); err != nil {
			return NewError(CodeInvalidArgument, "storage", err.Error())
		}
	}
	if r.Limits.IO != nil {
		if err := r.Limits.IO.Validate(); err != nil {
			return NewError(CodeInvalidArgument, "io", err.Error())
		}
	}
	if err := validateWallTimeLimit(r.Limits.WallTimeLimitMilliseconds); err != nil {
		return err
	}
	if err := validateOutputSpoolLimit(r.Limits.OutputSpoolLimitBytes); err != nil {
		return err
	}
	fields := []struct {
		name  string
		value *int64
	}{
		{"cpu_request_milli", r.Requests.CPURequestMilli},
		{"memory_request_bytes", r.Requests.MemoryRequestBytes},
		{"cpu_limit_milli", r.Limits.CPULimitMilli},
		{"memory_limit_bytes", r.Limits.MemoryLimitBytes},
		{"pids_limit", r.Limits.PidsLimit},
	}
	for _, field := range fields {
		if field.value != nil && *field.value <= 0 {
			return NewError(CodeInvalidArgument, field.name, "must be greater than zero when present")
		}
	}
	if r.Limits.CPULimitMilli != nil && *r.Limits.CPULimitMilli < MinimumCPULimitMilli {
		return NewError(CodeInvalidArgument, "cpu_limit_milli", "must be at least 10 for the fixed 100000us cpu.max period")
	}
	if exceeds(r.Requests.CPURequestMilli, r.Limits.CPULimitMilli) {
		return NewError(CodeInvalidArgument, "cpu_request_milli", "must not exceed cpu_limit_milli")
	}
	if exceeds(r.Requests.MemoryRequestBytes, r.Limits.MemoryLimitBytes) {
		return NewError(CodeInvalidArgument, "memory_request_bytes", "must not exceed memory_limit_bytes")
	}
	return nil
}

// ResolveResourceLimits validates raw Sandbox policy and returns the complete immutable limit values copied into a ContainerSpec before provider work starts.
func ResolveResourceLimits(resources Resources) (ResolvedResourceLimits, error) {
	if err := resources.Validate(); err != nil {
		return ResolvedResourceLimits{}, err
	}
	var storage *storagepolicy.Policy
	if resources.Limits.Storage != nil {
		value, err := storagepolicy.Resolve(storagepolicy.AttemptUpperWork, *resources.Limits.Storage)
		if err != nil {
			return ResolvedResourceLimits{}, err
		}
		storage = &value
	}
	var workspaceStorage *storagepolicy.Policy
	if resources.Limits.WorkspaceStorage != nil {
		value, err := storagepolicy.Resolve(storagepolicy.WorkspaceData, *resources.Limits.WorkspaceStorage)
		if err != nil {
			return ResolvedResourceLimits{}, err
		}
		workspaceStorage = &value
	}
	resolved := ResolvedResourceLimits{
		WorkspaceStorage:          workspaceStorage,
		Storage:                   storage,
		IO:                        resources.Limits.IO.Clone(),
		WallTimeLimitMilliseconds: cloneInt64(resources.Limits.WallTimeLimitMilliseconds),
		OutputSpoolLimitBytes:     cloneInt64(resources.Limits.OutputSpoolLimitBytes),
		CPUUnlimited:              resources.Limits.CPULimitMilli == nil,
		CPULimitMilli:             cloneInt64(resources.Limits.CPULimitMilli),
		MemoryUnlimited:           resources.Limits.MemoryLimitBytes == nil,
		MemoryLimitBytes:          cloneInt64(resources.Limits.MemoryLimitBytes),
		PidsLimit:                 DefaultPidsLimit,
	}
	if resources.Limits.PidsLimit != nil {
		resolved.PidsLimit = *resources.Limits.PidsLimit
	}
	if err := resolved.Validate(); err != nil {
		return ResolvedResourceLimits{}, err
	}
	return resolved, nil
}

// Validate rejects ambiguous unlimited/value combinations and resolved values that a provider cannot enforce safely.
func (r ResolvedResourceLimits) Validate() error {
	if r.WorkspaceStorage != nil {
		if err := r.WorkspaceStorage.Validate(); err != nil {
			return NewError(CodeInvalidArgument, "resolved_limits.workspace_storage", err.Error())
		}
		if r.WorkspaceStorage.Scope != storagepolicy.WorkspaceData {
			return NewError(CodeInvalidArgument, "resolved_limits.workspace_storage.scope", "must be workspace_data")
		}
	}
	if r.Storage != nil {
		if err := r.Storage.Validate(); err != nil {
			return NewError(CodeInvalidArgument, "resolved_limits.storage", err.Error())
		}
		if r.Storage.Scope != storagepolicy.AttemptUpperWork {
			return NewError(CodeInvalidArgument, "resolved_limits.storage.scope", "must be attempt_upper_work")
		}
	}
	if r.IO != nil {
		if err := r.IO.Validate(); err != nil {
			return NewError(CodeInvalidArgument, "resolved_limits.io", err.Error())
		}
	}
	if err := validateWallTimeLimit(r.WallTimeLimitMilliseconds); err != nil {
		return err
	}
	if err := validateOutputSpoolLimit(r.OutputSpoolLimitBytes); err != nil {
		return err
	}
	if r.CPUUnlimited {
		if r.CPULimitMilli != nil {
			return NewError(CodeInvalidArgument, "resolved_limits.cpu", "unlimited CPU must not also contain a numeric limit")
		}
	} else if r.CPULimitMilli == nil || *r.CPULimitMilli < MinimumCPULimitMilli {
		return NewError(CodeInvalidArgument, "resolved_limits.cpu_limit_milli", "finite CPU must be at least 10")
	}
	if r.MemoryUnlimited {
		if r.MemoryLimitBytes != nil {
			return NewError(CodeInvalidArgument, "resolved_limits.memory", "unlimited memory must not also contain a numeric limit")
		}
	} else if r.MemoryLimitBytes == nil || *r.MemoryLimitBytes <= 0 {
		return NewError(CodeInvalidArgument, "resolved_limits.memory_limit_bytes", "finite memory must be greater than zero")
	}
	if r.PidsLimit <= 0 {
		return NewError(CodeInvalidArgument, "resolved_limits.pids_limit", "must be greater than zero")
	}
	return nil
}

// Clone copies finite optional values so a persisted ContainerSpec cannot alias Sandbox or caller memory.
func (r ResolvedResourceLimits) Clone() ResolvedResourceLimits {
	clone := r
	clone.Storage = storagepolicy.ClonePolicy(r.Storage)
	clone.WorkspaceStorage = storagepolicy.ClonePolicy(r.WorkspaceStorage)
	clone.IO = r.IO.Clone()
	clone.WallTimeLimitMilliseconds = cloneInt64(r.WallTimeLimitMilliseconds)
	clone.OutputSpoolLimitBytes = cloneInt64(r.OutputSpoolLimitBytes)
	clone.CPULimitMilli = cloneInt64(r.CPULimitMilli)
	clone.MemoryLimitBytes = cloneInt64(r.MemoryLimitBytes)
	return clone
}

// Clone returns a resource policy whose optional integer pointers do not alias the source.
func (r Resources) Clone() Resources {
	return Resources{Requests: r.Requests.Clone(), Limits: r.Limits.Clone()}
}

// Clone returns scheduling requests with independent optional integer values.
func (r ResourceRequests) Clone() ResourceRequests {
	return ResourceRequests{
		CPURequestMilli:    cloneInt64(r.CPURequestMilli),
		MemoryRequestBytes: cloneInt64(r.MemoryRequestBytes),
	}
}

// Clone returns enforcement limits with independent optional integer values.
func (r ResourceLimits) Clone() ResourceLimits {
	return ResourceLimits{
		Storage:                   storagepolicy.CloneLimits(r.Storage),
		WorkspaceStorage:          storagepolicy.CloneLimits(r.WorkspaceStorage),
		IO:                        r.IO.Clone(),
		WallTimeLimitMilliseconds: cloneInt64(r.WallTimeLimitMilliseconds),
		OutputSpoolLimitBytes:     cloneInt64(r.OutputSpoolLimitBytes),
		CPULimitMilli:             cloneInt64(r.CPULimitMilli),
		MemoryLimitBytes:          cloneInt64(r.MemoryLimitBytes),
		PidsLimit:                 cloneInt64(r.PidsLimit),
	}
}

// exceeds reports whether two present positive values violate request <= limit.
func exceeds(request, limit *int64) bool {
	return request != nil && limit != nil && *request > *limit
}

// cloneInt64 copies an optional integer so immutable specs cannot be mutated by aliasing.
func cloneInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	clone := *value
	return &clone
}

// validateOutputSpoolLimit validates explicit runtime output policy without defaulting historical unlimited logs.
func validateOutputSpoolLimit(value *int64) error {
	if value == nil {
		return nil
	}
	if _, err := outputquota.Resolve(*value); err != nil {
		return NewError(CodeInvalidArgument, "output_spool_limit_bytes", err.Error())
	}
	return nil
}
