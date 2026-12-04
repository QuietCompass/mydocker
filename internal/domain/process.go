package domain

import (
	"path/filepath"
	"strings"
	"time"
)

// EnvVar preserves one environment entry as structured name and value data.
type EnvVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Validate rejects values that exec-style APIs cannot represent safely.
func (v EnvVar) Validate() error {
	if v.Name == "" {
		return NewError(CodeInvalidArgument, "environment.name", "must not be empty")
	}
	if strings.ContainsAny(v.Name, "=\x00") {
		return NewError(CodeInvalidArgument, "environment.name", "must not contain '=' or NUL")
	}
	if strings.ContainsRune(v.Value, '\x00') {
		return NewError(CodeInvalidArgument, "environment.value", "must not contain NUL")
	}
	return nil
}

// TerminationPolicy expresses graceful-stop intent without inventing a default signal.
type TerminationPolicy struct {
	Signal           string        `json:"signal,omitempty"`
	GracePeriod      time.Duration `json:"grace_period,omitempty"`
	EscalationSignal string        `json:"escalation_signal,omitempty"`
}

// Validate accepts either an entirely unspecified policy or a complete explicit policy.
func (p TerminationPolicy) Validate() error {
	if p.GracePeriod < 0 {
		return NewError(CodeInvalidArgument, "termination.grace_period", "must not be negative")
	}
	if p.Signal == "" && p.GracePeriod == 0 && p.EscalationSignal == "" {
		return nil
	}
	if strings.TrimSpace(p.Signal) == "" || strings.ContainsRune(p.Signal, '\x00') {
		return NewError(CodeInvalidArgument, "termination.signal", "must be an explicit signal name")
	}
	if strings.TrimSpace(p.EscalationSignal) == "" || strings.ContainsRune(p.EscalationSignal, '\x00') {
		return NewError(CodeInvalidArgument, "termination.escalation_signal",
			"must be an explicit escalation signal name")
	}
	return nil
}

// ExecutionSecuritySpec selects one immutable built-in execution policy and
// explicit non-root identity. It does not grant configurable capabilities or
// introduce a second source of resource limits beside SandboxSpec.Resources.
type ExecutionSecuritySpec struct {
	Profile string `json:"profile"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
}

// Validate requires the supported fixed policy and explicit non-root IDs;
// the all-ones ID is excluded because Linux identity syscalls use it as a sentinel.
func (s ExecutionSecuritySpec) Validate() error {
	if s.Profile != "restricted-v1" {
		return NewError(CodeInvalidArgument, "security.profile", "must be restricted-v1")
	}
	if s.UID == 0 || s.UID == ^uint32(0) {
		return NewError(CodeInvalidArgument, "security.uid", "must be between 1 and 4294967294")
	}
	if s.GID == 0 || s.GID == ^uint32(0) {
		return NewError(CodeInvalidArgument, "security.gid", "must be between 1 and 4294967294")
	}
	return nil
}

// ProcessSpec preserves structured execution intent. A nil Security retains
// the legacy unrestricted semantics and must never acquire implicit defaults.
type ProcessSpec struct {
	Argv             []string               `json:"argv"`
	Environment      []EnvVar               `json:"environment,omitempty"`
	WorkingDirectory string                 `json:"working_directory,omitempty"`
	Termination      TerminationPolicy      `json:"termination,omitempty"`
	Security         *ExecutionSecuritySpec `json:"security,omitempty"`
	Executor         *ExecutorSpec          `json:"executor,omitempty"`
}

// Validate checks complete structured process data while preserving empty
// arguments after argv[0] and duplicate environment names for existing API
// compatibility.
func (p ProcessSpec) Validate() error {
	return p.validate(false)
}

// ValidateImageOverride accepts a nil argv so immutable Image config may
// supply Entrypoint/Cmd later, while rejecting an explicitly empty argv and
// applying every other exec-safety check immediately.
func (p ProcessSpec) ValidateImageOverride() error {
	return p.validate(true)
}

// validate applies structured execution and optional Executor selection checks
// before Image resolution. An Executor always has an explicit, restricted launch
// and never obtains an executable or identity from implicit Image defaults.
func (p ProcessSpec) validate(allowAbsentArgv bool) error {
	if p.Argv == nil && allowAbsentArgv {
		// The verified Image config must resolve argv before process creation.
	} else if len(p.Argv) == 0 || p.Argv[0] == "" {
		return NewError(CodeInvalidArgument, "argv", "must contain a non-empty executable at index zero")
	} else if !filepath.IsAbs(p.Argv[0]) || filepath.Clean(p.Argv[0]) != p.Argv[0] {
		return NewError(CodeInvalidArgument, "argv[0]", "must be a clean absolute executable path")
	}
	for _, arg := range p.Argv {
		if strings.ContainsRune(arg, '\x00') {
			return NewError(CodeInvalidArgument, "argv", "must not contain NUL")
		}
	}
	for _, variable := range p.Environment {
		if err := variable.Validate(); err != nil {
			return err
		}
	}
	if strings.ContainsRune(p.WorkingDirectory, '\x00') {
		return NewError(CodeInvalidArgument, "working_directory", "must not contain NUL")
	}
	if p.WorkingDirectory != "" && (!filepath.IsAbs(p.WorkingDirectory) || filepath.Clean(p.WorkingDirectory) != p.WorkingDirectory) {
		return NewError(CodeInvalidArgument, "working_directory", "must be empty or a clean absolute path")
	}
	if p.Security != nil {
		if err := p.Security.Validate(); err != nil {
			return err
		}
	}
	if p.Executor != nil {
		if err := p.Executor.Validate(); err != nil {
			return err
		}
		if p.Security == nil || len(p.Argv) == 0 || p.WorkingDirectory == "" {
			return NewError(CodeInvalidArgument, "executor", "requires explicit restricted identity, argv and working directory")
		}
	}
	return p.Termination.Validate()
}

// Clone returns independent argv, environment, security and Executor intent
// while preserving absent legacy selections and their serialized bytes.
func (p ProcessSpec) Clone() ProcessSpec {
	clone := p
	clone.Argv = append([]string(nil), p.Argv...)
	clone.Environment = append([]EnvVar(nil), p.Environment...)
	if p.Security != nil {
		security := *p.Security
		clone.Security = &security
	}
	clone.Executor = p.Executor.Clone()
	return clone
}

// KillPlan is a side-effect-free description for a later verified process controller.
type KillPlan struct {
	Signal           string
	GracePeriod      time.Duration
	EscalationSignal string
}

// NewKillPlan validates explicit graceful-stop intent without sending a signal.
func NewKillPlan(policy TerminationPolicy) (KillPlan, error) {
	if err := policy.Validate(); err != nil {
		return KillPlan{}, err
	}
	if policy.Signal == "" {
		return KillPlan{}, NewError(CodeInvalidArgument, "termination", "an explicit policy is required")
	}
	return KillPlan{
		Signal: policy.Signal, GracePeriod: policy.GracePeriod,
		EscalationSignal: policy.EscalationSignal,
	}, nil
}
