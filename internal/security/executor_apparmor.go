package security

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"runtime"

	"mydocker/internal/strictjson"
)

// ExecutorAppArmorV1 identifies a fixed source template, not an enabled execution profile.
const ExecutorAppArmorV1 = "executor-apparmor-v1"

const maximumAppArmorInputBytes = 1 << 20

// ExecutorAppArmorPolicy binds a fixed E/C source template to an explicit non-root
// identity and owner-selected scope. UID/GID require independent kernel readback;
// AppArmor source does not enforce them. This value carries no live process authority.
type ExecutorAppArmorPolicy struct {
	SchemaVersion       uint32 `json:"schema_version"`
	Profile             string `json:"profile"`
	OS                  string `json:"os"`
	Architecture        string `json:"architecture"`
	Scope               string `json:"scope"`
	UID                 uint32 `json:"uid"`
	GID                 uint32 `json:"gid"`
	ExecutorProfile     string `json:"executor_profile"`
	CommandProfile      string `json:"command_profile"`
	CommandLabel        string `json:"command_label"`
	Transition          string `json:"transition"`
	PrivateRoot         string `json:"private_root"`
	ControlSocket       string `json:"control_socket"`
	WorkspaceRoot       string `json:"workspace_root"`
	Source              string `json:"source"`
	SourceSHA256        string `json:"source_sha256"`
	PolicyFeatureABI    string `json:"policy_feature_abi"`
	PolicyFeatureSHA256 string `json:"policy_feature_sha256"`
}

// ResolveExecutorAppArmor renders only reviewed policy text; scope is a canonical
// SHA-256-shaped owner tag, not proof of ownership. No parser, filesystem or kernel action runs.
func ResolveExecutorAppArmor(scope string, uid, gid uint32) (ExecutorAppArmorPolicy, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return ExecutorAppArmorPolicy{}, errors.New("executor AppArmor template requires linux/amd64")
	}
	if !executorAppArmorDigest(scope) || uid == 0 || gid == 0 || uid == ^uint32(0) || gid == ^uint32(0) {
		return ExecutorAppArmorPolicy{}, errors.New("executor AppArmor requires canonical scope and explicit non-root UID/GID")
	}
	executor := "mydocker-executor-v1-" + scope
	command := executor + "-command"
	label := executor + "//&" + command
	source := executorAppArmorSource(executor, command, label)
	return ExecutorAppArmorPolicy{SchemaVersion: 1, Profile: ExecutorAppArmorV1, OS: "linux", Architecture: "amd64", Scope: scope, UID: uid, GID: gid,
		ExecutorProfile: executor, CommandProfile: command, CommandLabel: label, Transition: "stack_onexec", PrivateRoot: "/run/mydocker-executor",
		ControlSocket: "/run/mydocker-executor/control.sock", WorkspaceRoot: "/workspace", Source: source, SourceSHA256: executorAppArmorHash([]byte(source)),
		PolicyFeatureABI: "apparmor-4.0", PolicyFeatureSHA256: executorAppArmorHash([]byte(executorAppArmorABI40))}, nil
}

// Validate rejects changes to fixed source, labels, identity constraints and ABI input
// even when the caller recomputes a matching source digest; it does not prove enforcement.
func (policy ExecutorAppArmorPolicy) Validate() error {
	expected, err := ResolveExecutorAppArmor(policy.Scope, policy.UID, policy.GID)
	if policy.Profile == ExecutorAppArmorExternalV1 {
		expected, err = ResolveExecutorAppArmorExternal(policy.Scope, policy.UID, policy.GID)
	}
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(policy, expected) {
		return errors.New("executor AppArmor policy differs from fixed template")
	}
	return nil
}

// EvidenceDigest binds canonical complete template input after fixed-value validation;
// final-exec callers must independently verify its original UID/GID and owner scope.
func (policy ExecutorAppArmorPolicy) EvidenceDigest() (string, error) {
	if err := policy.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}
	return executorAppArmorHash(raw), nil
}

// ExecutorAppArmorFeatureABI returns a fresh copy of the pinned upstream 4.0
// policy feature input. It is not evidence of the running kernel's capabilities.
func ExecutorAppArmorFeatureABI() []byte { return []byte(executorAppArmorABI40) }

// ValidateExecutorAppArmorJSON compares a complete strict document to an original
// trusted policy. Callers cannot use an altered expected source to authorize its own bytes.
func ValidateExecutorAppArmorJSON(payload []byte, expected ExecutorAppArmorPolicy) error {
	if len(payload) > maximumAppArmorInputBytes {
		return errors.New("executor AppArmor JSON exceeds bounded size")
	}
	if err := expected.Validate(); err != nil {
		return err
	}
	var actual ExecutorAppArmorPolicy
	if err := strictjson.Decode(payload, &actual); err != nil {
		return err
	}
	if !reflect.DeepEqual(actual, expected) {
		return errors.New("executor AppArmor JSON differs from bound template")
	}
	canonical, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	var decoded, wanted any
	for _, input := range []struct {
		raw   []byte
		value *any
	}{{payload, &decoded}, {canonical, &wanted}} {
		decoder := json.NewDecoder(bytes.NewReader(input.raw))
		decoder.UseNumber()
		if err := decoder.Decode(input.value); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(decoded, wanted) {
		return errors.New("executor AppArmor JSON omits canonical fields")
	}
	return nil
}

// ReadExecutorAppArmorLabel strictly compares bounded attr/current bytes, including
// enforce mode and the full ordered compound label. The reader must come from the
// caller's verified, stopped process; arbitrary readers are not kernel authority.
func ReadExecutorAppArmorLabel(reader io.Reader, expected ExecutorAppArmorPolicy, role string) (string, error) {
	if err := expected.Validate(); err != nil {
		return "", err
	}
	label := expected.ExecutorProfile
	if role == "command" {
		label = expected.CommandLabel
	} else if role != "executor" {
		return "", errors.New("executor AppArmor role must be executor or command")
	}
	raw, err := readExecutorAppArmorInput(reader, 4096)
	if err != nil {
		return "", err
	}
	if string(raw) != label+" (enforce)\n" {
		return "", errors.New("AppArmor label, namespace, component order or enforce mode differs")
	}
	return label, nil
}

// CompareExecutorAppArmorRawData compares full bounded, uncompressed loaded bytes
// with the trusted compiler's original output. It neither invokes that compiler nor
// proves the reader is current AAFS: callers must hold/recheck source and revision identity.
func CompareExecutorAppArmorRawData(reader io.Reader, compiled []byte, expectedSHA256 string) error {
	if len(compiled) == 0 || len(compiled) > maximumAppArmorInputBytes || !executorAppArmorDigest(expectedSHA256) || executorAppArmorHash(compiled) != expectedSHA256 {
		return errors.New("AppArmor compiler output is empty, oversized or differs from its original digest")
	}
	actual, err := readExecutorAppArmorInput(reader, maximumAppArmorInputBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, compiled) {
		return errors.New("loaded AppArmor raw_data differs from original compiler output")
	}
	return nil
}

// readExecutorAppArmorInput consumes at most limit+1 bytes and rejects any reader
// error, including an error accompanying a complete-looking prefix; it never closes borrowed input.
func readExecutorAppArmorInput(reader io.Reader, limit int64) ([]byte, error) {
	if reader == nil {
		return nil, errors.New("AppArmor input reader is nil")
	}
	raw, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || int64(len(raw)) > limit {
		return nil, errors.New("AppArmor input is empty or oversized")
	}
	return raw, nil
}

// executorAppArmorDigest accepts only canonical lower-case SHA-256 text for scope and evidence bindings.
func executorAppArmorDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// executorAppArmorHash computes input evidence without treating a matching digest as authorization.
func executorAppArmorHash(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
