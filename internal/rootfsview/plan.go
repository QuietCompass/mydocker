// Package rootfsview resolves fixed, versioned additions to an Attempt's private
// rootfs view. A validated plan is launch intent, never proof of a mounted view.
package rootfsview

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/strictjson"
)

// ProfilePrivateDevptsV1 selects the fixed first private devpts rootfs view.
const ProfilePrivateDevptsV1 = "private-devpts-v1"

const maximumPlanJSONBytes = 1 << 20

// Plan records every effective mount and link setting in immutable launch
// evidence. Callers must validate before use; fields are not policy overrides.
type Plan struct {
	SchemaVersion  uint32 `json:"schema_version"`
	Profile        string `json:"profile"`
	Filesystem     string `json:"filesystem"`
	MountTarget    string `json:"mount_target"`
	MountSource    string `json:"mount_source"`
	MountNoSUID    bool   `json:"mount_nosuid"`
	MountNoExec    bool   `json:"mount_noexec"`
	MountNoDev     bool   `json:"mount_nodev"`
	MountRelatime  bool   `json:"mount_relatime"`
	SlaveMode      uint32 `json:"slave_mode"`
	PTMXMode       uint32 `json:"ptmx_mode"`
	PTYLimit       uint32 `json:"pty_limit"`
	PTMXLink       string `json:"ptmx_link"`
	PTMXLinkTarget string `json:"ptmx_link_target"`
}

// Resolve returns the complete fixed plan for an explicit supported selector.
// Legacy callers handle a missing selector themselves; empty or unknown values
// never silently acquire a mount. Resolution performs no host operations.
func Resolve(profile string) (Plan, error) {
	if profile != ProfilePrivateDevptsV1 {
		return Plan{}, errors.New("unsupported rootfs view profile")
	}
	return Plan{
		SchemaVersion: 1, Profile: ProfilePrivateDevptsV1, Filesystem: "devpts",
		MountTarget: "/dev/pts", MountSource: "devpts", MountNoSUID: true,
		MountNoExec: true, MountNoDev: false, MountRelatime: true,
		SlaveMode: 0o600, PTMXMode: 0o666, PTYLimit: 32,
		PTMXLink: "/dev/ptmx", PTMXLinkTarget: "pts/ptmx",
	}, nil
}

// Validate rejects any field that differs from the complete fixed profile,
// including newer schema versions, weakened mount flags and changed link paths.
func (plan Plan) Validate() error {
	expected, err := Resolve(plan.Profile)
	if err != nil {
		return err
	}
	if plan != expected {
		return errors.New("effective rootfs view differs from fixed private-devpts-v1 plan")
	}
	return nil
}

// Clone returns an independent value for callers retaining launch input. Plan
// contains only value fields, so no mutable storage is shared by this copy.
func (plan Plan) Clone() Plan {
	return plan
}

// EvidenceDigest validates the complete fixed plan before hashing deterministic
// JSON. This binds launch intent and does not attest to kernel mount state.
func (plan Plan) EvidenceDigest() (string, error) {
	if err := plan.Validate(); err != nil {
		return "", err
	}
	payload, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

// ValidatePlanJSON requires one complete serialized plan matching validated
// caller intent. Unknown, omitted, null, duplicate and case-aliased fields are
// rejected, including the deliberately false mount_nodev field. Object order
// and whitespace are immaterial; validation has no filesystem side effects.
func ValidatePlanJSON(payload []byte, plan Plan) error {
	if len(payload) > maximumPlanJSONBytes {
		return errors.New("effective rootfs view exceeds its JSON size limit")
	}
	if err := plan.Validate(); err != nil {
		return fmt.Errorf("expected rootfs view plan: %w", err)
	}
	var decoded Plan
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return fmt.Errorf("decode effective rootfs view: %w", err)
	}
	if decoded != plan {
		return errors.New("serialized rootfs view differs from bound plan")
	}
	canonical, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	var actual, expected any
	for _, input := range []struct {
		payload []byte
		value   *any
	}{{payload, &actual}, {canonical, &expected}} {
		decoder := json.NewDecoder(bytes.NewReader(input.payload))
		decoder.UseNumber()
		if err := decoder.Decode(input.value); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		return errors.New("effective rootfs view must contain every canonical plan field")
	}
	return nil
}
