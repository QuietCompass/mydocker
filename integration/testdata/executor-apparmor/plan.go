//go:build linux && amd64

package main

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"mydocker/internal/security"
	"mydocker/internal/strictjson"
)

const pinnedParserSHA = "85e67b4ebc2559cc84c7d256d14890b8a7521e0278aedd544e13a3204a387d05"
const privateRoot = "/run/mydocker-executor"
const commandProbe = "/opt/mydocker-apparmor-probe"
const maxArtifact = 32 << 20

var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// fixturePlan records immutable prepared inputs; its bytes need an independent
// operator freeze binding. A locally rewritten plan is not trusted provenance.
type fixturePlan struct {
	SchemaVersion    uint32                          `json:"schema_version"`
	VMUUID           string                          `json:"vm_uuid"`
	Policy           security.ExecutorAppArmorPolicy `json:"policy"`
	ParserSHA256     string                          `json:"parser_sha256"`
	ProbeSHA256      string                          `json:"probe_sha256"`
	SupervisorSHA256 string                          `json:"supervisor_sha256"`
	NativeCompleted  bool                            `json:"native_completed"`
}

// validatePlan admits only this fixed parser/template and a concrete expected VM;
// binary digests bind assets but do not independently prove their original source.
func validatePlan(plan fixturePlan) error {
	if plan.SchemaVersion != 1 || !canonicalUUID.MatchString(plan.VMUUID) || plan.VMUUID == "00000000-0000-0000-0000-000000000000" || plan.NativeCompleted || plan.ParserSHA256 != pinnedParserSHA {
		return errors.New("invalid or non-preparation fixture plan")
	}
	if err := plan.Policy.Validate(); err != nil {
		return err
	}
	for _, v := range []string{plan.ProbeSHA256, plan.SupervisorSHA256} {
		if len(v) != 64 {
			return errors.New("invalid binary digest")
		}
		raw, err := hex.DecodeString(v)
		if err != nil || hex.EncodeToString(raw) != v {
			return errors.New("noncanonical binary digest")
		}
	}
	return nil
}

// prepare writes a new unprivileged asset directory without executing parser,
// probe, profile changes, ptrace, namespaces or any other native acceptance work.
func prepare(out, uuid, scope string, uid, gid uint32, parserPath, probePath string) error {
	policy, err := security.ResolveExecutorAppArmor(scope, uid, gid)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(out) || !filepath.IsAbs(parserPath) || !filepath.IsAbs(probePath) {
		return errors.New("prepare paths must be absolute")
	}
	parser, err := boundedFile(parserPath, maxArtifact)
	if err != nil {
		return err
	}
	if hashBytes(parser) != pinnedParserSHA {
		return errors.New("parser differs from pinned official package")
	}
	probe, err := boundedFile(probePath, maxArtifact)
	if err != nil {
		return err
	}
	if err = staticAMD64(probe); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	supervisor, err := boundedFile(self, maxArtifact)
	if err != nil {
		return err
	}
	plan := fixturePlan{1, uuid, policy, hashBytes(parser), hashBytes(probe), hashBytes(supervisor), false}
	if err = validatePlan(plan); err != nil {
		return err
	}
	if err = os.Mkdir(out, 0700); err != nil {
		return err
	}
	for name, data := range map[string][]byte{"apparmor_parser": parser, "probe": probe, "supervisor": supervisor, "policy.apparmor": []byte(policy.Source), "policy-features": security.ExecutorAppArmorFeatureABI(), "empty-parser.conf": {}} {
		mode := os.FileMode(0600)
		if name == "apparmor_parser" || name == "probe" || name == "supervisor" {
			mode = 0700
		}
		if err = writeNew(filepath.Join(out, name), data, mode); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	return writeNew(filepath.Join(out, "plan.json"), append(raw, '\n'), 0600)
}

// readPlan rejects aliases, duplicates, omissions and trailing content before
// inspecting any guest state or performing profile/fixture mutation.
func readPlan(path string) (fixturePlan, error) {
	raw, err := boundedFile(path, 1<<20)
	if err != nil {
		return fixturePlan{}, err
	}
	var plan fixturePlan
	if err = strictjson.Decode(raw, &plan); err != nil {
		return plan, err
	}
	if err = validatePlan(plan); err != nil {
		return plan, err
	}
	var got map[string]json.RawMessage
	if err = json.Unmarshal(raw, &got); err != nil {
		return plan, err
	}
	canonical, err := json.Marshal(plan)
	if err != nil {
		return plan, err
	}
	var wanted map[string]json.RawMessage
	_ = json.Unmarshal(canonical, &wanted)
	if len(got) != len(wanted) {
		return plan, errors.New("incomplete plan")
	}
	for key := range wanted {
		if len(got[key]) == 0 || bytes.Equal(got[key], []byte("null")) {
			return plan, fmt.Errorf("missing plan field %s", key)
		}
	}
	if err = security.ValidateExecutorAppArmorJSON(got["policy"], plan.Policy); err != nil {
		return plan, err
	}
	return plan, nil
}

// staticAMD64 forbids dynamic or foreign-architecture probes so no guest library
// search or loader injection can change the audited single-thread bootstrap.
func staticAMD64(raw []byte) error {
	binary, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer binary.Close()
	if binary.Class != elf.ELFCLASS64 || binary.Machine != elf.EM_X86_64 || binary.Type != elf.ET_EXEC {
		return errors.New("probe must be a static amd64 ET_EXEC")
	}
	for _, program := range binary.Progs {
		if program.Type == elf.PT_INTERP {
			return errors.New("probe has a dynamic interpreter")
		}
	}
	return nil
}

// boundedFile reads ordinary artifacts with a strict byte bound and retains errors.
func boundedFile(path string, limit int64) (raw []byte, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return boundedRead(f, limit)
}

// boundedRead rejects oversized data and any non-EOF read error, including errors accompanying a valid prefix.
func boundedRead(reader io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("fixture input exceeds bound")
	}
	return raw, nil
}

// writeNew creates an exclusive evidence artifact; it never replaces an earlier run.
func writeNew(path string, raw []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(raw)
	syncErr := f.Sync()
	closeErr := f.Close()
	return errors.Join(writeErr, syncErr, closeErr)
}

// hashBytes binds complete evidence bytes without treating a hash as provenance.
func hashBytes(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

// closeFixtureFile relinquishes one owned file exactly once while retaining its
// Close error. Clearing ownership prevents a retry from closing a reused FD.
func closeFixtureFile(file **os.File) error {
	if *file == nil {
		return nil
	}
	owned := *file
	*file = nil
	return owned.Close()
}
