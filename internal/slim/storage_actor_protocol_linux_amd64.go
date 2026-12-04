//go:build linux && amd64

package slim

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

const storageActorProtocolVersion uint32 = 1
const storageActorFrameLimit = 2 << 20
const storageActorFailureLimit = 4096
const storageActorBirthFD = 3
const storageActorUTSFD = 4
const storageActorIPCFD = 5
const storageActorNetworkFD = 6
const storageActorAAParentFD = 7
const storageActorAAChildFD = 8
const storageActorShimFD = 9
const storageActorApplicationSpoolFD = 10
const storageActorExecutableTreeFD = 11
const storageActorSpoolTreeFD = 12
const storageActorCgroupFD = 13
const storageActorInputSeals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL | unix.F_SEAL_EXEC

// storageActorFileOriginal binds a retained inherited object without granting
// permission to reopen a path. Directory flags and filesystem type are checked
// separately for Sandbox namespaces, AppArmor originals and the static shim.
type storageActorFileOriginal struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Size   int64  `json:"size"`
	Magic  int64  `json:"magic"`
}

// storageActorBirthInput is a private immutable protocol, independent of final
// RuntimeConfig and FileStore versions. The actor creates it only after opening
// all actual inherited originals; no API caller supplies FD numbers or host paths.
type storageActorBirthInput struct {
	ProjectionMounts *[2]uint64                          `json:"projection_mounts,omitempty"`
	SchemaVersion    uint32                              `json:"schema_version"`
	Incarnation      string                              `json:"actor_incarnation"`
	BootID           string                              `json:"boot_id"`
	Request          providerapi.ExecutorNewbornRequest  `json:"request"`
	RequestSHA256    string                              `json:"request_sha256"`
	CgroupPath       string                              `json:"cgroup_path"`
	Cgroup           quotaPinIdentity                    `json:"cgroup"`
	Namespaces       []isolation.NamespaceEvidence       `json:"sandbox_namespaces"`
	ParentNamespaces map[string]uint64                   `json:"parent_namespaces"`
	AAParent         storageActorFileOriginal            `json:"apparmor_parent"`
	AAChild          storageActorFileOriginal            `json:"apparmor_child"`
	StaticShim       storageActorFileOriginal            `json:"static_shim"`
	StaticShimSHA256 string                              `json:"static_shim_sha256"`
	ApplicationSpool *storageActorApplicationSpoolRecord `json:"application_spool,omitempty"`
}

// validate preserves all parent and request bindings before any child setns.
// It only checks structure; the role must compare every descriptor to these
// values, its actual PID1 identity, boot and namespace observations before ACK.
func (input storageActorBirthInput) validate() error {
	if err := input.validateApplicationSpool(); err != nil {
		return err
	}
	if !validDigest(input.Incarnation) || !validDigest(input.StaticShimSHA256) || !canonicalStorageActorBoot(input.BootID) {
		return errors.New("storage actor birth protocol identity invalid")
	}
	digest, err := input.Request.EvidenceDigest()
	if err != nil || digest != input.RequestSHA256 {
		return errors.Join(errors.New("storage actor birth request differs"), err)
	}
	if !cleanAbsoluteNonRoot(input.CgroupPath) || strings.ContainsRune(input.CgroupPath, '\x00') {
		return errors.New("storage actor birth cgroup path invalid")
	}
	parent := fmt.Sprintf("sandbox-%x", sha256.Sum256([]byte(input.Request.SandboxID)))
	leaf := fmt.Sprintf("attempt-%x", sha256.Sum256([]byte(input.Request.AttemptID)))
	if filepath.Base(input.CgroupPath) != leaf || filepath.Base(filepath.Dir(input.CgroupPath)) != parent || input.Cgroup.Magic != unix.CGROUP2_SUPER_MAGIC || input.Cgroup.Mode&unix.S_IFMT != unix.S_IFDIR || input.Cgroup.Device == 0 || input.Cgroup.Inode == 0 || input.Cgroup.MountID == 0 || input.Cgroup.UniqueMountID == 0 {
		return errors.New("storage actor birth cgroup original incomplete")
	}
	if len(input.Namespaces) != 3 {
		return errors.New("storage actor birth requires three original Sandbox namespaces")
	}
	for i, kind := range []isolation.NamespaceType{isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork} {
		original := input.Namespaces[i]
		if original.Validate() != nil || original.Type != kind || original.Owner != input.Namespaces[0].Owner || original.Owner.BootID != input.BootID {
			return errors.New("storage actor Sandbox namespace originals differ")
		}
		receipt := []ownership.Receipt{input.Request.SandboxNamespaces.UTS, input.Request.SandboxNamespaces.IPC, input.Request.SandboxNamespaces.Network}[i]
		digest, err := ownership.EvidenceDigest(original)
		if err != nil || digest != receipt.Attributes[launcherEvidenceAttribute] {
			return errors.Join(errors.New("storage actor Sandbox original differs from adopted receipt"), err)
		}
	}
	keys := []string{"mnt", "pid", "uts", "ipc", "net", "user", "cgroup"}
	if len(input.ParentNamespaces) != len(keys) {
		return errors.New("storage actor parent namespace inventory incomplete")
	}
	for _, key := range keys {
		if input.ParentNamespaces[key] == 0 {
			return errors.New("storage actor parent namespace identity missing")
		}
	}
	for _, aa := range []storageActorFileOriginal{input.AAParent, input.AAChild} {
		if aa.Device == 0 || aa.Inode == 0 || aa.Magic != 0x5a3c69f0 || aa.Mode&unix.S_IFMT != unix.S_IFDIR || aa.UID != 0 || aa.GID != 0 || aa.Mode&0022 != 0 {
			return errors.New("storage actor AppArmor directory original incomplete")
		}
	}
	if input.AAParent.Device != input.AAChild.Device || input.AAParent.Inode == input.AAChild.Inode {
		return errors.New("storage actor AppArmor child aliases its parent")
	}
	shim := input.StaticShim
	if shim.Device == 0 || shim.Inode == 0 || shim.Mode&unix.S_IFMT != unix.S_IFREG || shim.Mode&0022 != 0 || shim.Mode&0111 == 0 || shim.UID != 0 || shim.GID != 0 || shim.Size <= 0 || shim.Size > 64<<20 {
		return errors.New("storage actor static shim original invalid")
	}
	return nil
}

// canonicalStorageActorBoot requires the same nonzero lowercase UUID vocabulary
// as the original Linux process identities, rather than accepting length alone.
func canonicalStorageActorBoot(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	flat := strings.ReplaceAll(value, "-", "")
	decoded, err := hex.DecodeString(flat)
	return err == nil && len(decoded) == 16 && hex.EncodeToString(decoded) == flat && !bytes.Equal(decoded, make([]byte, 16))
}

// encodeStorageActorBirth seals the complete validated request and live parent
// inputs; its digest travels in the fixed trusted child's argv independently.
func encodeStorageActorBirth(input storageActorBirthInput) ([]byte, string, error) {
	if err := input.validate(); err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(input)
	if err != nil || len(raw) == 0 || len(raw) > storageActorFrameLimit {
		return nil, "", errors.Join(errors.New("storage actor birth exceeds bound"), err)
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

// decodeStorageActorBirth rejects ambiguous or reordered JSON and changed bytes
// before interpreting original namespace or quota intent. Unknown versions are
// diagnostic failures, never a migration or a fresh initialization request.
func decodeStorageActorBirth(raw []byte, digest string) (storageActorBirthInput, error) {
	var input storageActorBirthInput
	sum := sha256.Sum256(raw)
	if len(raw) == 0 || len(raw) > storageActorFrameLimit || !validDigest(digest) || hex.EncodeToString(sum[:]) != digest {
		return input, errors.New("storage actor birth digest or size differs")
	}
	if err := strictjson.Decode(raw, &input); err != nil {
		return input, err
	}
	if err := input.validate(); err != nil {
		return storageActorBirthInput{}, err
	}
	canonical, err := json.Marshal(input)
	if err != nil || !bytes.Equal(canonical, raw) {
		return storageActorBirthInput{}, errors.Join(errors.New("storage actor birth is not canonical"), err)
	}
	return input, nil
}

// storageActorFrame uses only original inherited pipes. Payload is canonical
// stage-specific data, never SCM_RIGHTS, an arbitrary cleanup callback or a PID
// claimed by a remote client. Every received phase must join the live owner.
type storageActorFrame struct {
	SchemaVersion uint32          `json:"schema_version"`
	Binding       string          `json:"binding"`
	Sequence      uint64          `json:"sequence"`
	Action        string          `json:"action"`
	Payload       json.RawMessage `json:"payload,omitempty"`
	Failure       string          `json:"failure,omitempty"`
}

// writeStorageActorFrame emits exactly one bounded header/body pair. A partial
// write is an unknown transaction; callers must taint, not resend the effect.
func writeStorageActorFrame(writer io.Writer, frame storageActorFrame) error {
	if writer == nil || frame.SchemaVersion != storageActorProtocolVersion || !validDigest(frame.Binding) || frame.Action == "" || len(frame.Action) > 64 || len(frame.Failure) > storageActorFailureLimit {
		return errors.New("storage actor frame identity invalid")
	}
	raw, err := json.Marshal(frame)
	if err != nil || len(raw) == 0 || len(raw) > storageActorFrameLimit {
		return errors.Join(errors.New("storage actor frame exceeds bound"), err)
	}
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32(len(raw)))
	for _, part := range [][]byte{header[:], raw} {
		n, err := writer.Write(part)
		if err != nil || n != len(part) {
			return errors.Join(io.ErrShortWrite, err)
		}
	}
	return nil
}

// readStorageActorFrame requires one exact canonical bounded message; EOF,
// truncation or a failure frame is not an acknowledgement of the pending effect.
func readStorageActorFrame(reader io.Reader) (storageActorFrame, error) {
	var frame storageActorFrame
	var header [4]byte
	if reader == nil {
		return frame, errors.New("missing storage actor frame reader")
	}
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return frame, err
	}
	length := binary.LittleEndian.Uint32(header[:])
	if length == 0 || length > storageActorFrameLimit {
		return frame, errors.New("storage actor frame size invalid")
	}
	raw := make([]byte, length)
	if _, err := io.ReadFull(reader, raw); err != nil {
		return frame, err
	}
	if err := strictjson.Decode(raw, &frame); err != nil {
		return frame, err
	}
	canonical, err := json.Marshal(frame)
	if err != nil || !bytes.Equal(raw, canonical) || frame.SchemaVersion != storageActorProtocolVersion || !validDigest(frame.Binding) || frame.Action == "" || len(frame.Action) > 64 || len(frame.Failure) > storageActorFailureLimit {
		return storageActorFrame{}, errors.Join(errors.New("storage actor frame is incomplete or noncanonical"), err)
	}
	return frame, nil
}

// storageActorSealedInput abstracts only same-FD reads for deterministic ordinary
// fault tests. Production always supplies the inherited original and UID zero.
type storageActorSealedInput interface {
	io.ReaderAt
	stat() (unix.Stat_t, error)
	seals() (int, error)
	close() error
}

// storageActorSystemInput keeps read offsets independent of the shared OFD.
type storageActorSystemInput struct{ *os.File }

// stat observes the held anonymous inode before and after its bounded read.
func (input storageActorSystemInput) stat() (value unix.Stat_t, err error) {
	err = unix.Fstat(int(input.Fd()), &value)
	return value, err
}

// seals checks every write/size/exec seal on the original descriptor.
func (input storageActorSystemInput) seals() (int, error) {
	return unix.FcntlInt(input.Fd(), unix.F_GET_SEALS, 0)
}

// close consumes this input once; errors cannot preserve decode authority.
func (input storageActorSystemInput) close() error { return input.Close() }

// readStorageActorSealedInput keeps the exact immutable inode/owner/seal contract
// and does not seek the shared producer cursor. The bootstrap keeps fd3 through
// its namespace reexec, then consumes it exactly once before reporting newborn.
func readStorageActorSealedInput(input storageActorSealedInput, consume bool) (raw []byte, resultErr error) {
	if input == nil {
		return nil, errors.New("missing storage actor sealed input")
	}
	defer func() {
		if consume {
			resultErr = errors.Join(resultErr, input.close())
		}
		if resultErr != nil {
			raw = nil
		}
	}()
	before, err := input.stat()
	if err != nil {
		return nil, err
	}
	if before.Mode != unix.S_IFREG|0600 || before.Uid != 0 || before.Gid != 0 || before.Nlink != 0 || before.Size <= 0 || before.Size > storageActorFrameLimit {
		return nil, errors.New("storage actor input is not private root-owned anonymous regular data")
	}
	seals, err := input.seals()
	if err != nil || seals != storageActorInputSeals {
		return nil, errors.Join(errors.New("storage actor input seals differ"), err)
	}
	raw, err = io.ReadAll(io.NewSectionReader(input, 0, before.Size))
	if err != nil || int64(len(raw)) != before.Size {
		return nil, errors.Join(io.ErrUnexpectedEOF, err)
	}
	after, err := input.stat()
	if err != nil {
		return nil, err
	}
	if before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode || before.Uid != after.Uid || before.Gid != after.Gid || before.Nlink != after.Nlink || before.Size != after.Size {
		return nil, errors.New("storage actor input inode changed")
	}
	again, err := input.seals()
	if err != nil || again != seals {
		return nil, errors.Join(errors.New("storage actor input seals changed"), err)
	}
	return raw, nil
}

// storageActorReplyMatches accepts only the original request's next exact ACK;
// byte-identical request replay belongs to the actor journal, never this pipe.
func storageActorReplyMatches(frame storageActorFrame, binding string, sequence uint64, action string, payload any) error {
	expected, err := json.Marshal(payload)
	if payload == nil {
		expected = nil
	}
	if err != nil {
		return err
	}
	if frame.SchemaVersion != storageActorProtocolVersion || frame.Binding != binding || frame.Sequence != sequence || frame.Action != action || frame.Failure != "" || !reflect.DeepEqual(frame.Payload, json.RawMessage(expected)) {
		return errors.New("storage actor original reply differs")
	}
	return nil
}
