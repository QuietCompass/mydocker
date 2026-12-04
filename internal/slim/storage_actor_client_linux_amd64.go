//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

// StorageActorClient reconnects only to the original live filesystem actor.
// It owns no Attempt wait/pin/source capability and cannot activate a dead
// actor's journal. Every RPC independently authenticates actual root peer PID,
// boot/start/pidns/executable and a held pidfd before and after its response.
type StorageActorClient struct {
	socket string
	origin storageActorOrigin
}

// storageActorRPCRequest binds a single connection's response nonce while the
// typed Body retains the original domain operation/fingerprint across retries.
type storageActorRPCRequest struct {
	Nonce string          `json:"nonce"`
	Body  json.RawMessage `json:"body"`
}

// storageActorRPCResponse returns one concrete receipt or an explicit failure.
// Neither an empty success body nor arbitrary serialized evidence is accepted.
type storageActorRPCResponse struct {
	Nonce   string            `json:"nonce"`
	Receipt ownership.Receipt `json:"receipt"`
}

// OpenStorageActorClient reads the original private actor birth, then proves
// that the configured root-only socket belongs to that still-live process.
// Missing/dead/replaced actors return an error; this function never launches,
// reopens an allocator, initializes history, or synthesizes absence.
func OpenStorageActorClient(ctx context.Context, controllerRoot string) (*StorageActorClient, error) {
	if ctx == nil || ctx.Err() != nil || !cleanAbsoluteNonRoot(controllerRoot) {
		return nil, errors.New("storage actor client requires an exact controller root")
	}
	origin, err := readStorageActorClientOrigin(filepath.Join(controllerRoot, "journal"))
	if err != nil {
		return nil, err
	}
	client := &StorageActorClient{socket: filepath.Join(controllerRoot, "actor.sock"), origin: origin}
	connection, err := client.dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := connection.close(); err != nil {
		return nil, err
	}
	return client, nil
}

// RequireExecutorStaticShim checks the original mode for a fresh external
// Executor Create, then authenticates the live peer against that same birth
// inode and digest. Opening and closing this connection sends no actor action.
func (client *StorageActorClient) RequireExecutorStaticShim(ctx context.Context) error {
	if client == nil {
		return errors.New("original storage actor client unavailable")
	}
	if client.origin.StaticShim.Mode&unix.S_IXOTH == 0 {
		return domain.NewError(domain.CodeFailedPrecondition, "process.executor", "the configured static shim requires other-execute permission for an external Executor")
	}
	connection, err := client.dial(ctx)
	if err != nil {
		return err
	}
	return connection.close()
}

// readStorageActorClientOrigin validates the real bounded birth inode before
// decoding. It reads history for peer authentication only; no live resource can
// be reconstructed from this returned value, even with an unchanged boot.
func readStorageActorClientOrigin(path string) (origin storageActorOrigin, resultErr error) {
	root, err := openQuotaPinRoot(path)
	if err != nil {
		return origin, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, root.Close())
		if resultErr != nil {
			origin = storageActorOrigin{}
		}
	}()
	rootID, err := readQuotaPinIdentity(root)
	if err != nil || rootID.Mode != unix.S_IFDIR|0700 || rootID.UID != 0 || rootID.GID != 0 || rootID.Magic != unix.EXT4_SUPER_MAGIC {
		return origin, errors.Join(errors.New("actor journal root unsafe"), err)
	}
	fd, err := unix.Openat(int(root.Fd()), storageActorRecordName(0), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return origin, err
	}
	file := os.NewFile(uintptr(fd), "actor-client-original-birth")
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			origin = storageActorOrigin{}
		}
	}()
	id, err := readQuotaPinIdentity(file)
	if err != nil {
		return origin, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return origin, err
	}
	if id.Mode != unix.S_IFREG|0600 || id.UID != 0 || id.GID != 0 || id.Device != rootID.Device || id.MountID != rootID.MountID || id.UniqueMountID != rootID.UniqueMountID || st.Nlink != 1 || st.Size <= 0 || st.Size > storageActorFrameLimit {
		return origin, errors.New("actor original birth is unsafe")
	}
	raw, err := io.ReadAll(io.LimitReader(file, storageActorFrameLimit+1))
	if err != nil || int64(len(raw)) != st.Size {
		return origin, errors.Join(io.ErrUnexpectedEOF, err)
	}
	var record storageActorRecord
	if err := strictjson.Decode(raw, &record); err != nil {
		return origin, err
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, canonical) {
		return origin, errors.New("actor original birth is noncanonical")
	}
	digest, err := storageActorChecksum(record)
	if err != nil || digest != record.Checksum || record.SchemaVersion != 1 || record.Index != 0 || record.Phase != "actor-born" || record.Scope != nil || record.Previous != "" || record.Root != rootID || record.File != id {
		return origin, errors.Join(errors.New("actor original birth binding differs"), err)
	}
	origin = record.Origin
	if err := origin.validate(); err != nil {
		return storageActorOrigin{}, err
	}
	payload, err := json.Marshal(origin)
	if err != nil || !bytes.Equal(payload, record.Payload) {
		return storageActorOrigin{}, errors.New("actor original payload differs")
	}
	after, err := readQuotaPinIdentity(file)
	if err != nil || after != id {
		return storageActorOrigin{}, errors.Join(errors.New("actor original changed during read"), err)
	}
	if err := verifyStorageActorNamedFile(root, storageActorRecordName(0), id, st); err != nil {
		return storageActorOrigin{}, err
	}
	rootAfter, err := readQuotaPinIdentity(root)
	if err != nil || rootAfter != rootID {
		return storageActorOrigin{}, errors.Join(errors.New("actor root changed during read"), err)
	}
	return origin, nil
}

// storageActorConnection owns one communication socket and its original peer
// pidfd for the whole RPC. Closing consumes both references even on response
// loss; a second Close cannot act on a reused descriptor number.
type storageActorConnection struct {
	conn     *net.UnixConn
	pidfd    int
	closeFD  func(int) error
	closeErr error
}

// close consumes this connection's references once and retains close ambiguity.
func (connection *storageActorConnection) close() error {
	if connection == nil {
		return nil
	}
	conn, pidfd := connection.conn, connection.pidfd
	connection.conn = nil
	connection.pidfd = -1
	if conn != nil {
		connection.closeErr = errors.Join(connection.closeErr, conn.Close())
	}
	if pidfd >= 0 {
		connection.closeErr = errors.Join(connection.closeErr, connection.closeFD(pidfd))
	}
	return connection.closeErr
}

// dial admits only the exact root actor and returns the retained pidfd alongside
// the connection. It grants no wait rights to any actor-owned Attempt child.
func (client *StorageActorClient) dial(ctx context.Context) (_ *storageActorConnection, resultErr error) {
	if client == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("actor client unavailable")
	}
	connection, err := (&net.Dialer{}).DialContext(ctx, "unix", client.socket)
	if err != nil {
		return nil, err
	}
	conn, ok := connection.(*net.UnixConn)
	if !ok {
		return nil, errors.Join(errors.New("actor endpoint is not Unix"), connection.Close())
	}
	owned := &storageActorConnection{conn: conn, pidfd: -1, closeFD: unix.Close}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, owned.close())
		}
	}()
	pidfd, err := unix.PidfdOpen(client.origin.PID, 0)
	if err != nil {
		return nil, err
	}
	owned.pidfd = pidfd
	if err := client.verifyPeer(ctx, owned); err != nil {
		return nil, err
	}
	return owned, nil
}

// verifyPeer brackets actual process observations with the same held peer pidfd.
// It never reopens a PID to replace that communication-lifetime original.
func (client *StorageActorClient) verifyPeer(ctx context.Context, connection *storageActorConnection) error {
	if ctx == nil || ctx.Err() != nil || client == nil || connection == nil || connection.conn == nil || connection.pidfd < 0 {
		return errors.New("actor peer verification unavailable")
	}
	raw, err := connection.conn.SyscallConn()
	if err != nil {
		return err
	}
	var credentials *unix.Ucred
	var inspectErr error
	if err := raw.Control(func(fd uintptr) {
		credentials, inspectErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if inspectErr != nil || credentials == nil || credentials.Uid != 0 || credentials.Gid != 0 || int(credentials.Pid) != client.origin.PID {
		return errors.Join(errors.New("actor socket peer differs from original root process"), inspectErr)
	}
	if err := unix.PidfdSendSignal(connection.pidfd, 0, nil, 0); err != nil {
		return err
	}
	if err := client.verifyPeerProcess(ctx); err != nil {
		return err
	}
	if err := unix.PidfdSendSignal(connection.pidfd, 0, nil, 0); err != nil {
		return err
	}
	return client.verifyPeerProcess(ctx)
}

// verifyPeerProcess reads the independently retained actor boot/start/ns/exe
// binding. A pidfd is held by its caller so PID reuse cannot bridge these reads.
func (client *StorageActorClient) verifyPeerProcess(ctx context.Context) (resultErr error) {
	boot, err := readQuotaPinBounded("/proc/sys/kernel/random/boot_id", 128)
	if err != nil || strings.TrimSpace(string(boot)) != client.origin.BootID {
		return errors.Join(errors.New("actor boot changed"), err)
	}
	stat, err := readQuotaPinBounded(fmt.Sprintf("/proc/%d/stat", client.origin.PID), 64<<10)
	if err != nil {
		return err
	}
	if _, err := quotaFixedProcessStat(stat, client.origin.PID, client.origin.StartTicks); err != nil {
		return err
	}
	namespace, err := os.Open(fmt.Sprintf("/proc/%d/ns/pid", client.origin.PID))
	if err != nil {
		return err
	}
	id, readErr := readStorageActorFile(namespace)
	closeErr := namespace.Close()
	if readErr != nil || closeErr != nil || id.Magic != unix.NSFS_MAGIC || id.Inode != client.origin.PIDNamespace {
		return errors.Join(errors.New("actor PID namespace changed"), readErr, closeErr)
	}
	executable, err := os.Open(fmt.Sprintf("/proc/%d/exe", client.origin.PID))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, executable.Close()) }()
	id, err = readStorageActorFile(executable)
	if err != nil || id != client.origin.StaticShim {
		return errors.Join(errors.New("actor executable original changed"), err)
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.NewSectionReader(executable, 0, id.Size))
	if err != nil || count != id.Size || hex.EncodeToString(hash.Sum(nil)) != client.origin.StaticShimSHA256 {
		return errors.Join(errors.New("actor executable bytes changed"), err)
	}
	after, err := readStorageActorFile(executable)
	if err != nil || after != id {
		return errors.Join(errors.New("actor executable changed while hashing"), err)
	}
	return ctx.Err()
}

// storageActorReceiptExpectation fixes the actual response stage and birth;
// self-consistent checksums alone cannot redirect a response to another Attempt.
type storageActorReceiptExpectation struct {
	reference providerapi.ExecutorActorReference
	provider  ownership.Provider
	kind      ownership.Kind
	profile   string
}

// validateStorageActorRPCResult joins a final reply to the one request on the
// authenticated connection. An error-only reply carries private diagnostic
// text and never grants a receipt, retry authority or proof of no effect.
func validateStorageActorRPCResult(frame storageActorFrame, action, incarnation string) error {
	if frame.SchemaVersion != storageActorProtocolVersion || frame.Binding != incarnation || frame.Sequence != 0 || frame.Action != action+"-result" {
		return errors.New("actor result phase or incarnation differs")
	}
	if frame.Failure != "" {
		if len(frame.Payload) != 0 || len(frame.Failure) > storageActorFailureLimit {
			return errors.New("invalid actor failure response")
		}
		return fmt.Errorf("actor %s failed: %q", action, frame.Failure)
	}
	if len(frame.Payload) == 0 {
		return errors.New("actor result payload is missing")
	}
	return nil
}

// validateStorageActorResponse checks canonical wire bytes, the connection nonce
// and the independently requested phase before any receipt reaches the engine.
func validateStorageActorResponse(frame storageActorFrame, action, nonce string, expected storageActorReceiptExpectation) (ownership.Receipt, error) {
	reference := expected.reference
	if err := validateStorageActorRPCResult(frame, action, reference.Incarnation); err != nil {
		return ownership.Receipt{}, err
	}
	var value storageActorRPCResponse
	if err := strictjson.Decode(frame.Payload, &value); err != nil {
		return ownership.Receipt{}, err
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, frame.Payload) || value.Nonce != nonce {
		return ownership.Receipt{}, errors.New("actor response nonce/payload differs")
	}
	receipt := value.Receipt
	if err := requireStorageActorReceipt(receipt, receipt); err != nil {
		return ownership.Receipt{}, err
	}
	if receipt.Owner != reference.Owner || receipt.Provider != expected.provider || receipt.Kind != expected.kind || receipt.Adopted || receipt.Attributes["profile"] != expected.profile || receipt.Attributes["actor_incarnation"] != reference.Incarnation || receipt.Attributes["actor_birth_sha256"] != reference.BirthSHA256 || receipt.Attributes["sandbox_id"] != string(reference.SandboxID) || receipt.Attributes["attempt_id"] != string(reference.AttemptID) || !validDigest(receipt.Attributes["component_sha256"]) {
		return ownership.Receipt{}, errors.New("actor response changed the requested birth or phase")
	}
	return receipt.Clone(), nil
}

// callOriginalFrame retains the actual peer pidfd through one complete bounded
// exchange and every close. Typed consumers receive no bytes after Close
// uncertainty; response loss never triggers a transparent effect retry.
func (client *StorageActorClient) callOriginalFrame(ctx context.Context, action string, request any, reference providerapi.ExecutorActorReference) (result storageActorFrame, nonceText string, resultErr error) {
	if client == nil || reference.SchemaVersion != 1 || reference.Incarnation != client.origin.Incarnation || reference.Owner.Validate() != nil || reference.SandboxID.Validate() != nil || reference.AttemptID.Validate() != nil || !validDigest(reference.BirthSHA256) {
		return result, "", errors.New("actor request reference incomplete")
	}
	return client.callActorFrame(ctx, action, request)
}

// callActorFrame binds a single request and response to the actual original peer
// pidfd and a fresh nonce, also for whole-actor reads without an Attempt owner.
func (client *StorageActorClient) callActorFrame(ctx context.Context, action string, request any) (result storageActorFrame, nonceText string, resultErr error) {
	return client.callActorCheckpoint(ctx, action, request, nil)
}

// callActorCheckpoint holds the same authenticated peer and nonce across an
// optional pre-effect checkpoint exchange before the final typed response.
func (client *StorageActorClient) callActorCheckpoint(ctx context.Context, action string, request any, checkpoint func(storageActorFrame, string) (storageActorFrame, error)) (result storageActorFrame, nonceText string, resultErr error) {
	if client == nil || !validDigest(client.origin.Incarnation) || ctx == nil || ctx.Err() != nil {
		return result, "", errors.New("actor connection unavailable")
	}
	connection, err := client.dial(ctx)
	if err != nil {
		return result, "", err
	}
	conn := connection.conn
	defer func() {
		resultErr = errors.Join(resultErr, connection.close())
		if resultErr != nil {
			result = storageActorFrame{}
			nonceText = ""
		}
	}()
	deadline := time.Now().Add(30 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return result, "", err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return result, "", err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return result, "", err
	}
	envelope := storageActorRPCRequest{Nonce: hex.EncodeToString(nonce), Body: body}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return result, "", err
	}
	if err := writeStorageActorFrame(conn, storageActorFrame{SchemaVersion: 1, Binding: client.origin.Incarnation, Action: action, Payload: payload}); err != nil {
		return result, "", err
	}
	response, err := readStorageActorRPCResult(conn, action, client.origin.Incarnation, envelope.Nonce, checkpoint, func() error {
		return client.verifyPeer(ctx, connection)
	})
	if err != nil {
		return storageActorFrame{}, "", err
	}
	return response, envelope.Nonce, ctx.Err()
}

// readStorageActorRPCResult accepts one final reply, optionally preceded by
// the admit-io checkpoint. Each read and the checkpoint acknowledgement retain
// the same peer verification. Only a scoped final failure can supply a cause.
func readStorageActorRPCResult(conn io.ReadWriter, action, incarnation, nonce string, checkpoint func(storageActorFrame, string) (storageActorFrame, error), verify func() error) (storageActorFrame, error) {
	for {
		frame, err := readStorageActorFrame(conn)
		if err != nil {
			return storageActorFrame{}, err
		}
		if err := verify(); err != nil {
			return storageActorFrame{}, err
		}
		if checkpoint == nil || frame.Action != "admit-io-checkpoint" {
			if err := validateStorageActorRPCResult(frame, action, incarnation); err != nil {
				return storageActorFrame{}, err
			}
			return frame, nil
		}
		if action != "admit-io" || frame.Binding != incarnation || frame.Sequence != 0 || frame.Failure != "" {
			return storageActorFrame{}, errors.New("invalid actor I/O checkpoint frame")
		}
		if err := acknowledgeActorCheckpoint(conn, frame, nonce, checkpoint, verify); err != nil {
			return storageActorFrame{}, err
		}
		checkpoint = nil
	}
}

// callReceipt applies the phase-specific receipt contract only after the actual
// original-peer exchange and all temporary reference closes have succeeded.
func (client *StorageActorClient) callReceipt(ctx context.Context, action string, request any, expected storageActorReceiptExpectation) (ownership.Receipt, error) {
	response, nonce, err := client.callOriginalFrame(ctx, action, request, expected.reference)
	if err != nil {
		return ownership.Receipt{}, err
	}
	return validateStorageActorResponse(response, action, nonce, expected)
}

// EnsureNewborn requests the one original gated PID1 and preserves same-intent
// retries; its immutable receipt never asserts the final WrapperEvidence.
func (client *StorageActorClient) EnsureNewborn(ctx context.Context, request providerapi.ExecutorNewbornRequest) (ownership.Receipt, error) {
	if client == nil {
		return ownership.Receipt{}, errors.New("missing actor client")
	}
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	request = request.Clone()
	digest, err := request.EvidenceDigest()
	if err != nil {
		return ownership.Receipt{}, err
	}
	reference := providerapi.ExecutorActorReference{SchemaVersion: 1, Incarnation: client.origin.Incarnation, Owner: request.Owner, SandboxID: request.SandboxID, AttemptID: request.AttemptID, BirthSHA256: digest}
	return client.callReceipt(ctx, "newborn", request, storageActorReceiptExpectation{reference, ownership.ProviderLinux, ownership.KindInitProcess, "executor-newborn-v1"})
}

// EnsureNamespace checkpoints only an already owned original PID/mount nsfs.
func (client *StorageActorClient) EnsureNamespace(ctx context.Context, request providerapi.ExecutorNamespaceRequest) (ownership.Receipt, error) {
	kind := ownership.KindPIDNamespace
	switch request.Namespace {
	case isolation.NamespacePID:
	case isolation.NamespaceMount:
		kind = ownership.KindMountNamespace
	default:
		return ownership.Receipt{}, errors.New("invalid actor namespace checkpoint")
	}
	return client.callReceipt(ctx, "namespace", request, storageActorReceiptExpectation{request.Reference, ownership.ProviderLinux, kind, "executor-namespace-v1"})
}

// EnsureMountNamespacePin creates only the actor's original fresh v3 pin.
func (client *StorageActorClient) EnsureMountNamespacePin(ctx context.Context, request providerapi.ExecutorPinRequest) (ownership.Receipt, error) {
	return client.callReceipt(ctx, "pin", request, storageActorReceiptExpectation{request.Reference, ownership.ProviderLinux, ownership.KindMountNamespacePin, "executor-namespace-v1"})
}

// EnsureSnapshot waits for the retained callback's durable directory checkpoint.
func (client *StorageActorClient) EnsureSnapshot(ctx context.Context, request providerapi.ExecutorSnapshotRequest) (ownership.Receipt, error) {
	return client.callReceipt(ctx, "snapshot", request, storageActorReceiptExpectation{request.Reference, ownership.ProviderFilesystem, ownership.KindSnapshot, "namespace-executor-v1"})
}

// EnsureOverlay continues that same source callback and waits for all original
// source/session closes before accepting its separate completion receipt.
func (client *StorageActorClient) EnsureOverlay(ctx context.Context, request providerapi.ExecutorOverlayRequest) (ownership.Receipt, error) {
	return client.callReceipt(ctx, "overlay", request, storageActorReceiptExpectation{request.Reference, ownership.ProviderFilesystem, ownership.KindOverlayMount, "namespace-executor-v1"})
}

// Finalize requests the actual config/AA/rootfs join, preserving the immutable
// newborn receipt; accepted config bytes alone never imply prepared Rootfs.
func (client *StorageActorClient) Finalize(ctx context.Context, request providerapi.ExecutorFinalizeRequest) (ownership.Receipt, error) {
	return client.callReceipt(ctx, "finalize", request, storageActorReceiptExpectation{request.Reference, ownership.ProviderLinux, ownership.KindRootfsMount, "namespace-executor-v1"})
}
