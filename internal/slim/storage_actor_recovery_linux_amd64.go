//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
	"mydocker/internal/state"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

type storageActorFreshInventory struct {
	Retired   string `json:"retired_history_sha256"`
	Snapshots string `json:"snapshot_inventory_sha256"`
	Bundles   string `json:"bundle_inventory_sha256"`
}

type storageActorRecoveryRequest struct {
	SchemaVersion uint32 `json:"schema_version"`
	Incarnation   string `json:"incarnation"`
}

type storageActorRecoveryWitness struct {
	WorkspaceSources string                     `json:"workspace_sources_sha256,omitempty"`
	Claims           string                     `json:"claims_sha256,omitempty"`
	Graph            string                     `json:"owned_graph_sha256,omitempty"`
	Birth            string                     `json:"birth_record_sha256"`
	Configuration    string                     `json:"configuration_record_sha256"`
	Controller       quotaPinIdentity           `json:"controller"`
	Pins             quotaPinIdentity           `json:"pins"`
	SocketInode      uint64                     `json:"socket_inode"`
	Inventory        storageActorFreshInventory `json:"inventory"`
}

type storageActorRecoveryResponse struct {
	Nonce   string                      `json:"nonce"`
	Witness storageActorRecoveryWitness `json:"witness"`
}

// CaptureRecoverySnapshot binds an empty Executor Store view to the original
// live actor. The engine calls the returned closure after other recovery work.
// An existing Attempt graph requires independent evidence for each live owner.
func (client *StorageActorClient) CaptureRecoverySnapshot(ctx context.Context, pairs []state.ContainerAttemptRecord, operations []state.OperationRecord) (func(context.Context) error, error) {
	return client.CaptureRecoveryWithWorkspaces(ctx, pairs, operations, nil)
}

// CaptureRecoveryWithWorkspaces joins complete actor Attempts to the exact
// leases captured in the same authoritative Store View. A fresh actor cannot
// substitute its directory inventory for a missing lease or the original PID1.
func (client *StorageActorClient) CaptureRecoveryWithWorkspaces(ctx context.Context, pairs []state.ContainerAttemptRecord, operations []state.OperationRecord, leases []state.WorkspaceAttachmentRecord) (func(context.Context) error, error) {
	if client == nil || ctx == nil || ctx.Err() != nil || client.origin.validate() != nil {
		return nil, errors.New("original actor unavailable for recovery")
	}
	if len(pairs) != 0 || len(operations) != 0 {
		req, err := client.recoveryClaims(ctx, pairs, operations, leases...)
		if err != nil {
			return nil, err
		}
		return retainStorageActorRecovery(ctx, func(ctx context.Context) (storageActorRecoveryWitness, error) {
			return client.readOwnedRecovery(ctx, req)
		})
	}
	return retainStorageActorRecovery(ctx, client.readRecoveryWitness)
}

// retainStorageActorRecovery captures a value with no shared mutable fields.
// Each later invocation compares its entire observation with this first value.
func retainStorageActorRecovery(ctx context.Context, read func(context.Context) (storageActorRecoveryWitness, error)) (func(context.Context) error, error) {
	original, err := read(ctx)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		current, err := read(ctx)
		if err != nil {
			return err
		}
		if current != original {
			return errors.New("storage actor original recovery inventory changed")
		}
		return nil
	}, nil
}

// readRecoveryWitness uses a separately authenticated original-peer exchange on
// each pass. It requires a canonical, nonce-bound reply and complete identities.
func (client *StorageActorClient) readRecoveryWitness(ctx context.Context) (storageActorRecoveryWitness, error) {
	var zero storageActorRecoveryWitness
	action := "recovery-snapshot"
	request := storageActorRecoveryRequest{1, client.origin.Incarnation}
	frame, nonce, err := client.callActorFrame(ctx, action, request)
	if err != nil {
		return zero, err
	}
	return decodeStorageActorRecoveryResponse(frame, nonce, client.origin, "recovery-snapshot")
}

// decodeStorageActorRecoveryResponse checks the exact original-peer frame and
// independently binds the echoed nonce to complete evidence for this request.
func decodeStorageActorRecoveryResponse(frame storageActorFrame, nonce string, origin storageActorOrigin, action string) (storageActorRecoveryWitness, error) {
	var zero storageActorRecoveryWitness
	if err := validateStorageActorRPCResult(frame, action, origin.Incarnation); err != nil {
		return zero, err
	}
	var response storageActorRecoveryResponse
	if err := strictjson.Decode(frame.Payload, &response); err != nil {
		return zero, err
	}
	canonical, err := json.Marshal(response)
	if err != nil || !bytes.Equal(canonical, frame.Payload) || !validDigest(nonce) || response.Nonce != nonce {
		return zero, errors.New("storage actor recovery response nonce or encoding differs")
	}
	w := response.Witness
	if w.WorkspaceSources != "" && !validDigest(w.WorkspaceSources) {
		return zero, errors.New("invalid original Workspace source inventory")
	}
	if action == "recovery-owned" && (!validDigest(w.Graph) || !validDigest(w.Claims)) || action == "recovery-snapshot" && (w.Graph != "" || w.Claims != "") {
		return zero, errors.New("actor recovery witness has an unexpected scope")
	}
	for _, digest := range []string{w.Birth, w.Configuration, w.Inventory.Retired, w.Inventory.Snapshots, w.Inventory.Bundles} {
		if !validDigest(digest) {
			return zero, errors.New("storage actor recovery digest incomplete")
		}
	}
	if !storageActorArtifactDirectory(w.Controller) || w.Controller.Device == origin.Manager.Epoch.Device || w.Controller.Magic != unix.EXT4_SUPER_MAGIC || !storageActorPinsOnController(w.Pins, w.Controller) {
		return zero, errors.New("storage actor recovery directory originals differ")
	}
	if w.SocketInode == 0 || w.SocketInode == w.Controller.Inode || w.SocketInode == w.Pins.Inode {
		return zero, errors.New("storage actor recovery socket original invalid")
	}
	return w, nil
}

// storageActorPinsOnController verifies the pins descriptor is a different
// private directory on the exact same ext4 mount as its original controller.
func storageActorPinsOnController(pins, controller quotaPinIdentity) bool {
	return storageActorArtifactDirectory(pins) && pins.Device == controller.Device && pins.MountID == controller.MountID && pins.UniqueMountID == controller.UniqueMountID && pins.Magic == unix.EXT4_SUPER_MAGIC && pins.Inode != controller.Inode
}

// captureRecoveryResponse holds the admission lock across both full observations.
// A newborn cannot enter its map, reserve a project or create staging concurrently.
func (server *storageActorServer) captureRecoveryResponse(raw json.RawMessage, nonce string) (storageActorRecoveryResponse, error) {
	var zero storageActorRecoveryResponse
	var request storageActorRecoveryRequest
	if err := strictjson.Decode(raw, &request); err != nil {
		return zero, err
	}
	canonical, err := json.Marshal(request)
	if err != nil || !bytes.Equal(canonical, raw) || !validDigest(nonce) || server == nil {
		return zero, errors.New("invalid actor recovery request")
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.unknown != nil || server.ctx == nil || server.ctx.Err() != nil || server.journal == nil || server.manager == nil || server.snapshotter == nil || server.builder == nil {
		return zero, errors.New("original actor cannot prove an empty acquisition graph")
	}
	if request != (storageActorRecoveryRequest{1, server.journal.origin.Incarnation}) {
		return zero, errors.New("storage actor recovery incarnation differs")
	}
	if server.attempts == nil || len(server.attempts) != 0 || server.acquiring != nil {
		return zero, errors.New("storage actor has an outstanding or retained acquisition")
	}
	first, err := server.observeFreshRecovery()
	if err != nil {
		return zero, err
	}
	again, err := server.observeFreshRecovery()
	if err != nil {
		return zero, err
	}
	if first != again {
		return zero, errors.New("storage actor changed during recovery capture")
	}
	return storageActorRecoveryResponse{nonce, first}, nil
}

// observeFreshRecovery reads the held actor's actual providers without acquiring,
// repairing or removing resources. The caller holds the actor admission lock.
func (server *storageActorServer) observeFreshRecovery() (storageActorRecoveryWitness, error) {
	var w storageActorRecoveryWitness
	ctx := server.ctx
	journal := server.journal
	birth, config, err := journal.freshRecoveryRecords(ctx, server.config)
	if err != nil {
		return w, err
	}
	w.Birth, w.Configuration = birth, config
	manager, err := server.manager.ObserveOriginal(ctx)
	if err != nil || manager != journal.origin.Manager {
		return w, errors.Join(errors.New("actor quota manager original changed"), err)
	}
	allocations, err := server.manager.List(ctx)
	if err != nil {
		return w, err
	}
	if server.workspaceSources != nil {
		allocations, w.WorkspaceSources, err = server.workspaceSources.MatchQuotaLedger(ctx, allocations)
		if err != nil {
			return w, err
		}
	}
	w.Inventory.Retired, err = storageActorRetiredFingerprint(allocations)
	if err != nil {
		return w, err
	}
	w.Inventory.Snapshots, err = server.snapshotter.EmptyRecoveryFingerprint(ctx)
	if err != nil {
		return w, err
	}
	w.Inventory.Bundles, err = server.builder.EmptyRecoveryFingerprint(ctx)
	if err != nil {
		return w, err
	}
	if w.Inventory != server.fresh {
		return w, errors.New("actor provider inventory differs from its birth originals")
	}
	if err := server.verifyEmptyPins(); err != nil {
		return w, err
	}
	w.Controller, w.Pins = server.controllerID, server.pinsID
	w.SocketInode, err = server.verifyRecoveryEndpoint()
	return w, err
}

// freshRecoveryRecords requires exact original birth/config payloads in order
// and verifies every original journal inode, byte and name before returning.
func (journal *storageActorJournal) freshRecoveryRecords(ctx context.Context, config StorageActorConfig) (string, string, error) {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	if err := journal.verifyLocked(ctx); err != nil {
		return "", "", err
	}
	if len(journal.records) != 2 {
		return "", "", errors.New("actor journal contains different history from an empty Store")
	}
	return journal.birthConfiguration(config)
}

// birthConfiguration joins the original first two records to the retained actor
// and configuration under the caller's verified journal lock.
func (journal *storageActorJournal) birthConfiguration(config StorageActorConfig) (string, string, error) {
	if len(journal.records) < 2 {
		return "", "", errors.New("actor lacks configuration")
	}
	birth, configuration := journal.records[0], journal.records[1]
	birthRaw, err := json.Marshal(journal.origin)
	if err != nil {
		return "", "", err
	}
	configRaw, err := json.Marshal(config)
	if err != nil {
		return "", "", err
	}
	if birth.Origin != journal.origin || configuration.Origin != journal.origin || birth.Scope != nil || configuration.Scope != nil || birth.Phase != "actor-born" || configuration.Phase != "actor-configuration" || configuration.Previous != birth.Checksum || !bytes.Equal(birth.Payload, birthRaw) || !bytes.Equal(configuration.Payload, configRaw) {
		return "", "", errors.New("actor journal lacks the original birth and configuration")
	}
	return birth.Checksum, configuration.Checksum, nil
}

// storageActorRetiredFingerprint retains the manager's validated journal order
// and full checkpoint bytes, including allocation and directory identities.
func storageActorRetiredFingerprint(allocations []storagequota.Allocation) (string, error) {
	for _, allocation := range allocations {
		if allocation.State != storagequota.AllocationRetired {
			return "", errors.New("actor quota inventory contains an unretired allocation")
		}
	}
	raw, err := json.Marshal(allocations)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// verifyEmptyPins checks the held private pins directory and uses a fresh
// cursor on its actual controller-relative name for every complete inventory.
func (server *storageActorServer) verifyEmptyPins() error {
	if err := server.verifyPinsController(); err != nil {
		return err
	}
	return server.verifyNamedEmptyPins(readQuotaPinIdentity)
}

// verifyPinsController compares both independent descriptors for the original
// private controller before discovering the expected pins inventory.
func (server *storageActorServer) verifyPinsController() error {
	controller, err := readQuotaPinIdentity(server.controller)
	if err != nil || controller != server.controllerID {
		return errors.Join(errors.New("actor controller original changed"), err)
	}
	namedController, err := openQuotaPinRoot(server.config.ControllerRoot)
	if err != nil {
		return err
	}
	namedID, readErr := readQuotaPinIdentity(namedController)
	if err := errors.Join(readErr, namedController.Close()); err != nil {
		return err
	}
	if namedID != controller {
		return errors.New("actor controller name differs")
	}
	return nil
}

// verifyNamedEmptyPins validates the held and currently named directory through
// independent descriptors; each enumeration starts at offset zero.
func (server *storageActorServer) verifyNamedEmptyPins(identity func(*os.File) (quotaPinIdentity, error)) (resultErr error) {
	held, err := identity(server.pins)
	if err != nil || held != server.pinsID || !storageActorPinsOnController(held, server.controllerID) {
		return errors.Join(errors.New("actor pins directory original changed"), err)
	}
	current, err := openStorageActorSpoolChild(server.controller, "pins", true)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, current.Close()) }()
	actual, err := identity(current)
	if err != nil || actual != held {
		return errors.Join(errors.New("actor pins name differs from original"), err)
	}
	names, err := current.Readdirnames(1)
	if len(names) != 0 || !errors.Is(err, io.EOF) {
		return errors.Join(errors.New("actor pins directory contains retained entries"), err)
	}
	return nil
}

// openStorageActorSocketNode holds the filesystem socket inode across recovery
// without connecting to it. Resolution cannot leave the original controller.
func openStorageActorSocketNode(controller *os.File) (*os.File, error) {
	if controller == nil {
		return nil, errors.New("missing socket controller")
	}
	fd, err := unix.Openat2(int(controller.Fd()), "actor.sock", &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "actor-original-socket-node"), nil
}

// verifyRecoveryEndpoint compares the currently named socket against its held
// inode from listen time. The client separately brackets RPC with actual peer pidfd.
func (server *storageActorServer) verifyRecoveryEndpoint() (inode uint64, resultErr error) {
	if server.listener == nil || server.socketNode == nil {
		return 0, errors.New("actor original listener unavailable")
	}
	named, err := openStorageActorSocketNode(server.controller)
	if err != nil {
		return 0, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, named.Close())
		if resultErr != nil {
			inode = 0
		}
	}()
	var original, current unix.Stat_t
	if err := unix.Fstat(int(server.socketNode.Fd()), &original); err != nil {
		return 0, err
	}
	if err := unix.Fstat(int(named.Fd()), &current); err != nil {
		return 0, err
	}
	if original.Mode != unix.S_IFSOCK|0600 || original.Nlink != 1 || original.Uid != 0 || original.Gid != 0 || original.Ino == 0 || uint64(original.Dev) != server.controllerID.Device || original.Dev != current.Dev || original.Ino != current.Ino || original.Mode != current.Mode || original.Uid != current.Uid || original.Gid != current.Gid || original.Nlink != current.Nlink {
		return 0, errors.New("actor listener socket name no longer matches original")
	}
	return original.Ino, nil
}
