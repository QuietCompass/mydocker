//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

// dispatchAction resolves a validated original newborn route. It cannot create
// an Attempt, recover a child from a record or turn a failed pipe into a retry.
func (server *storageActorServer) dispatchAction(action string, raw []byte, nonce string) (any, error) {
	var call storageActorAction
	if err := decodeStorageActorAction(raw, &call); err != nil {
		return nil, err
	}
	request, process, err := call.control(action, nonce)
	if err != nil {
		return nil, err
	}
	ref, err := storageActorReferenceFromInit(server.journal.origin.Incarnation, storageActorOriginalProjection(process))
	if err != nil || ref != call.Reference || !validDigest(nonce) {
		return nil, errors.Join(errors.New("actor action route differs"), err)
	}
	attempt, err := server.lookupReference(ref)
	if err != nil {
		return nil, err
	}
	return attempt.runAction(server, call, action, request, process, nonce)
}

// runAction serializes a finalized Attempt's public controls with cancellation
// and other effects. Invalid requests are rejected before touching the originals.
func (attempt *storageActorAttempt) runAction(server *storageActorServer, call storageActorAction, action string, request shim.ControlRequest, process ownership.Receipt, nonce string) (result storageActorActionResult, resultErr error) {
	attempt.mu.Lock()
	defer attempt.mu.Unlock()
	ctx := server.ctx
	if ctx == nil || ctx.Err() != nil || attempt.cancelFence != nil || attempt.unknown != nil || attempt.reference != call.Reference || attempt.reference.ValidateFor(call.Reference.Incarnation, attempt.birth) != nil {
		return result, errors.New("actor control attempt unavailable")
	}
	if err := requireStorageActorReceipt(storageActorOriginalProjection(process), attempt.init); err != nil {
		return result, err
	}
	if call.Release != nil && (!reflect.DeepEqual(storageActorOriginalProjection(call.Release.Gate), attempt.birth.Gate) || !reflect.DeepEqual(storageActorOriginalProjection(call.Release.Cgroup), attempt.birth.Cgroup) || !reflect.DeepEqual(storageActorOriginalProjection(call.Release.Rootfs), attempt.finalReceipt)) {
		return result, errors.New("actor gate request differs from its original resources")
	}
	if attempt.retirement != nil {
		if action != actorObserve || attempt.child == nil {
			return result, errors.New("actor retirement permanently fenced mutations")
		}
		child := attempt.child
		child.mu.Lock()
		defer child.mu.Unlock()
		if child.uncertain != nil || !child.closed || child.anchor == nil || !child.anchor.Released() || !attempt.retirement.pivot.Closed {
			return result, errors.New("actor retirement retains an unconfirmed original")
		}
		sealed := attempt.retirement.observed.Clone()
		result.Retired = &sealed
		return attempt.bindActionResult(result, call, action, nonce)
	}
	if !process.Adopted && (action != actorObserve || attempt.artifacts == nil || attempt.artifacts.records[0].State != artifactStateClosed) {
		return result, errors.New("unadopted control is only valid while completing Create")
	}
	if action == actorRelease && attempt.birth.WorkspaceIntent != nil {
		if err := attempt.verifyWorkspaceMountLocked(ctx, server); err != nil {
			return result, err
		}
	}
	if action == actorRelease && attempt.birth.IO != nil {
		if attempt.ioRequest == nil || attempt.ioRequest.Existing == nil {
			return result, errors.New("actor Release lacks completed original I/O admission")
		}
		if _, err := attempt.admitActorIOLocked(ctx, server, *attempt.ioRequest, nil); err != nil {
			return result, err
		}
	}
	child := attempt.child
	if child == nil || attempt.process == nil || attempt.inputs == nil || attempt.artifacts == nil || attempt.finalReceipt.EvidenceSHA256 == "" {
		return result, errors.New("actor control lacks finalized original owners")
	}
	child.mu.Lock()
	defer child.mu.Unlock()
	if !child.finalized || child.closed || child.cancelAttempted || child.uncertain != nil || child.anchor == nil {
		return result, errors.New("actor control original child unavailable")
	}
	defer func() {
		if resultErr != nil {
			attempt.unknown = errors.Join(attempt.unknown, resultErr)
			result = storageActorActionResult{}
		}
	}()
	config, err := attempt.controlConfiguration()
	if err != nil {
		return result, err
	}
	if err := attempt.verifyActionOriginals(ctx); err != nil {
		return result, err
	}
	actual := func(req shim.ControlRequest) (shim.ControlResponse, error) {
		if err := attempt.verifyActionOriginals(ctx); err != nil {
			return shim.ControlResponse{}, err
		}
		frame, err := child.exchangeLocked(ctx, "control", "controlled", req)
		if err != nil {
			return shim.ControlResponse{}, err
		}
		var reply shim.ControlResponse
		if err := decodeStorageActorAction(frame.Payload, &reply); err != nil {
			return shim.ControlResponse{}, err
		}
		if err := reply.Validate(); err != nil {
			return shim.ControlResponse{}, err
		}
		if reply.SchemaVersion != req.SchemaVersion || reply.RequestID != req.RequestID {
			return shim.ControlResponse{}, errors.New("actor wrapper ACK differs from original request")
		}
		if reply.Error == nil {
			if req.Action == shim.ActionSignal {
				if reply.Delivery == nil || reply.Delivery.Signal != req.Signal {
					return shim.ControlResponse{}, errors.New("actor wrapper omitted the original signal delivery")
				}
			} else {
				if reply.Observation == nil {
					return shim.ControlResponse{}, errors.New("actor wrapper omitted its observation")
				}
				if err := attempt.verifyActionObservation(ctx, config, *reply.Observation); err != nil {
					return shim.ControlResponse{}, err
				}
			}
		}
		return reply, attempt.verifyActionOriginals(ctx)
	}
	inspect := func() (shim.ControlResponse, error) {
		return actual(shim.ControlRequest{SchemaVersion: shim.SchemaVersion, Owner: request.Owner, RequestID: "inspect-" + nonce, Action: shim.ActionInspect})
	}
	var reply shim.ControlResponse
	switch action {
	case actorObserve:
		reply, err = inspect()
		if err == nil && reply.Error == nil && !process.Adopted && reply.Observation.State != shim.StatePrepared {
			return result, errors.New("actor Create observation found a consumed wrapper")
		}
	case actorRelease:
		reply, err = releaseStorageActorGate(attempt.artifacts.records[0].State, inspect, func() (shim.ControlResponse, error) { return actual(request) }, attempt.artifacts.transitionGate)
		result.GateReleased = err == nil && reply.Error == nil
	case actorSignal:
		var before shim.ControlResponse
		before, err = inspect()
		if err == nil && before.Error == nil {
			reply, err = actual(request)
			if err == nil && reply.Error == nil {
				result.Subject = before.Observation
			}
		} else {
			reply = before
		}
	default:
		return result, errors.New("unsupported original actor control")
	}
	if err != nil {
		return result, err
	}
	result.Control = &reply
	if err := attempt.verifyActionOriginals(ctx); err != nil {
		return result, err
	}
	return attempt.bindActionResult(result, call, action, nonce)
}

// bindActionResult ties a verified live response or retained final observation
// to the exact caller's receipt projection and nonce before it leaves the actor.
func (attempt *storageActorAttempt) bindActionResult(result storageActorActionResult, call storageActorAction, action, nonce string) (storageActorActionResult, error) {
	result.Final = attempt.finalReceipt.Clone()
	result.Nonce = nonce
	digest, err := ownership.EvidenceDigest(call)
	if err != nil {
		return storageActorActionResult{}, err
	}
	result.RequestSHA256 = digest
	if err := result.validate(call, action, nonce); err != nil {
		return storageActorActionResult{}, err
	}
	return result, nil
}

// releaseStorageActorGate joins durable closed/consuming/released transitions
// to the wrapper's live state. A lost outer reply never repeats a consumed Start.
func releaseStorageActorGate(state string, inspect, release func() (shim.ControlResponse, error), advance func(string) error) (shim.ControlResponse, error) {
	var zero shim.ControlResponse
	if state != artifactStateClosed && state != artifactStateConsuming && state != artifactStateReleased {
		return zero, errors.New("unknown actor Gate state")
	}
	seen, err := inspect()
	if err != nil || seen.Error != nil {
		return seen, err
	}
	if seen.Observation == nil {
		return zero, errors.New("missing actor Gate observation")
	}
	prepared := seen.Observation.State == shim.StatePrepared
	switch state {
	case artifactStateClosed:
		if !prepared {
			return zero, errors.New("closed actor Gate conflicts with consumed wrapper")
		}
		if err := advance(artifactStateConsuming); err != nil {
			return zero, err
		}
	case artifactStateReleased:
		if prepared {
			return zero, errors.New("released actor Gate conflicts with prepared wrapper")
		}
		return seen, nil
	}
	if prepared {
		seen, err = release()
		if err != nil {
			return zero, err
		}
		if seen.Error != nil && seen.Error.Code == shim.CodeAlreadyReleased {
			seen, err = inspect()
		}
		if err != nil || seen.Error != nil {
			return seen, err
		}
		if seen.Observation == nil || seen.Observation.State == shim.StatePrepared {
			return zero, errors.New("actor wrapper did not consume original Gate")
		}
	}
	return seen, advance(artifactStateReleased)
}

// controlConfiguration rechecks the actual canonical Bundle configuration and
// its separate transport and wrapper digests against the ACK, receipt and
// read-only published file inside the retained Attempt.
func (attempt *storageActorAttempt) controlConfiguration() (shim.RuntimeConfig, error) {
	bundle := attempt.bundleResult
	request := providerapi.ExecutorFinalizeRequest{Reference: attempt.reference, Bundle: bundle.Receipt, Configuration: bundle.Configuration, ConfigurationSHA256: bundle.ConfigurationSHA256}
	config, err := storageActorFinalConfig(request, attempt.reference, attempt.birth)
	if err != nil {
		return config, err
	}
	component, err := ownership.EvidenceDigest(attempt.finalObservation)
	if err != nil || component != attempt.finalReceipt.Attributes["component_sha256"] {
		return config, errors.Join(errors.New("actor finalized acknowledgement differs from its durable receipt"), err)
	}
	if attempt.finalReceipt.Attributes["configuration_sha256"] != bundle.ConfigurationSHA256 || config.WrapperEvidence != attempt.finalReceipt.Attributes["wrapper_evidence_sha256"] || attempt.finalObservation.Rootfs.Validate() != nil || attempt.finalObservation.Rootfs.EvidenceSHA256 != attempt.finalReceipt.Attributes["rootfs_evidence_sha256"] {
		return config, errors.New("actor finalized config or rootfs differs from original")
	}
	return config, attempt.verifyFinalConfiguration()
}

// verifyActionOriginals brackets a live RPC with both retained process handles,
// the named and held original cgroup, and the durable Gate/Streams. Descendants
// may be present after Release, so only the original PID1's membership is needed.
func (attempt *storageActorAttempt) verifyActionOriginals(ctx context.Context) error {
	child := attempt.child
	_, ended, err := child.anchor.ObserveExit(ctx)
	if err != nil || ended {
		return errors.Join(errors.New("actor control original PID1 ended"), err)
	}
	if err := attempt.process.Verify(ctx); err != nil {
		return err
	}
	e, err := attempt.process.Evidence()
	id := child.anchor.Identity()
	inputs := attempt.inputs
	if err != nil || e.PID != id.PID || e.StartTime != id.Start || e.BootID != id.BootID || filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(e.CgroupPath, "/")) != child.birth.CgroupPath || inputs.groupPath != child.birth.CgroupPath || inputs.groupID != child.birth.Cgroup || inputs.group == nil || inputs.closeErr != nil {
		return errors.Join(errors.New("actor control original process/cgroup differs"), err)
	}
	if err := inputs.verifyGroupLimits(ctx); err != nil {
		return err
	}
	return errors.Join(attempt.artifacts.verify(), attempt.process.Verify(ctx), ctx.Err())
}

// verifyActionObservation joins the actual finalized rootfs and I/O policies,
// and verifies a timed wrapper against its original clock and owner directory.
func (attempt *storageActorAttempt) verifyActionObservation(ctx context.Context, config shim.RuntimeConfig, obs shim.Observation) error {
	if err := validateStorageActorScope(obs, attempt.reference, attempt.finalReceipt); err != nil {
		return err
	}
	if !reflect.DeepEqual(*obs.Rootfs, attempt.finalObservation.Rootfs) || obs.IOPolicySHA256 != config.IOPolicySHA256 {
		return errors.New("actor wrapper lost its finalized rootfs or I/O policy")
	}
	ops := systemWallTimeObservationOps()
	ops.anchor = func(ctx context.Context, _ shim.RuntimeConfig, binding shim.WallTimeAnchorBinding, expected *shim.WallTimeAnchorRecord) error {
		store, err := shim.NewFileWallTimeAnchorStore(attempt.artifacts.owner, binding)
		if err != nil {
			return err
		}
		value, found, readErr := store.Load(ctx)
		if err := errors.Join(readErr, store.Close(), ctx.Err()); err != nil {
			return err
		}
		if found != (expected != nil) || found && !reflect.DeepEqual(value, *expected) {
			return errors.New("actor deadline differs from original directory")
		}
		return nil
	}
	return verifyLiveWallTimeObservation(ctx, config, obs, attempt.process, attempt.controlConfiguration, ops)
}
