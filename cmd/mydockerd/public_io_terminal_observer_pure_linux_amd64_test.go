//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
	"mydocker/internal/state"
)

// publicIOTerminalPureFixture creates a checksummed protocol-only terminal. No
// native config is opened, and no numeric process evidence grants OS authority.
func publicIOTerminalPureFixture(t *testing.T) (publicIOTerminalOriginal, publicIOTerminalObservation) {
	t.Helper()
	owner, err := ownership.NewOwnerKey("op-io-create", operation.Target{Kind: operation.TargetContainer, ID: "io-container"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	runtime := shim.RuntimeConfig{Mode: shim.ModeInit, Owner: owner, SandboxID: "io-sandbox", ContainerID: "io-container", AttemptID: "io-attempt", WrapperEvidence: strings.Repeat("b", 64)}
	code := int32(0)
	exit := shim.ChildExitEvidence{Identity: shim.ChildIdentity{Handle: "original-child", EvidenceSHA256: strings.Repeat("c", 64)}, ExitCode: &code, OOM: domain.EvidenceFalse, StartedAt: time.Unix(100, 0).UTC(), FinishedAt: time.Unix(101, 0).UTC(), RunningDuration: time.Second}
	terminal, err := shim.NewTerminalRecord(runtime.InitSpec(), shim.TerminalChildExit, exit.DomainOutcome(), &exit, "", exit.FinishedAt)
	if err != nil {
		t.Fatal(err)
	}
	ack := publicIOTerminalACKFixture(t)
	original := publicIOTerminalOriginal{Receipt: ownership.Receipt{Owner: owner}, Process: isolation.ProcessEvidence{PID: 100, BootID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", StartTime: 10, CgroupPath: "/fixture/original", Executable: "/fixture/shim"}, Runtime: runtime, PolicySHA256: strings.Repeat("d", 64), RootfsSHA256: ack.EvidenceSHA256, IntentSHA256: strings.Repeat("f", 64)}
	seal := shim.IOSeal{SchemaVersion: 1, PolicySHA256: original.PolicySHA256, RootfsEvidenceSHA256: original.RootfsSHA256, BindingSHA256: original.IntentSHA256}
	observation := shim.Observation{SchemaVersion: shim.IOObservationSchemaVersion, Mode: shim.ModeInit, Owner: owner, SandboxID: runtime.SandboxID, ContainerID: runtime.ContainerID, AttemptID: runtime.AttemptID, State: shim.StateTerminal, WrapperEvidence: runtime.WrapperEvidence, IOPolicySHA256: original.PolicySHA256, Terminal: &terminal, Rootfs: &ack, IOSeal: &seal}
	publicIOResignObservation(t, &observation)
	result := publicIOTerminalObservation{Request: shim.ControlRequest{SchemaVersion: shim.SchemaVersion, RequestID: "terminal-pure", Owner: owner, Action: shim.ActionInspect}, Response: shim.ControlResponse{SchemaVersion: shim.SchemaVersion, RequestID: "terminal-pure", Observation: &observation}, PeerPID: original.Process.PID, VerifiedBefore: true, VerifiedAfter: true}
	if err := validatePublicIOTerminalObservation(original, result); err != nil {
		t.Fatal(err)
	}
	return original, result
}

// publicIOTerminalACKFixture reuses the already archived actual R3 v4 ACK only as
// inert protocol input; its saved inode/mount/PID values grant no live authority.
func publicIOTerminalACKFixture(t *testing.T) shim.RootfsPreparation {
	t.Helper()
	raw, err := os.ReadFile("../../internal/isolation/testdata/io-mountinfo-r3/failure-originals.json")
	if err != nil {
		t.Fatal(err)
	}
	var facts struct {
		ControlResponse struct {
			Observation struct {
				Rootfs shim.RootfsPreparation `json:"rootfs"`
			} `json:"observation"`
		} `json:"control_response"`
	}
	if err := json.Unmarshal(raw, &facts); err != nil {
		t.Fatal(err)
	}
	ack := facts.ControlResponse.Observation.Rootfs
	if ack.SchemaVersion != shim.IORootfsRequestVersion || ack.IODNS == nil || ack.Validate() != nil {
		t.Fatal("archived v4 ACK invalid")
	}
	return ack
}

// publicIOResignObservation recomputes the real public observation checksum so
// scope mutation tests do not pass merely because their enclosing digest broke.
func publicIOResignObservation(t *testing.T, observation *shim.Observation) {
	t.Helper()
	observation.EvidenceSHA256 = ""
	raw, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	observation.EvidenceSHA256 = publicIOHash(raw)
}

// TestPublicIOPureTerminalIdentity rejects valid-looking terminal responses that
// lost exact owner/peer/Attempt/policy or either strong verification boundary.
func TestPublicIOPureTerminalIdentity(t *testing.T) {
	mutations := map[string]func(*publicIOTerminalObservation){
		"before":           func(v *publicIOTerminalObservation) { v.VerifiedBefore = false },
		"after":            func(v *publicIOTerminalObservation) { v.VerifiedAfter = false },
		"peer":             func(v *publicIOTerminalObservation) { v.PeerPID++ },
		"request":          func(v *publicIOTerminalObservation) { v.Response.RequestID = "stale-request" },
		"owner":            func(v *publicIOTerminalObservation) { v.Request.Owner.Token = strings.Repeat("f", 64) },
		"action":           func(v *publicIOTerminalObservation) { v.Request.Action = shim.ActionRelease },
		"policy":           func(v *publicIOTerminalObservation) { v.Response.Observation.IOPolicySHA256 = strings.Repeat("a", 64) },
		"wrapper":          func(v *publicIOTerminalObservation) { v.Response.Observation.WrapperEvidence = strings.Repeat("a", 64) },
		"attempt":          func(v *publicIOTerminalObservation) { v.Response.Observation.AttemptID = "foreign-attempt" },
		"sandbox":          func(v *publicIOTerminalObservation) { v.Response.Observation.SandboxID = "foreign-sandbox" },
		"missing-terminal": func(v *publicIOTerminalObservation) { v.Response.Observation.Terminal = nil },
		"checksum": func(v *publicIOTerminalObservation) {
			v.Response.Observation.Terminal.ChecksumSHA256 = strings.Repeat("a", 64)
		},
		"missing-rootfs": func(v *publicIOTerminalObservation) { v.Response.Observation.Rootfs = nil },
		"missing-seal":   func(v *publicIOTerminalObservation) { v.Response.Observation.IOSeal = nil },
		"missing-both": func(v *publicIOTerminalObservation) {
			v.Response.Observation.Rootfs = nil
			v.Response.Observation.IOSeal = nil
		},
		"different-seal-binding": func(v *publicIOTerminalObservation) {
			v.Response.Observation.IOSeal.BindingSHA256 = strings.Repeat("a", 64)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			original, value := publicIOTerminalPureFixture(t)
			mutate(&value)
			publicIOResignObservation(t, value.Response.Observation)
			if validatePublicIOTerminalObservation(original, value) == nil {
				t.Fatal("accepted substituted terminal")
			}
		})
	}
	t.Run("nonzero-valid-terminal", func(t *testing.T) {
		original, value := publicIOTerminalPureFixture(t)
		exit := value.Response.Observation.Terminal.ChildExit.Clone()
		code := int32(7)
		exit.ExitCode = &code
		terminal, err := shim.NewTerminalRecord(original.Runtime.InitSpec(), shim.TerminalChildExit, exit.DomainOutcome(), &exit, "", exit.FinishedAt)
		if err != nil {
			t.Fatal(err)
		}
		value.Response.Observation.Terminal = &terminal
		publicIOResignObservation(t, value.Response.Observation)
		if err := value.Response.Validate(); err != nil {
			t.Fatal("negative fixture not structurally valid", err)
		}
		if validatePublicIOTerminalObservation(original, value) == nil {
			t.Fatal("accepted failed workload as success")
		}
	})
}

// TestPublicIOPureTerminalObserverOwnership exercises the actual observer state
// machine with injected read-only operations; every failed step is sticky and
// the original Close is consumed once, including a failed Close.
func TestPublicIOPureTerminalObserverOwnership(t *testing.T) {
	for _, fault := range []string{"", "verify-before", "verify-after", "inspect", "peer", "child", "close"} {
		t.Run(fault, func(t *testing.T) {
			original, value := publicIOTerminalPureFixture(t)
			verifies, inspects, closes := 0, 0, 0
			child := value.Response.Observation.Terminal.ChildExit.Identity
			if fault == "child" {
				child.Handle = "other-child"
			}
			observer := &publicIOTerminalObserver{original: original, child: &child, verify: func(context.Context) error {
				verifies++
				if fault == "verify-before" && verifies == 1 || fault == "verify-after" && verifies == 2 {
					return errors.New(fault)
				}
				return nil
			}, inspect: func(_ context.Context, request shim.ControlRequest) (shim.ControlResponse, int, error) {
				inspects++
				if fault == "inspect" {
					return shim.ControlResponse{}, 0, errors.New(fault)
				}
				response := value.Response
				response.RequestID = request.RequestID
				peer := original.Process.PID
				if fault == "peer" {
					peer++
				}
				return response, peer, nil
			}, close: func() error {
				closes++
				if fault == "close" {
					return errors.New(fault)
				}
				return nil
			}}
			got, err := observer.Observe(context.Background())
			wantErr := fault != "" && fault != "close"
			if (err != nil) != wantErr {
				t.Fatal(got, err)
			}
			if fault == "verify-before" && inspects != 0 || fault == "inspect" && verifies != 1 {
				t.Fatal("continued after failure")
			}
			before := [2]int{verifies, inspects}
			if wantErr {
				if _, err := observer.Observe(context.Background()); err == nil {
					t.Fatal("taint cleared")
				}
				if before != [2]int{verifies, inspects} {
					t.Fatal("tainted read retried")
				}
			}
			first, second := observer.Close(), observer.Close()
			if (first != nil) != (fault != "") || (second != nil) != (fault != "") || closes != 1 || observer.closeCalls != 1 {
				t.Fatal(first, second, closes)
			}
			if _, err := observer.Observe(context.Background()); err == nil || before != [2]int{verifies, inspects} {
				t.Fatal("closed observer performed effects", err)
			}
		})
	}
}

// TestPublicIOPureTerminalBoundedWait verifies polling control flow independently
// of protocol validation: elapsed timers never synthesize success, errors stop
// immediately, and cancellation/exhaustion cannot become terminal observations.
func TestPublicIOPureTerminalBoundedWait(t *testing.T) {
	for _, scenario := range []string{"terminal", "running-then-terminal", "error", "missing", "prepared", "cancel", "exhausted"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario == "cancel" {
				cancel()
			}
			calls, pauses := 0, 0
			result, err := waitPublicIOTerminal(ctx, func(context.Context) (publicIOTerminalObservation, error) {
				calls++
				if scenario == "error" {
					return publicIOTerminalObservation{}, errors.New("read unknown")
				}
				if scenario == "missing" {
					return publicIOTerminalObservation{}, nil
				}
				state := shim.StateRunning
				if scenario == "terminal" || scenario == "running-then-terminal" && calls == 2 {
					state = shim.StateTerminal
				}
				if scenario == "prepared" {
					state = shim.StatePrepared
				}
				return publicIOTerminalObservation{Response: shim.ControlResponse{Observation: &shim.Observation{State: state}}}, nil
			}, func(context.Context) error { pauses++; return nil })
			success := scenario == "terminal" || scenario == "running-then-terminal"
			if (err == nil) != success {
				t.Fatal(result, err)
			}
			if success && result.Response.Observation.State != shim.StateTerminal {
				t.Fatal("missing actual terminal")
			}
			if scenario == "cancel" && calls != 0 || scenario == "exhausted" && calls != 256 || scenario == "error" && (calls != 1 || pauses != 0) {
				t.Fatal(calls, pauses)
			}
		})
	}
}

// TestPublicIOPureTerminalOptIn keeps each fresh VM to one selected native case;
// default, unknown and cross-case inputs are rejected without native effects.
func TestPublicIOPureTerminalOptIn(t *testing.T) {
	for _, wanted := range []string{"daemon-off", "stopped-reopen"} {
		for _, actual := range []string{"", wanted, "invalid", "daemon-off", "stopped-reopen"} {
			if (publicIOTerminalCase(actual, wanted) == nil) != (actual == wanted) {
				t.Fatal(actual, wanted)
			}
		}
	}
	if publicIOTerminalCase("future", "future") == nil {
		t.Fatal("future case accepted")
	}
}

// TestPublicIOPureTerminalRuntimeDigest reuses the complete original R1 runtime
// document as inert input, passes the real config decoder, then rejects changes
// to its full digest or public process/image join without any native operation.
func TestPublicIOPureTerminalRuntimeDigest(t *testing.T) {
	raw, err := os.ReadFile("testdata/public-io-terminal/runtime-r1.json")
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := shim.DecodeRuntimeConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	receipt := ownership.Receipt{Owner: runtime.Owner, Attributes: map[string]string{"wrapper_evidence_sha256": runtime.WrapperEvidence}}
	intent := ownership.IOIntent{SandboxID: runtime.SandboxID, AttemptID: runtime.AttemptID, Policy: *runtime.IO, PolicySHA256: runtime.IOPolicySHA256}
	var record state.ContainerAttemptRecord
	record.ContainerAttempt.Container.Spec.Process = runtime.Process.Clone()
	record.ContainerAttempt.Container.Spec.ImageDigest = runtime.RootfsViewImageDigest
	if err := validatePublicIOTerminalRuntime(runtime, receipt, intent, record); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"process", "image", "same-digest-process", "same-digest-image", "owner", "policy"} {
		t.Run(fault, func(t *testing.T) {
			changed := runtime
			changed.Process = runtime.Process.Clone()
			switch fault {
			case "process", "same-digest-process":
				changed.Process.Argv[0] = "/different/program"
			case "image", "same-digest-image":
				changed.RootfsViewImageDigest = "sha256:" + strings.Repeat("b", 64)
			case "owner":
				changed.Owner.Token = strings.Repeat("c", 64)
			case "policy":
				changed.IOPolicySHA256 = strings.Repeat("e", 64)
			}
			r := receipt.Clone()
			if strings.HasPrefix(fault, "same-digest-") {
				changed.WrapperEvidence, err = shim.RuntimeConfigEvidence(changed)
				if err != nil {
					t.Fatal(err)
				}
				r.Attributes["wrapper_evidence_sha256"] = changed.WrapperEvidence
			}
			if validatePublicIOTerminalRuntime(changed, r, intent, record) == nil {
				t.Fatal("substituted original accepted")
			}
		})
	}
}
