package engine

import (
	"context"
	"errors"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// ioTerminalCgroupObserver injects an observation-only race while retaining the
// same original cgroup owner and refusing all controller repair effects.
type ioTerminalCgroupObserver struct {
	*ioEngineAdmission
	calls int
	after func(int)
}

// ObserveIOCgroup runs the chosen deterministic boundary before each readback;
// it delegates every presence fact to the original receipt-validating double.
func (observer *ioTerminalCgroupObserver) ObserveIOCgroup(ctx context.Context, request provider.IOCgroupRequest) (provider.ResourceObservation, error) {
	observer.calls++
	if observer.after != nil {
		observer.after(observer.calls)
	}
	return observer.ioEngineAdmission.ObserveIOCgroup(ctx, request)
}

// TestIOTerminalLifetimeRequiresOriginalCapturedEvidence covers terminal-only
// discovery independently from live Start/VerifyIO. Unknown supervisor facts,
// replaced cgroups and changing persistence can never authorize this shortcut.
func TestIOTerminalLifetimeRequiresOriginalCapturedEvidence(t *testing.T) {
	cases := []string{"captured", "running", "prepared", "starting", "unknown-outcome", "contradictory", "missing-evidence", "observation-error", "temporarily-unavailable", "cgroup-before", "cgroup-after", "snapshot-change", "cancelled"}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			engine, host, admission, request := ioEngineFixture(t, "io-terminal")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if _, err := engine.CreateContainer(ctx, request); err != nil {
				t.Fatal(err)
			}
			if _, err := engine.StartContainer(ctx, lifecycle.ContainerActionRequest{OperationID: "io-terminal-start", ContainerID: request.ContainerID}); err != nil {
				t.Fatal(err)
			}
			inventory, err := engine.containerInventory(ctx, request.ContainerID)
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := receiptByKind(inventory, ownership.KindIOAdmission)
			if err != nil {
				t.Fatal(err)
			}
			setReconnectExit(host.fakeHost, 23)
			admission.verifyErr = errors.New("I/O original live gate is terminal or cannot be verified")
			observer := &ioTerminalCgroupObserver{ioEngineAdmission: admission}
			engine.providers.IO = observer
			host.mu.Lock()
			switch name {
			case "running":
				host.attempt = AttemptObservation{Running: true, Evidence: "live original"}
			case "prepared":
				host.attempt = AttemptObservation{Prepared: true, Evidence: "prepared original"}
			case "starting":
				host.attempt = AttemptObservation{Starting: true, Evidence: "starting original"}
			case "unknown-outcome":
				host.attempt.Outcome = domain.UnknownOutcome(domain.EvidenceUnknown)
			case "contradictory":
				host.attempt.Running = true
			case "missing-evidence":
				host.attempt.Evidence = ""
			case "observation-error":
				host.observeErr = errors.New("original process unavailable")
			case "temporarily-unavailable":
				host.observeUnavailable = true
			case "cancelled":
				host.cancelNextObservation = cancel
			}
			host.mu.Unlock()
			switch name {
			case "cgroup-before":
				admission.cgroupErr = errors.New("original cgroup replaced")
			case "cgroup-after":
				observer.after = func(call int) {
					if call == 2 {
						admission.cgroupErr = errors.New("original cgroup replaced after observation")
					}
				}
			case "snapshot-change":
				observer.after = func(call int) {
					if call == 2 {
						seedRestartCondition(t, engine, request.ContainerID, "DaemonRestart")
					}
				}
			}
			observed, err := engine.inspectIOReceipt(ctx, receipt)
			if name == "captured" {
				if err != nil || observed.Presence != provider.PresencePresent || !observed.Verified || observer.calls != 2 {
					t.Fatalf("captured lifetime = %+v, %v, cgroup reads=%d", observed, err, observer.calls)
				}
			} else if err == nil && (observed.Presence != provider.PresenceUnknown || observed.Verified) {
				t.Fatalf("%s acquired terminal lifetime: %+v", name, observed)
			}
			if admission.writes != 1 || host.releaseCalls != 1 || host.signalDeliveries != 0 {
				t.Fatal("discovery changed enforcement, release or signals")
			}
		})
	}
}

// TestIOTerminalLifetimeDoesNotRelaxCreatedAdmission ensures a Terminal claim
// cannot make an unstarted Created Attempt skip its original live I/O seal.
func TestIOTerminalLifetimeDoesNotRelaxCreatedAdmission(t *testing.T) {
	engine, host, admission, request := ioEngineFixture(t, "io-created-terminal")
	ctx := context.Background()
	if _, err := engine.CreateContainer(ctx, request); err != nil {
		t.Fatal(err)
	}
	setReconnectExit(host.fakeHost, 23)
	admission.verifyErr = errors.New("original seal unavailable")
	inventory, err := engine.containerInventory(ctx, request.ContainerID)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := receiptByKind(inventory, ownership.KindIOAdmission)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := engine.inspectIOReceipt(ctx, receipt)
	if err != nil || observed.Presence != provider.PresenceUnknown || observed.Verified {
		t.Fatalf("Created terminal claim bypassed seal: %+v, %v", observed, err)
	}
	if _, err := engine.StartContainer(ctx, lifecycle.ContainerActionRequest{OperationID: "io-created-terminal-start", ContainerID: request.ContainerID}); err == nil {
		t.Fatal("Start bypassed its unchanged I/O gate")
	}
	if admission.writes != 1 || host.releaseCalls != 0 {
		t.Fatal("Created discovery performed an effect")
	}
}
