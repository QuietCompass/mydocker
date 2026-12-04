package engine

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/logstore"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/state"
)

// reconnectChild models an already launched child without creating a process;
// its channel exposes one real wrapper Wait/finalization transition.
type reconnectChild struct {
	identity shim.ChildIdentity
	exit     chan shim.ChildExitEvidence
}

// Identity returns the fixed fake identity consumed by the real wrapper.
func (child *reconnectChild) Identity() shim.ChildIdentity { return child.identity }

// Wait supplies exactly one test-controlled natural wait result.
func (child *reconnectChild) Wait() (shim.ChildExitEvidence, error) { return <-child.exit, nil }

// SignalVerified rejects any accidental signal in this natural-exit fixture.
func (child *reconnectChild) SignalVerified(shim.Signal) (shim.SignalDelivery, error) {
	return shim.SignalDelivery{}, errors.New("natural reconnect must not signal")
}

// reconnectRunner counts initial fake launches; reattachment must not call it.
type reconnectRunner struct {
	child  *reconnectChild
	starts int
}

// Start returns only a fake handle and never executes a host workload.
func (runner *reconnectRunner) Start(domain.ProcessSpec, io.Writer, io.Writer) (shim.Child, error) {
	runner.starts++
	return runner.child, nil
}

// reconnectSealer pauses the real wrapper between durable terminal and footer
// publication; failures leave terminal truth independent from completion proof.
type reconnectSealer struct {
	store   *logstore.Store
	entered chan logstore.SealRequest
	release <-chan struct{}
	fail    bool
}

// Seal records the exact requested binding before controlled release or failure.
func (sealer *reconnectSealer) Seal(request logstore.SealRequest) (logstore.SealRecord, error) {
	sealer.entered <- request
	<-sealer.release
	if sealer.fail {
		return logstore.SealRecord{}, errors.New("injected seal durability failure")
	}
	return sealer.store.Seal(request)
}

// reconnectWrapperSupervisor adapts the real wrapper to engine while all host
// identity inspections remain injected; it never manufactures a terminal record.
type reconnectWrapperSupervisor struct{ wrapper *shim.Wrapper }

// ObserveAttempt retains finalization unavailability and maps only coherent
// wrapper observations bound to the original create owner.
func (supervisor reconnectWrapperSupervisor) ObserveAttempt(ctx context.Context, request provider.OwnedReceiptRequest) (AttemptObservation, error) {
	if err := ctx.Err(); err != nil {
		return AttemptObservation{}, err
	}
	if request.Owner != supervisor.wrapper.Owner() {
		return AttemptObservation{}, errors.New("wrapper owner mismatch")
	}
	value, err := supervisor.wrapper.Inspect()
	if shim.IsCode(err, shim.CodeUnavailable) {
		return AttemptObservation{}, provider.MarkObservationUnavailable(err)
	}
	if err != nil {
		return AttemptObservation{}, err
	}
	result := AttemptObservation{Evidence: value.EvidenceSHA256, Running: value.State == shim.StateRunning, Terminal: value.State == shim.StateTerminal}
	if value.Terminal != nil {
		result.Outcome = value.Terminal.Outcome.Clone()
	}
	return result, result.Validate()
}

// TestReconnectedWrapperFinalizationKeepsTerminalAndCompletionSeparate uses a
// reopened FileStore, real shim finalizer, real terminal file and raw log footer.
// It proves a pending/failed seal cannot fabricate complete output, while natural
// exit still converges once the wrapper publishes its genuine terminal outcome.
func TestReconnectedWrapperFinalizationKeepsTerminalAndCompletionSeparate(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "sealed"
		if fail {
			name = "seal failed"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			host := newFakeHost()
			root := secureEngineStateDirectory(t)
			statePath := filepath.Join(root, "state.json")
			store, err := state.NewFileStore(statePath)
			if err != nil {
				t.Fatal(err)
			}
			first, err := NewWithClock(store, testProviders(t, host), fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			createRunningEngineContainer(t, first, "reconnect-seal")
			id := domain.ContainerID("container-reconnect-seal")
			pair := reconnectRecord(t, store, id).ContainerAttempt
			process := host.receipts["init_process"]
			identity := logstore.Identity{ContainerID: id, AttemptID: pair.Attempt.ID}
			logPath := filepath.Join(root, "workload.log")
			logs, err := logstore.Open(logPath, identity)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := logs.Close(); err != nil {
					t.Error(err)
				}
			})
			if _, err := logs.Append(logstore.StreamStdout, []byte{'a', 0, 255, '\n'}); err != nil {
				t.Fatal(err)
			}
			terminal, err := shim.NewFileTerminalStore(filepath.Join(root, "terminal.json"))
			if err != nil {
				t.Fatal(err)
			}
			child := &reconnectChild{identity: shim.ChildIdentity{Handle: "reconnect-child", EvidenceSHA256: process.EvidenceSHA256}, exit: make(chan shim.ChildExitEvidence, 1)}
			runner := &reconnectRunner{child: child}
			release := make(chan struct{})
			var once sync.Once
			t.Cleanup(func() { once.Do(func() { close(release) }) })
			sealer := &reconnectSealer{store: logs, entered: make(chan logstore.SealRequest, 1), release: release, fail: fail}
			wrapper, err := shim.NewInit(shim.InitSpec{Owner: process.Owner, SandboxID: pair.Container.SandboxID, ContainerID: id, AttemptID: pair.Attempt.ID, WrapperEvidence: process.EvidenceSHA256, Process: pair.Container.Spec.Process}, shim.InitDependencies{Runner: runner, Stdout: io.Discard, Stderr: io.Discard, Terminal: terminal, Clock: fixedClock{}, OutputSealer: sealer})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wrapper.Release(); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := state.NewFileStore(statePath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := reopened.Close(); err != nil {
					t.Error(err)
				}
			})
			providers := testProviders(t, host)
			providers.Supervisor = reconnectWrapperSupervisor{wrapper: wrapper}
			restarted, err := NewWithClock(reopened, providers, fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restarted.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			code := int32(23)
			now := fixedClock{}.Now()
			child.exit <- shim.ChildExitEvidence{Identity: child.identity, ExitCode: &code, OOM: domain.EvidenceUnknown, StartedAt: now, FinishedAt: now.Add(time.Second), RunningDuration: time.Second}
			var request logstore.SealRequest
			select {
			case request = <-sealer.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("fake child never reached footer boundary")
			}
			if record, found, err := terminal.Load(); err != nil || !found || record.ChecksumSHA256 != request.TerminalSHA256 {
				t.Fatalf("terminal before seal: found=%v err=%v", found, err)
			}
			if ids, err := restarted.SynchronizeTerminals(ctx); err != nil || len(ids) != 0 {
				t.Fatalf("seal pending produced stopped: %v %v", ids, err)
			}
			reader, err := logstore.OpenReader(logPath, identity)
			if err != nil {
				t.Fatal(err)
			}
			if proof, err := reader.Completion(ctx, request); err != nil || proof != nil {
				t.Fatalf("pending seal completion: %v %v", proof, err)
			}
			once.Do(func() { close(release) })
			deadline := time.Now().Add(5 * time.Second)
			for {
				value, err := wrapper.Inspect()
				if err == nil && value.State == shim.StateTerminal {
					break
				}
				if err != nil && !shim.IsCode(err, shim.CodeUnavailable) {
					t.Fatal(err)
				}
				if time.Now().After(deadline) {
					t.Fatal("wrapper did not publish final terminal")
				}
				runtime.Gosched()
			}
			if ids, err := restarted.SynchronizeTerminals(ctx); err != nil || len(ids) != 1 {
				t.Fatalf("natural terminal after finalization: %v %v", ids, err)
			}
			result := reconnectRecord(t, reopened, id).ContainerAttempt.Attempt
			if result.Phase != domain.AttemptStopped || result.Outcome.ExitCode == nil || *result.Outcome.ExitCode != 23 {
				t.Fatal("natural exit was not retained")
			}
			reader, err = logstore.OpenReader(logPath, identity)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := reader.Completion(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			if fail {
				if proof != nil || wrapper.OutputSealError() == nil {
					t.Fatal("failed seal was reported complete")
				}
			} else if proof == nil || proof.FinalCursor != 1 || proof.StdoutBytes != 4 {
				t.Fatal("exact original output footer was lost")
			}
			if runner.starts != 1 || host.signalDeliveries != 0 || host.releaseCalls != 1 {
				t.Fatal("reconnect restarted or signalled the original child")
			}
		})
	}
}
