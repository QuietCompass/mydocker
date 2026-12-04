package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/logstore"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
	"mydocker/internal/state"
)

// completionTestQuery permits only the atomic output-authority query; accidental
// lifecycle or ordinary log discovery calls cannot be hidden by this fixture.
type completionTestQuery struct {
	queryService
	read func(context.Context, domain.ContainerID) (lifecycle.ContainerOutputAuthority, error)
}

// GetContainerOutputAuthority returns a controlled atomic snapshot for races.
func (query completionTestQuery) GetContainerOutputAuthority(ctx context.Context, id domain.ContainerID) (lifecycle.ContainerOutputAuthority, error) {
	return query.read(ctx, id)
}

// completionTestLocator exposes a deterministic boundary after actual file I/O.
type completionTestLocator struct {
	*LogRegistry
	after func()
}

// LocateCompletion delegates real evidence verification before injecting a
// deletion, cancellation or lifecycle update at the publication boundary.
func (locator completionTestLocator) LocateCompletion(ctx context.Context, authority lifecycle.ContainerOutputAuthority) (*logCompletionEvidence, error) {
	evidence, err := locator.LogRegistry.LocateCompletion(ctx, authority)
	if locator.after != nil {
		locator.after()
	}
	return evidence, err
}

// completionFixture owns only temporary regular files and abstract domain
// records; its terminal facts do not represent a real process or kernel probe.
type completionFixture struct {
	registry  *LogRegistry
	authority lifecycle.ContainerOutputAuthority
	config    shim.RuntimeConfig
	terminal  shim.TerminalRecord
	writer    *logstore.Store
	root      string
}

// newCompletionFixture builds exact config, terminal and footer bindings using
// production encoders while leaving the lifecycle phase Created deliberately.
func newCompletionFixture(t *testing.T, output, terminal, sealed bool) completionFixture {
	t.Helper()
	coordinator, pair := seededCoordinator(t)
	root, owner, identity, logPath := newRuntimeLogLocation(t, "op-container-create", string(pair.Container.ID), string(pair.Attempt.ID))
	ownerRoot := filepath.Dir(logPath)
	config := shim.RuntimeConfig{SchemaVersion: shim.SchemaVersion, Mode: shim.ModeInit, Owner: owner,
		SandboxID: pair.Container.SandboxID, ContainerID: pair.Container.ID, AttemptID: pair.Attempt.ID,
		Process: pair.Container.Spec.Process.Clone(), ControlSocket: filepath.Join(ownerRoot, "control.sock"),
		TerminalPath: filepath.Join(ownerRoot, "terminal.json"), LogPath: logPath}
	var err error
	config.WrapperEvidence, err = shim.RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	writeCompletionJSON(t, filepath.Join(ownerRoot, "shim.json"), config)
	createOperation, err := coordinator.GetOperation(context.Background(), owner.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := state.NewContainerCreateBinding(pair, owner.OperationID, createOperation.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	receipt := ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderLinux,
		Kind: ownership.KindInitProcess, LocalID: "fixture-init", Owner: owner, Adopted: true,
		EvidenceSHA256: strings.Repeat("a", 64), Attributes: map[string]string{
			"sandbox_id": string(pair.Container.SandboxID), "attempt_id": string(pair.Attempt.ID),
			"wrapper_evidence_sha256": config.WrapperEvidence}}
	authority := lifecycle.ContainerOutputAuthority{Pair: pair, CreateBinding: &binding, InitReceipt: &receipt,
		HostBinding: &lifecycle.ContainerHostBinding{ContainerID: pair.Container.ID, AttemptID: pair.Attempt.ID,
			Generation: pair.Container.Status.Generation, Owner: owner}}
	if err := authority.Validate(); err != nil {
		t.Fatal(err)
	}
	writer, err := logstore.Open(logPath, identity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := writer.Close(); err != nil {
			t.Error(err)
		}
	})
	if output {
		for _, frame := range []struct {
			stream logstore.Stream
			data   []byte
		}{{logstore.StreamStdout, []byte{'a', 0, 255}}, {logstore.StreamStderr, []byte("error")}, {logstore.StreamStdout, []byte("end")}} {
			if _, err := writer.Append(frame.stream, frame.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	code := int32(23)
	exit := shim.ChildExitEvidence{Identity: shim.ChildIdentity{Handle: "fixture-child", EvidenceSHA256: strings.Repeat("b", 64)},
		ExitCode: &code, OOM: domain.EvidenceUnknown, StartedAt: time.Unix(30, 0).UTC(),
		FinishedAt: time.Unix(31, 0).UTC(), RunningDuration: time.Second}
	record, err := shim.NewTerminalRecord(config.InitSpec(), shim.TerminalChildExit, exit.DomainOutcome(), &exit, "", exit.FinishedAt)
	if err != nil {
		t.Fatal(err)
	}
	if terminal {
		store, err := shim.NewFileTerminalStore(config.TerminalPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Commit(record); err != nil {
			t.Fatal(err)
		}
	}
	if sealed {
		if _, err := writer.Seal(logstore.SealRequest{Owner: owner, Identity: identity,
			WrapperEvidenceSHA256: config.WrapperEvidence, TerminalSHA256: record.ChecksumSHA256}); err != nil {
			t.Fatal(err)
		}
	}
	registry, err := NewRuntimeLogRegistry(root)
	if err != nil {
		t.Fatal(err)
	}
	return completionFixture{registry: registry, authority: authority, config: config, terminal: record, writer: writer, root: root}
}

// writeCompletionJSON publishes trusted test fixture bytes without inventing
// production paths or bypassing the production validators used by the reader.
func writeCompletionJSON(t *testing.T, path string, value any) {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
}

// completionServiceFixture wires only read capabilities so mutation attempts
// or legacy log registration cannot accidentally satisfy a completion query.
func completionServiceFixture(fixture completionFixture) *Service {
	return &Service{logs: fixture.registry, queries: completionTestQuery{read: func(context.Context, domain.ContainerID) (lifecycle.ContainerOutputAuthority, error) {
		return fixture.authority.Clone(), nil
	}}}
}

// completionRequest selects the exact immutable pair used by all file fixtures.
func completionRequest() v1.GetLogCompletionRequest {
	return v1.GetLogCompletionRequest{ContainerID: "container-1", AttemptID: "attempt-1"}
}

// TestLogCompletionReadsRealArtifactsWithoutRegistration checks binary stream
// counts, zero output, pending terminal absence and old unsealed log compatibility.
func TestLogCompletionReadsRealArtifactsWithoutRegistration(t *testing.T) {
	for _, test := range []struct {
		name                     string
		output, terminal, sealed bool
		complete                 bool
	}{{"binary complete", true, true, true, true}, {"zero complete", false, true, true, true},
		{"legacy unsealed", true, true, false, false}, {"still running", true, false, false, false},
		{"missing terminal cannot prove completion", true, false, true, false}} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newCompletionFixture(t, test.output, test.terminal, test.sealed)
			before, err := os.ReadFile(fixture.config.LogPath)
			if err != nil {
				t.Fatal(err)
			}
			service := completionServiceFixture(fixture)
			for read := 0; read < 2; read++ {
				response, err := service.GetLogCompletion(context.Background(), v1.RequestContext{RequestID: "read-completion"}, completionRequest())
				if err != nil || (response.State == v1.LogCompletionComplete) != test.complete {
					t.Fatalf("response=%+v err=%v", response, err)
				}
				if test.complete {
					want := v1.LogCompletionSummary{}
					if test.output {
						want.FinalCursor, _ = v1.NewLogCursor("container-1", "attempt-1", 3)
						want.StdoutSequence, want.StderrSequence, want.StdoutBytes, want.StderrBytes = 2, 1, 6, 5
					}
					if !reflect.DeepEqual(response.Completion, &want) {
						t.Fatalf("summary=%+v want=%+v", response.Completion, want)
					}
				}
				// A new registry models daemon reopen without artifact discovery.
				service.logs, err = NewRuntimeLogRegistry(fixture.root)
				if err != nil {
					t.Fatal(err)
				}
			}
			after, err := os.ReadFile(fixture.config.LogPath)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("completion changed log bytes: %v", err)
			}
			if len(fixture.registry.owners) != 0 || len(fixture.registry.sources) != 0 || fixture.registry.nextRevision != 0 {
				t.Fatal("completion registered or discovered owner")
			}
		})
	}
}

// TestLogCompletionRejectsBindingAndArtifactDrift exercises independently valid
// but wrong bindings, foreign paths and corruption using actual temporary files.
func TestLogCompletionRejectsBindingAndArtifactDrift(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, *completionFixture){
		"config process changed": func(t *testing.T, fixture *completionFixture) {
			fixture.config.Process.Argv[0] = "/bin/other"
			writeCompletionJSON(t, filepath.Join(filepath.Dir(fixture.config.LogPath), "shim.json"), fixture.config)
		},
		"terminal valid wrong exit": func(t *testing.T, fixture *completionFixture) {
			exit := fixture.terminal.ChildExit.Clone()
			code := int32(24)
			exit.ExitCode = &code
			record, err := shim.NewTerminalRecord(fixture.config.InitSpec(), shim.TerminalChildExit, exit.DomainOutcome(), &exit, "", exit.FinishedAt)
			if err != nil {
				t.Fatal(err)
			}
			writeCompletionJSON(t, fixture.config.TerminalPath, record)
		},
		"terminal corrupt": func(t *testing.T, fixture *completionFixture) {
			if err := os.WriteFile(fixture.config.TerminalPath, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"log symlink": func(t *testing.T, fixture *completionFixture) {
			if err := os.Rename(fixture.config.LogPath, fixture.config.LogPath+".moved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(fixture.config.LogPath+".moved", fixture.config.LogPath); err != nil {
				t.Fatal(err)
			}
		},
		"public owner directory": func(t *testing.T, fixture *completionFixture) {
			if err := os.Chmod(filepath.Dir(fixture.config.LogPath), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"config hardlink": func(t *testing.T, fixture *completionFixture) {
			if err := os.Link(filepath.Join(filepath.Dir(fixture.config.LogPath), "shim.json"), filepath.Join(fixture.root, "extra-config")); err != nil {
				t.Fatal(err)
			}
		},
		"footer corruption": func(t *testing.T, fixture *completionFixture) {
			payload, err := os.ReadFile(fixture.config.LogPath)
			if err != nil {
				t.Fatal(err)
			}
			payload[len(payload)-1] ^= 1
			if err := os.WriteFile(fixture.config.LogPath, payload, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newCompletionFixture(t, true, true, true)
			mutate(t, &fixture)
			response, err := completionServiceFixture(fixture).GetLogCompletion(context.Background(), v1.RequestContext{RequestID: "read-completion"}, completionRequest())
			if err == nil || response.State != "" || response.Completion != nil {
				t.Fatalf("unsafe artifact returned proof: %+v %v", response, err)
			}
		})
	}
}

// TestLogCompletionFencesDeletionReuseAndCancellation injects races after a real
// completion read; no late proof survives an absent or changed authority.
func TestLogCompletionFencesDeletionReuseAndCancellation(t *testing.T) {
	for _, test := range []string{"delete", "reuse", "cancel", "phase progress", "wrong captured exit"} {
		t.Run(test, func(t *testing.T) {
			fixture := newCompletionFixture(t, true, true, true)
			authority := fixture.authority.Clone()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			deleted := false
			reads := 0
			service := &Service{queries: completionTestQuery{read: func(context.Context, domain.ContainerID) (lifecycle.ContainerOutputAuthority, error) {
				reads++
				if deleted {
					return lifecycle.ContainerOutputAuthority{}, state.ErrNotFound
				}
				return authority.Clone(), nil
			}}, logs: completionTestLocator{LogRegistry: fixture.registry, after: func() {
				switch test {
				case "delete":
					deleted = true
				case "reuse":
					authority.InitReceipt.EvidenceSHA256 = strings.Repeat("c", 64)
				case "cancel":
					cancel()
				case "phase progress", "wrong captured exit":
					if err := authority.Pair.Transition(domain.AttemptRunning, domain.PendingOutcome()); err != nil {
						t.Fatal(err)
					}
					outcome := fixture.terminal.Outcome.Clone()
					outcome.OOM = domain.EvidenceFalse
					if test == "wrong captured exit" {
						code := int32(42)
						outcome.ExitCode = &code
					}
					if err := authority.Pair.Transition(domain.AttemptStopped, outcome); err != nil {
						t.Fatal(err)
					}
				}
			}}}
			response, err := service.GetLogCompletion(ctx, v1.RequestContext{RequestID: "read-completion"}, completionRequest())
			if test == "phase progress" {
				if err != nil || response.State != v1.LogCompletionComplete || reads != 2 {
					t.Fatalf("phase progress=%+v %v reads=%d", response, err, reads)
				}
			} else if err == nil || response.State != "" || response.Completion != nil {
				t.Fatalf("race returned proof=%+v %v", response, err)
			}
		})
	}
}

// TestLogCompletionCapabilitiesAndUnboundHistory checks that legacy query
// facades and memory registries do not advertise a production completion path.
func TestLogCompletionCapabilitiesAndUnboundHistory(t *testing.T) {
	fixture := newCompletionFixture(t, false, false, false)
	service := completionServiceFixture(fixture)
	for _, enabled := range []bool{true, false} {
		if !enabled {
			service.logs = NewLogRegistry()
		}
		capabilities, err := service.Capabilities(context.Background(), v1.RequestContext{RequestID: "capabilities"}, v1.GetCapabilitiesRequest{})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, capability := range capabilities.Capabilities {
			found = found || capability.Name == v1.CapabilityLogsCompletion
		}
		if found != enabled {
			t.Fatalf("capability=%v enabled=%v", found, enabled)
		}
	}
	service.logs = fixture.registry
	service.queries = completionTestQuery{read: func(context.Context, domain.ContainerID) (lifecycle.ContainerOutputAuthority, error) {
		return lifecycle.ContainerOutputAuthority{Pair: fixture.authority.Pair.Clone()}, nil
	}}
	response, err := service.GetLogCompletion(context.Background(), v1.RequestContext{RequestID: "unbound"}, completionRequest())
	if err != nil || response.State != v1.LogCompletionUnsealed {
		t.Fatalf("unbound=%+v %v", response, err)
	}
	service.queries = observationQuery{}
	_, err = service.GetLogCompletion(context.Background(), v1.RequestContext{RequestID: "unsupported"}, completionRequest())
	var apiError *v1.Error
	if !errors.As(err, &apiError) || apiError.Code != v1.CodeUnavailable {
		t.Fatalf("unsupported=%v", err)
	}
}
