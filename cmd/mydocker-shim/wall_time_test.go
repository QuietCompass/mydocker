package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/logstore"
	"mydocker/internal/shim"
	"mydocker/internal/walltime"
)

// commandWallTimeConfig creates a signed v6 init without constructing any runtime resource.
func commandWallTimeConfig(t *testing.T, quota bool) shim.RuntimeConfig {
	t.Helper()
	c := commandQuotaConfig(t, false)
	c.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	var err error
	c, err = shim.BindRuntimeSecurity(c)
	if err != nil {
		t.Fatal(err)
	}
	if quota {
		n := int64(128 << 10)
		c, err = shim.BindRuntimeOutputQuota(c, &n)
		if err != nil {
			t.Fatal(err)
		}
	}
	n := walltime.MinLimitMilliseconds
	c, err = shim.BindRuntimeWallTime(c, &n)
	if err != nil {
		t.Fatal(err)
	}
	c.WrapperEvidence, err = shim.RuntimeConfigEvidence(c)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestInitWallTimeDependenciesKeepOriginalAuthority reaches actual runInit
// construction with injected process/clock factories, checking the complete
// original config and controller handoff before any serving, mount or fork.
// It checks the documented closed-Fd sentinel without relying on Stat's
// version-dependent wrapping of the internal closed-file error.
func TestInitWallTimeDependenciesKeepOriginalAuthority(t *testing.T) {
	for _, name := range []string{"timed", "timed-quota", "legacy", "controller-failure", "controller-missing", "wrapper-failure", "controller-close-failure"} {
		t.Run(name, func(t *testing.T) {
			c := commandWallTimeConfig(t, name == "timed-quota")
			if name == "legacy" {
				c = commandQuotaConfig(t, false)
			}
			stop := errors.New("injected runtime boundary")
			closeFault := errors.New("injected controller close failure")
			var calls []string
			var owner *os.File
			closedRunner, closedController := false, false
			sentinel := &shim.WallTimeController{}
			original := c
			sameConfig := func(got shim.RuntimeConfig) {
				t.Helper()
				if !reflect.DeepEqual(got, original) {
					t.Fatal("factory received rewritten or partial config")
				}
			}
			deps := initRuntimeDependencies{
				runner: func(got shim.RuntimeConfig) (shim.ChildRunner, func() error, error) {
					calls = append(calls, "runner")
					sameConfig(got)
					return commandQuotaRunner{}, func() error { closedRunner = true; return nil }, nil
				},
				retain: func(got shim.RuntimeConfig) (*os.File, shim.RuntimeConfig, error) {
					calls = append(calls, "retain")
					sameConfig(got)
					var err error
					owner, err = os.Open(filepath.Dir(c.TerminalPath))
					retained := got
					retained.ControlSocket = filepath.Join(filepath.Dir(c.ControlSocket), "retained-control.sock")
					retained.TerminalPath = filepath.Join(filepath.Dir(c.TerminalPath), "retained-terminal.json")
					return owner, retained, err
				},
				controller: func(got shim.RuntimeConfig, fd *os.File) (*shim.WallTimeController, func() error, error) {
					calls = append(calls, "controller")
					sameConfig(got)
					if fd != owner {
						t.Fatal("controller lost retained owner FD")
					}
					if _, err := fd.Stat(); err != nil {
						t.Fatal(err)
					}
					if name == "controller-failure" {
						return nil, nil, stop
					}
					closeController := func() error {
						closedController = true
						if name == "controller-close-failure" {
							return closeFault
						}
						return nil
					}
					if name == "legacy" {
						controller, closeReal, err := newInitWallTimeController(got, fd)
						if err != nil || controller != nil {
							t.Fatal("nil policy performed controller work", err)
						}
						return nil, func() error { closedController = true; return closeReal() }, nil
					}
					if name == "controller-missing" {
						return nil, closeController, nil
					}
					return sentinel, closeController, nil
				},
				wrapper: func(spec shim.InitSpec, runner shim.ChildRunner, terminal shim.TerminalStore, rootfs shim.RootfsPreparer, logs *logstore.Store, controller *shim.WallTimeController) (*shim.Wrapper, error) {
					calls = append(calls, "wrapper")
					if !reflect.DeepEqual(spec, c.InitSpec()) || runner == nil || terminal == nil || rootfs == nil || logs.Identity() != (logstore.Identity{ContainerID: c.ContainerID, AttemptID: c.AttemptID}) {
						t.Fatal("wrapper lost original dependencies")
					}
					if name == "legacy" {
						if controller != nil {
							t.Fatal("legacy acquired controller")
						}
					} else if controller != sentinel {
						t.Fatal("wrapper did not receive exact timed controller")
					}
					if _, err := owner.Stat(); err != nil {
						t.Fatal("owner FD closed before wrapper", err)
					}
					return nil, stop
				},
				serve: func(context.Context, string, *shim.Wrapper) error {
					t.Fatal("ordinary fixture reached serve")
					return stop
				},
			}
			err := runInitWithRuntime(context.Background(), c, deps)
			if err == nil {
				t.Fatal("boundary error lost")
			}
			if name != "controller-missing" && !errors.Is(err, stop) {
				t.Fatal(err)
			}
			if name == "controller-close-failure" && !errors.Is(err, closeFault) {
				t.Fatal("controller close error lost")
			}
			want := []string{"runner", "retain", "controller"}
			if name != "controller-failure" && name != "controller-missing" {
				want = append(want, "wrapper")
			}
			if !reflect.DeepEqual(calls, want) || !closedRunner {
				t.Fatalf("construction order %v closed=%v", calls, closedRunner)
			}
			if name != "controller-failure" && !closedController {
				t.Fatal("controller ownership not closed")
			}
			if fd := owner.Fd(); fd != ^uintptr(0) {
				t.Fatalf("retained owner leaked: descriptor %d remains open", fd)
			}
			if _, err := owner.Stat(); err == nil {
				t.Fatal("closed retained owner still supports Stat")
			}
			if name == "controller-failure" || name == "controller-missing" {
				if _, err := os.Lstat(c.LogPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("failed controller created spool", err)
				}
			}
		})
	}
}

// TestInitWallTimeInvalidAuthorityPrecedesFactories rejects re-signed policy
// changes, stale hashes, missing restricted identity and cancellation before
// even an injected runner can be constructed; runInit uses this same path.
func TestInitWallTimeInvalidAuthorityPrecedesFactories(t *testing.T) {
	for _, name := range []string{"policy", "N", "hash", "owner", "security", "cancel", "nil-context"} {
		t.Run(name, func(t *testing.T) {
			c := commandWallTimeConfig(t, false)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch name {
			case "policy":
				c.EffectiveWallTime.Clock = "monotonic"
				c.WrapperEvidence, _ = shim.RuntimeConfigEvidence(c)
			case "N":
				*c.WallTimeLimitMilliseconds++
			case "hash":
				c.WrapperEvidence = strings.Repeat("0", 64)
			case "owner":
				c.Owner.Token = strings.Repeat("a", 64)
			case "security":
				c.Process.Security = nil
			case "cancel":
				cancel()
			case "nil-context":
				ctx = nil
			}
			deps := productionInitRuntime()
			deps.runner = func(shim.RuntimeConfig) (shim.ChildRunner, func() error, error) {
				t.Fatal("invalid authority reached runner")
				return nil, nil, nil
			}
			if err := runInitWithRuntime(ctx, c, deps); err == nil {
				t.Fatal("invalid entry accepted")
			}
			if err := runInit(ctx, c); err == nil {
				t.Fatal("actual entry accepted invalid authority")
			}
			if _, err := os.Lstat(c.LogPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid entry created spool", err)
			}
		})
	}
}
