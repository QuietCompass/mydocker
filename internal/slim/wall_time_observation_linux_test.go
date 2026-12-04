//go:build linux

package slim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/shim"
)

// wallTimeSlimObservation creates complete multi-feature configuration and
// synthetic strong process evidence; all live kernel readers remain injected.
func wallTimeSlimObservation(t *testing.T) (shim.RuntimeConfig, shim.Observation, *fakeKeeperProcessHandle) {
	t.Helper()
	f, r, _ := quotaInitLaunchFixture(t, "combined")
	f.evidence.BootID = "21111111-2222-3333-4444-555555555555"
	n := int64(1000)
	r.WallTimeLimitMilliseconds = &n
	digest, err := initBootstrapEvidence(r)
	if err != nil {
		t.Fatal(err)
	}
	config, err := prepareInitRuntimeConfig(r, digest)
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = shim.RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	clock := shim.WallTimeClockIdentity{BootID: f.evidence.BootID, TimeNamespaceDevice: 4, TimeNamespaceInode: 4026531834}
	binding, err := shim.RuntimeWallTimeAnchorBinding(config, clock)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := shim.NewWallTimeAnchorRecord(*binding, 100)
	if err != nil {
		t.Fatal(err)
	}
	o := shim.Observation{SchemaVersion: 2, Mode: shim.ModeInit, Owner: config.Owner, SandboxID: config.SandboxID, ContainerID: config.ContainerID, AttemptID: config.AttemptID, State: shim.StateRunning, WrapperEvidence: config.WrapperEvidence, Child: &shim.ChildIdentity{Handle: "synthetic-child", EvidenceSHA256: strings.Repeat("a", 64)}, WallTime: &shim.WallTimeObservation{SchemaVersion: 1, Binding: *binding, Anchor: &anchor, State: "armed"}}
	resignWallTimeObservation(t, &o)
	return config, o, &fakeKeeperProcessHandle{evidence: f.evidence}
}

// resignWallTimeObservation mirrors the complete typed private digest for deliberate re-signed counterexamples.
func resignWallTimeObservation(t *testing.T, o *shim.Observation) {
	t.Helper()
	o.EvidenceSHA256 = ""
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	o.EvidenceSHA256 = hex.EncodeToString(digest[:])
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
}

// TestWallTimeLiveReadbackFences verifies full original policy/config, actual
// boot/time namespace and fresh anchor on both sides of a strong process read.
func TestWallTimeLiveReadbackFences(t *testing.T) {
	for _, name := range []string{"valid", "clock-error", "wrong-live-ns", "after-ns", "anchor-error", "config-change", "process-change", "cancel", "wrong-boot", "policy-downgrade", "nil-observation"} {
		t.Run(name, func(t *testing.T) {
			config, o, process := wallTimeSlimObservation(t)
			expected := o.Clone()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reads, anchors := 0, 0
			ops := wallTimeObservationOps{clock: func(context.Context, int) (shim.WallTimeClockIdentity, error) {
				reads++
				v := expected.WallTime.Binding.Clock
				if name == "clock-error" {
					return shim.WallTimeClockIdentity{}, errors.New("clock read")
				}
				if name == "wrong-live-ns" || name == "after-ns" && reads == 2 {
					v.TimeNamespaceInode++
				}
				return v, nil
			}, anchor: func(_ context.Context, c shim.RuntimeConfig, b shim.WallTimeAnchorBinding, a *shim.WallTimeAnchorRecord) error {
				anchors++
				if !reflect.DeepEqual(c, config) || !reflect.DeepEqual(b, expected.WallTime.Binding) || !reflect.DeepEqual(a, expected.WallTime.Anchor) {
					t.Fatal("anchor read substituted authority")
				}
				if name == "anchor-error" {
					return errors.New("anchor missing/changed")
				}
				if name == "process-change" {
					process.closed = true
				}
				if name == "cancel" {
					cancel()
				}
				return nil
			}}
			reload := func() (shim.RuntimeConfig, error) {
				c := config
				if name == "config-change" {
					c.BootstrapEvidence = strings.Repeat("f", 64)
				}
				return c, nil
			}
			if name == "wrong-boot" {
				process.evidence.BootID = "11111111-2222-3333-4444-555555555555"
			}
			if name == "policy-downgrade" {
				config.EffectiveWallTime = nil
			}
			if name == "nil-observation" {
				o.WallTime = nil
				o.SchemaVersion = 1
				resignWallTimeObservation(t, &o)
			}
			err := verifyLiveWallTimeObservation(ctx, config, o, process, reload, ops)
			if name == "valid" {
				if err != nil || reads != 2 || anchors != 1 {
					t.Fatalf("valid read %v calls=%d/%d", err, reads, anchors)
				}
			} else if err == nil {
				t.Fatal("accepted unsafe readback")
			}
		})
	}
}

// TestWallTimeLegacyObservationNoNewIO preserves the historical nil path without
// demanding a deadline journal, time namespace or newly upgraded configuration.
func TestWallTimeLegacyObservationNoNewIO(t *testing.T) {
	called := false
	ops := wallTimeObservationOps{clock: func(context.Context, int) (shim.WallTimeClockIdentity, error) {
		called = true
		return shim.WallTimeClockIdentity{}, errors.New("unexpected")
	}, anchor: func(context.Context, shim.RuntimeConfig, shim.WallTimeAnchorBinding, *shim.WallTimeAnchorRecord) error {
		called = true
		return errors.New("unexpected")
	}}
	err := verifyLiveWallTimeObservation(context.Background(), shim.RuntimeConfig{}, shim.Observation{}, nil, func() (shim.RuntimeConfig, error) {
		called = true
		return shim.RuntimeConfig{}, errors.New("unexpected")
	}, ops)
	if err != nil || called {
		t.Fatalf("nil path added effects %v", err)
	}
}
