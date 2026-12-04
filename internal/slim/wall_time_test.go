package slim

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/shim"
	"mydocker/internal/walltime"
)

// TestWallTimeEnsureInitPersistsExactPolicy reaches actual durable launch
// construction for prepared, quota and combined Workspace/view paths, then
// stops at the injected cgroup boundary before any process or namespace effect.
func TestWallTimeEnsureInitPersistsExactPolicy(t *testing.T) {
	for _, profile := range []string{"legacy", "quota", "combined"} {
		t.Run(profile, func(t *testing.T) {
			f, r, boundary := quotaInitLaunchFixture(t, profile)
			if r.Process.Security == nil {
				r.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
			}
			oldBootstrap, err := initBootstrapEvidence(r)
			if err != nil {
				t.Fatal(err)
			}
			n := walltime.MinLimitMilliseconds
			r.WallTimeLimitMilliseconds = &n
			bootstrap, err := initBootstrapEvidence(r)
			if err != nil || bootstrap == oldBootstrap {
				t.Fatal("bootstrap lost budget", err)
			}
			policy, _ := walltime.Resolve(n)
			digest, _ := policy.EvidenceDigest()
			boundary.before = func() {
				c, _ := readQuotaInitIntent(t, r)
				if c.SchemaVersion != shim.WallTimeRuntimeConfigVersion || c.Owner != r.Owner || c.AttemptID != r.AttemptID || c.WallTimeLimitMilliseconds == nil || *c.WallTimeLimitMilliseconds != n || c.EffectiveWallTime == nil || *c.EffectiveWallTime != policy || c.WallTimeSHA256 != digest || c.BootstrapEvidence != bootstrap || !reflect.DeepEqual(c.Process, r.Process) {
					t.Fatalf("launch lost complete timing authority: %+v", c)
				}
				if profile == "combined" && (!reflect.DeepEqual(c.Workspace, r.Workspace) || c.EffectiveRootfsView == nil || c.EffectiveOutputQuota == nil) {
					t.Fatal("timed launch lost existing combined policy")
				}
				for _, path := range []string{r.Paths.Log, filepath.Join(filepath.Dir(r.Paths.Config), "deadline.json")} {
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("launcher created child-owned runtime history", path, err)
					}
				}
			}
			if _, err := f.launcher.EnsureInit(context.Background(), r); !errors.Is(err, boundary.stop) {
				t.Fatal("actual launcher did not reach durable boundary", err)
			}
			before := map[string][]byte{}
			identities := map[string]os.FileInfo{}
			for _, path := range []string{r.Paths.Config, r.Paths.LaunchJournal} {
				before[path], err = os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				identities[path], err = os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.launcher.EnsureInit(context.Background(), r); !errors.Is(err, boundary.stop) {
				t.Fatal("same-intent retry failed", err)
			}
			copied, err := shim.LoadRuntimeConfig(r.Paths.Config)
			if err != nil {
				t.Fatal(err)
			}
			// Mutating the caller pointer cannot change the persisted policy, anchor
			// authority or exact retry fingerprint; removing N is also a new intent.
			n++
			if *copied.WallTimeLimitMilliseconds != walltime.MinLimitMilliseconds {
				t.Fatal("runtime limit aliases caller")
			}
			changed, removed := r, r
			removed.WallTimeLimitMilliseconds = nil
			for _, request := range []InitLaunch{changed, removed} {
				if _, err := f.launcher.EnsureInit(context.Background(), request); err == nil || errors.Is(err, boundary.stop) {
					t.Fatal("changed budget reached runtime effects", err)
				}
			}
			for path, raw := range before {
				after, err := os.ReadFile(path)
				actual, statErr := os.Lstat(path)
				if err != nil || statErr != nil || !bytes.Equal(raw, after) || !os.SameFile(identities[path], actual) {
					t.Fatal("retry rewrote original timing intent", path, err, statErr)
				}
			}
			if boundary.reads != 2 || boundary.attaches != 0 || f.factory.starts != 0 || f.runtime.restoreCalls != 0 || f.runtime.captureCalls != 0 {
				t.Fatal("ordinary test escaped pre-fork seam")
			}
		})
	}
}

// TestWallTimeEnsureInitAdmissionRejectsBeforeIntent refuses malformed or
// unconfined timing input and cancellation without writing config or history.
func TestWallTimeEnsureInitAdmissionRejectsBeforeIntent(t *testing.T) {
	for _, name := range []string{"invalid-limit", "missing-security", "root-uid", "canceled", "foreign-owner"} {
		t.Run(name, func(t *testing.T) {
			f, r, boundary := quotaInitLaunchFixture(t, "legacy")
			r.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
			n := walltime.MinLimitMilliseconds
			r.WallTimeLimitMilliseconds = &n
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch name {
			case "invalid-limit":
				n = 0
			case "missing-security":
				r.Process.Security = nil
			case "root-uid":
				r.Process.Security.UID = 0
			case "canceled":
				cancel()
			case "foreign-owner":
				r.Owner.Token = strings.Repeat("a", 64)
			}
			if _, err := f.launcher.EnsureInit(ctx, r); err == nil || errors.Is(err, boundary.stop) {
				t.Fatal("invalid admission reached durable launch", err)
			}
			for _, path := range []string{r.Paths.Config, r.Paths.LaunchJournal, r.Paths.Log} {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("rejected input created artifact", path, err)
				}
			}
			if boundary.reads != 0 || f.factory.starts != 0 || f.runtime.restoreCalls != 0 {
				t.Fatal("invalid input reached runtime")
			}
		})
	}
}
