//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"strings"
	"testing"

	"mydocker/internal/security"
	"mydocker/internal/storagequota"
)

// storageActorOperatorFixture supplies lexical administrator intent only;
// ordinary tests never open these host paths or construct a native actor.
func storageActorOperatorFixture() StorageActorConfig {
	return StorageActorConfig{SchemaVersion: 1, ControllerRoot: "/var/lib/mydocker/actor", RuntimeRoot: "/run/mydocker", CgroupRoot: "/sys/fs/cgroup/mydocker", QuotaRoot: "/srv/quota", SnapshotRoot: "/srv/quota/snapshots", BundleRoot: "/var/lib/mydocker/actor-bundles", ContentRoot: "/var/lib/mydocker/content", UnpackRoot: "/var/lib/mydocker/unpack", StaticShimPath: "/opt/mydocker-shim", StaticShimSHA256: strings.Repeat("a", 64), QuotaManager: storagequota.ManagerConfig{ManagerID: strings.Repeat("b", 64), FirstProjectID: 100, LastProjectID: 200}, AppArmorCompiler: security.ExecutorAppArmorCompilerSpec{ParserPath: "/opt/apparmor_parser", ParserSHA256: strings.Repeat("c", 64), InterpreterPath: "/opt/ld-linux-x86-64.so.2", InterpreterSHA256: strings.Repeat("d", 64), LibcPath: "/opt/libc.so.6", LibcSHA256: strings.Repeat("e", 64), WorkDirectory: "/var/lib/mydocker/compiler"}}
}

// TestStorageActorOperatorConfigRejectsHiddenAndOverlappingRoots proves that
// the scratch mount cannot hide any configured producer or control source and
// that actor-private mutable roots cannot alias by a lexical descendant path.
func TestStorageActorOperatorConfigRejectsHiddenAndOverlappingRoots(t *testing.T) {
	if err := storageActorOperatorFixture().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"version", "digest", "runtime-tmp", "static-tmp", "compiler-tmp", "snapshot-parent", "overlap", "parent-overlap", "relative", "manager"} {
		t.Run(fault, func(t *testing.T) {
			config := storageActorOperatorFixture()
			switch fault {
			case "version":
				config.SchemaVersion = 8
			case "digest":
				config.StaticShimSHA256 = ""
			case "runtime-tmp":
				config.RuntimeRoot = "/tmp/actor"
			case "static-tmp":
				config.StaticShimPath = "/tmp/shim"
			case "compiler-tmp":
				config.AppArmorCompiler.WorkDirectory = "/tmp/compiler"
			case "snapshot-parent":
				config.SnapshotRoot = "/somewhere/snapshots"
			case "overlap":
				config.BundleRoot = config.ControllerRoot
			case "parent-overlap":
				config.ControllerRoot = "/var/lib/mydocker"
			case "relative":
				config.UnpackRoot = "relative"
			case "manager":
				config.QuotaManager.FirstProjectID = 0
			}
			if err := config.Validate(); err == nil {
				t.Fatal("unsafe actor configuration admitted")
			}
		})
	}
}

// TestStorageActorRegistryReplayKeepsOriginal exercises the real registry's
// existing-entry route without a clone seam: exact replay returns that pointer,
// changed intent, expired lifetime and unknown actor state cannot create again.
func TestStorageActorRegistryReplayKeepsOriginal(t *testing.T) {
	server, attempt, _ := storageActorStageFixture(t)
	birth := attempt.birth.Clone()
	actual, err := server.ensureOriginalAttempt(birth)
	if err != nil || actual != attempt {
		t.Fatal("exact replay lost original", err)
	}
	changed := birth.Clone()
	changed.ParentChainID = "sha256:" + strings.Repeat("9", 64)
	if _, err := server.ensureOriginalAttempt(changed); err == nil {
		t.Fatal("different original replay admitted")
	}
	server.unknown = errors.New("temporary Close response lost")
	if _, err := server.ensureOriginalAttempt(birth); err == nil {
		t.Fatal("unknown actor replay admitted")
	}
	server.unknown = nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	server.ctx = ctx
	if _, err := server.ensureOriginalAttempt(birth); err == nil {
		t.Fatal("cancelled actor lifetime admitted")
	}
	if len(server.attempts) != 1 {
		t.Fatal("registry changed on rejected replay")
	}
}
