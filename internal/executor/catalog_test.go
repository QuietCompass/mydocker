package executor

import (
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/domain"
)

// catalogFixture supplies explicit administrator launch intent and a matching
// request; it does not pretend the fixture digest measures a real executable.
func catalogFixture() (Config, domain.ProcessSpec) {
	artifact := Artifact{ID: "reviewed-agent", ImageDigest: "sha256:" + strings.Repeat("a", 64), ExecutableSHA256: strings.Repeat("b", 64), ABI: domain.ExecutorABI, FilterFamily: domain.ExecutorFilterFamily, Argv: []string{"/opt/agent/executor", "--config", "/run/mydocker-executor/config.json"}, Environment: []domain.EnvVar{{Name: "PATH", Value: "/usr/bin:/bin"}}, WorkingDirectory: "/"}
	return Config{SchemaVersion: 1, Profile: "executor-dedicated-node-v1", IdentityPool: IdentityPool{20000, 20010, 21000, 21010}, Artifacts: []Artifact{artifact}}, artifact.process(20000, 21000)
}

// TestCatalogBindsCompleteApprovedLaunch proves callers cannot replace a loader
// environment, launch argument, executable, image, ABI, identity or cwd approval.
func TestCatalogBindsCompleteApprovedLaunch(t *testing.T) {
	config, process := catalogFixture()
	catalog, err := NewCatalog(config)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := catalog.Resolve(config.Artifacts[0].ImageDigest, process, "lease-one")
	if err != nil {
		t.Fatal(err)
	}
	if err := binding.ValidateFor(config.Artifacts[0].ImageDigest, process); err != nil {
		t.Fatal(err)
	}
	if binding.ExecutableSHA256 != config.Artifacts[0].ExecutableSHA256 || binding.IdentityLeaseID != "lease-one" {
		t.Fatal("lost administrator or lease binding")
	}
	for _, name := range []string{"artifact", "image", "executable", "argument", "environment", "cwd", "uid", "gid", "security", "selector", "termination", "lease"} {
		t.Run(name, func(t *testing.T) {
			changed := process.Clone()
			image, lease := config.Artifacts[0].ImageDigest, "lease-one"
			switch name {
			case "artifact":
				changed.Executor.ArtifactID = "unapproved"
			case "image":
				image = "sha256:" + strings.Repeat("c", 64)
			case "executable":
				changed.Argv[0] = "/bin/sh"
			case "argument":
				changed.Argv = append(changed.Argv, "--arbitrary-mode")
			case "environment":
				changed.Environment = append(changed.Environment, domain.EnvVar{Name: "LD_PRELOAD", Value: "/malicious.so"})
			case "cwd":
				changed.WorkingDirectory = "/tmp"
			case "uid":
				changed.Security.UID = 20011
			case "gid":
				changed.Security.GID = 20999
			case "security":
				changed.Security = nil
			case "selector":
				changed.Executor = nil
			case "termination":
				changed.Termination.Signal = "SIGKILL"
			case "lease":
				lease = ""
			}
			if _, err := catalog.Resolve(image, changed, lease); err == nil {
				t.Fatal("accepted unapproved launch")
			}
		})
	}
}

// TestCatalogCopiesInputAndSupportsDistinctManagedLeases checks approval
// immutability without incorrectly treating pool membership as availability.
func TestCatalogCopiesInputAndSupportsDistinctManagedLeases(t *testing.T) {
	config, process := catalogFixture()
	catalog, err := NewCatalog(config)
	if err != nil {
		t.Fatal(err)
	}
	image := config.Artifacts[0].ImageDigest
	config.Artifacts[0].Argv[0] = "/bin/sh"
	config.Artifacts[0].Environment[0].Value = "/evil"
	config.Artifacts = nil
	if _, err := catalog.Resolve(image, process, "first"); err != nil {
		t.Fatal(err)
	}
	other := process.Clone()
	other.Security.UID = 20010
	other.Security.GID = 21010
	a, err := catalog.Resolve(image, process, "first")
	if err != nil {
		t.Fatal(err)
	}
	b, err := catalog.Resolve(image, other, "second")
	if err != nil {
		t.Fatal(err)
	}
	if a.ProcessSHA256 == b.ProcessSHA256 || a.IdentityLeaseID == b.IdentityLeaseID {
		t.Fatal("distinct numeric identities collapsed")
	}
	if !catalog.ContainsIdentity(20000, 21000) || catalog.ContainsIdentity(0, 21000) {
		t.Fatal("pool check differs")
	}
	var absent *Catalog
	if absent.ContainsIdentity(20000, 21000) {
		t.Fatal("nil catalog permitted identity")
	}
	if _, err := absent.Resolve(image, process, "first"); err == nil {
		t.Fatal("nil catalog admitted execution")
	}
}

// TestCatalogRejectsMalformedAdminDocuments bounds and strictly decodes the
// document before any host effects or canonical launch digest can be accepted.
func TestCatalogRejectsMalformedAdminDocuments(t *testing.T) {
	for _, name := range []string{"version", "profile", "root-pool", "reversed-pool", "all-ones", "empty", "duplicate", "abi", "filter", "digest", "argv", "cwd", "too-many"} {
		t.Run(name, func(t *testing.T) {
			config, _ := catalogFixture()
			switch name {
			case "version":
				config.SchemaVersion = 2
			case "profile":
				config.Profile = "other"
			case "root-pool":
				config.IdentityPool.UIDMin = 0
			case "reversed-pool":
				config.IdentityPool.GIDMax = config.IdentityPool.GIDMin - 1
			case "all-ones":
				config.IdentityPool.UIDMax = ^uint32(0)
			case "empty":
				config.Artifacts = nil
			case "duplicate":
				config.Artifacts = append(config.Artifacts, config.Artifacts[0])
			case "abi":
				config.Artifacts[0].ABI = "unapproved"
			case "filter":
				config.Artifacts[0].FilterFamily = "executor-v1"
			case "digest":
				config.Artifacts[0].ExecutableSHA256 = ""
			case "argv":
				config.Artifacts[0].Argv = nil
			case "cwd":
				config.Artifacts[0].WorkingDirectory = ""
			case "too-many":
				config.Artifacts = make([]Artifact, 257)
			}
			if _, err := NewCatalog(config); err == nil {
				t.Fatal("accepted malformed catalog")
			}
		})
	}
	config, _ := catalogFixture()
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, []byte(strings.Repeat(" ", 1<<20+1)), append([]byte(`{"extra":1,`), raw[1:]...), append(raw, []byte(`{}`)...), []byte(`{"schema_version":1,"schema_version":1}`)} {
		if _, err := Decode(bad); err == nil {
			t.Fatal("accepted ambiguous catalog JSON")
		}
	}
}
