//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
	"mydocker/internal/storagepolicy"
)

// externalBootstrapFixture assembles pure canonical input from the actual v8
// binder; no kernel observations or approval are manufactured by this fixture.
func externalBootstrapFixture(t *testing.T) externalExecutorBootstrapPayload {
	t.Helper()
	config := executorHistoricalConfig(t, 7)
	config.Process.Executor = &domain.ExecutorSpec{ArtifactID: "approved-executor"}
	var err error
	binding := executorConfigBinding(t, config)
	binding.ApplicationSpool = &domain.ExecutorApplicationSpoolPolicy{Profile: domain.ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("d", 64), EncodedBytes: 1024, MaxCommands: 2, MaxActive: 1, MaxMutations: 4}
	config, err = BindRuntimeExecutor(config, binding)
	if err != nil {
		t.Fatal(err)
	}
	policyStorage, err := storagepolicy.Resolve(storagepolicy.AttemptUpperWork, storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256})
	if err != nil {
		t.Fatal(err)
	}
	config, err = BindRuntimeExecutorStorage(config, policyStorage)
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := security.ResolveExecutorAppArmorExternal(config.WrapperEvidence, config.Executor.UID, config.Executor.GID)
	if err != nil {
		t.Fatal(err)
	}
	filters, err := security.ResolveExecutorFilters(security.ExecutorECV2)
	if err != nil {
		t.Fatal(err)
	}
	compiled := []byte("opaque compiler output, not native evidence")
	original := ExecutorLaunchOriginals{Version: 1, RuntimeConfigSHA256: config.WrapperEvidence, ExecutorBindingSHA256: config.ExecutorBindingSHA256, StaticShimSHA256: strings.Repeat("c", 64), AppArmorCompiled: compiled, AppArmor: security.ExecutorAppArmorNamespaceOriginal{Version: 1, Namespace: "mydocker-" + strings.Repeat("a", 64), Policy: policy, CompiledSHA256: bytesDigest(compiled)}}
	result := externalExecutorBootstrapPayload{Version: 1, Config: config, Profile: AnchorExecutionProfile{Filters: filters, AppArmor: policy}, Originals: original, Cgroup: "/managed/sandbox-" + bytesDigest([]byte(config.SandboxID)) + "/attempt-" + bytesDigest([]byte(config.AttemptID))}
	for i, kind := range []isolation.NamespaceType{isolation.NamespacePID, isolation.NamespaceMount, isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork} {
		result.Namespaces = append(result.Namespaces, anchorNamespace{Type: kind, Inode: uint64(40 + i)})
	}
	return result
}

// TestExternalExecutorBootstrapBindingRejectsRecomputedDrift proves a caller
// cannot substitute E argv, policy family, namespace order or a final binding
// merely by recomputing the outer opaque payload digest.
func TestExternalExecutorBootstrapBindingRejectsRecomputedDrift(t *testing.T) {
	for _, kind := range []string{"valid", "argv", "scope", "family", "compiled", "namespace", "cgroup", "config-hash", "binding-hash", "legacy", "storage-missing", "spool-missing", "old-aa"} {
		t.Run(kind, func(t *testing.T) {
			payload := externalBootstrapFixture(t)
			switch kind {
			case "argv":
				payload.Config.Process.Argv = append(payload.Config.Process.Argv, "unapproved")
			case "scope":
				payload.Originals.AppArmor.Policy.Scope = strings.Repeat("f", 64)
			case "family":
				payload.Profile.Filters, _ = security.ResolveExecutorFilters(security.ExecutorECV1)
			case "compiled":
				payload.Originals.AppArmorCompiled[0] ^= 1
			case "namespace":
				payload.Namespaces[0], payload.Namespaces[1] = payload.Namespaces[1], payload.Namespaces[0]
			case "cgroup":
				payload.Cgroup = "/other"
			case "config-hash":
				payload.Originals.RuntimeConfigSHA256 = strings.Repeat("e", 64)
			case "binding-hash":
				payload.Originals.ExecutorBindingSHA256 = strings.Repeat("e", 64)
			case "spool-missing":
				payload.Config.Executor.ApplicationSpool = nil
			case "old-aa":
				payload.Originals.AppArmor.Policy, _ = security.ResolveExecutorAppArmor(payload.Config.WrapperEvidence, payload.Config.Executor.UID, payload.Config.Executor.GID)
				payload.Profile.AppArmor = payload.Originals.AppArmor.Policy
			case "storage-missing":
				payload.Config.Storage = nil
				payload.Config.StoragePolicySHA256 = ""
			case "legacy":
				payload.Config.SchemaVersion = 7
			}
			raw, _ := json.Marshal(payload)
			got, err := decodeExternalExecutorBootstrap(raw, bytesDigest(raw))
			if kind == "valid" {
				if err != nil || !reflect.DeepEqual(got, payload) {
					t.Fatal("valid canonical input differs", err)
				}
			} else if err == nil {
				t.Fatal("recomputed drift accepted")
			}
		})
	}
	payload := externalBootstrapFixture(t)
	raw, digest, err := encodeExternalExecutorBootstrap(payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{append([]byte(" "), raw...), bytes.Replace(raw, []byte(`"version":1`), []byte(`"Version":1`), 1), bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)} {
		if _, err := decodeExternalExecutorBootstrap(bad, bytesDigest(bad)); err == nil {
			t.Fatal("noncanonical opaque input accepted")
		}
	}
	copy := payload.Originals.Clone()
	copy.AppArmorCompiled[0] ^= 1
	if bytesDigest(payload.Originals.AppArmorCompiled) != payload.Originals.AppArmor.CompiledSHA256 {
		t.Fatal("proof clone aliases bytes")
	}
	if _, err := decodeExternalExecutorBootstrap(raw, strings.Repeat("a", 64)); err == nil || digest == "" {
		t.Fatal("wrong digest accepted")
	}
}

// TestExternalExecutorStaticIdentityRetainsContentMetadata permits only atime
// changes caused by reads; content, permissions and inode drift remain fatal.
func TestExternalExecutorStaticIdentityRetainsContentMetadata(t *testing.T) {
	a := unix.Stat_t{Dev: 1, Ino: 2, Mode: 0100500, Size: 100}
	b := a
	b.Atim.Sec = 10
	if !sameExecutorStaticObject(a, b) {
		t.Fatal("read atime rejected")
	}
	for _, kind := range []string{"inode", "size", "ctime", "mtime", "mode"} {
		b := a
		switch kind {
		case "inode":
			b.Ino++
		case "size":
			b.Size++
		case "ctime":
			b.Ctim.Sec++
		case "mtime":
			b.Mtim.Sec++
		case "mode":
			b.Mode ^= 0200
		}
		if sameExecutorStaticObject(a, b) {
			t.Fatal("changed original accepted", kind)
		}
	}
}
