package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/logstore"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
)

// prepareQuotaExecutorFixture resolves a restricted managed image view with
// production binders and supplies an admission for the complete test process.
func prepareQuotaExecutorFixture(t *testing.T, f *completionFixture) *domain.ExecutorBinding {
	t.Helper()
	spec := &f.authority.Pair.Container.Spec
	spec.RootFS = ""
	spec.ImageDigest = "sha256:" + strings.Repeat("a", 64)
	spec.RootfsView = &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}
	spec.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65531}
	spec.Process.WorkingDirectory = "/"
	f.config.Process = spec.Process.Clone()
	var err error
	f.config, err = shim.BindRuntimeSecurity(f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.config, err = shim.BindRuntimeRootfsView(f.config, spec.RootfsView, spec.ImageDigest)
	if err != nil {
		t.Fatal(err)
	}
	spec.Process.Executor = &domain.ExecutorSpec{ArtifactID: "approved-executor"}
	digest, err := domain.ExecutorProcessDigest(spec.Process)
	if err != nil {
		t.Fatal(err)
	}
	return &domain.ExecutorBinding{Version: domain.ExecutorBindingVersion, ArtifactID: spec.Process.Executor.ArtifactID,
		ImageDigest: spec.ImageDigest, ExecutablePath: spec.Process.Argv[0], ExecutableSHA256: strings.Repeat("b", 64),
		ProcessSHA256: digest, ABI: domain.ExecutorABI, FilterFamily: domain.ExecutorFilterFamily,
		UID: spec.Process.Security.UID, GID: spec.Process.Security.GID, IdentityLeaseID: "lease-executor"}
}

// bindQuotaExecutorReceipts models two separately issued stages of one actor and
// its adopted image bundle. Only the finalizer sees the actual v8 bytes.
func bindQuotaExecutorReceipts(t *testing.T, f *completionFixture) {
	t.Helper()
	a := &f.authority
	init := a.InitReceipt
	delete(init.Attributes, "wrapper_evidence_sha256")
	init.Attributes["profile"] = "executor-newborn-v1"
	init.Attributes["actor_incarnation"] = strings.Repeat("1", 64)
	init.Attributes["actor_birth_sha256"] = strings.Repeat("2", 64)
	init.Attributes["component_sha256"] = strings.Repeat("3", 64)
	var err error
	init.EvidenceSHA256, err = ownership.ExecutorActorReceiptDigest(*init)
	if err != nil {
		t.Fatal(err)
	}
	bundle := ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderFilesystem, Kind: ownership.KindBundle,
		Owner: init.Owner, LocalID: "bundle", Adopted: true, EvidenceSHA256: strings.Repeat("4", 64),
		Attributes: map[string]string{"attempt_id": string(f.config.AttemptID), "image_digest": f.config.Executor.ImageDigest, "rootfs_source_id": "fixture-image"}}
	raw, err := json.Marshal(f.config)
	if err != nil {
		t.Fatal(err)
	}
	fileSum := sha256.Sum256(raw)
	root := init.Clone()
	root.LocalID = "final-rootfs"
	root.Kind = ownership.KindRootfsMount
	root.Attributes["profile"] = "namespace-executor-v1"
	root.Attributes["component_sha256"] = strings.Repeat("5", 64)
	root.Attributes["rootfs_evidence_sha256"] = strings.Repeat("6", 64)
	root.Attributes["wrapper_evidence_sha256"] = f.config.WrapperEvidence
	root.Attributes["configuration_sha256"] = hex.EncodeToString(fileSum[:])
	root.Attributes["rootfs_source_id"] = bundle.Attributes["rootfs_source_id"]
	root.Attributes["bundle_evidence_sha256"] = bundle.EvidenceSHA256
	root.EvidenceSHA256, err = ownership.ExecutorActorReceiptDigest(root)
	if err != nil {
		t.Fatal(err)
	}
	a.Executor = &lifecycle.ExecutorOutputAuthority{Binding: *f.config.Executor.Clone(), Rootfs: root, Bundle: bundle}
}

// TestQuotaReadExecutorFinalizedOutput exercises daemon reopen, binary quota
// output and completion with the newborn/finalized receipt split and real files.
func TestQuotaReadExecutorFinalizedOutput(t *testing.T) {
	f := newQuotaFixtureForProfile(t, true)
	ready := []byte("ready\n")
	if _, err := f.writer.Consume(logstore.StreamStdout, ready); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rc := v1.RequestContext{RequestID: "read-executor"}
	for _, final := range []bool{false, true} {
		if final {
			finalizeQuotaFixture(t, f)
		}
		var err error
		f.registry, err = NewRuntimeLogRegistry(f.root)
		if err != nil {
			t.Fatal(err)
		}
		service := completionServiceFixture(f)
		page, err := service.QuotaLogs(ctx, rc, quotaPageRequest(""))
		if err != nil || len(page.Frames) != 1 || !bytes.Equal(page.Frames[0].Payload, ready) {
			t.Fatalf("read executor output: %#v %v", page, err)
		}
		status, err := service.GetQuotaLogCompletion(ctx, rc, completionRequest())
		want := v1.QuotaLogUnsealed
		if final {
			want = v1.QuotaLogFinalComplete
		}
		if err != nil || status.Status.State != want || page.Status.State != want {
			t.Fatalf("completion = %#v; page state %s; error %v", status, page.Status.State, err)
		}
	}
}

// TestQuotaReadExecutorRefusesChangedAuthority checks that missing and
// nonidentical files, admission drift or detached receipt data yield no frames.
func TestQuotaReadExecutorRefusesChangedAuthority(t *testing.T) {
	tests := []struct {
		name   string
		change func(*testing.T, *completionFixture)
	}{
		{"absent-original-file", func(t *testing.T, f *completionFixture) {
			if err := os.Remove(filepath.Join(filepath.Dir(f.config.LogPath), "shim.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{"same-json-different-bytes", func(t *testing.T, f *completionFixture) {
			raw, err := json.MarshalIndent(f.config, "", " ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(filepath.Dir(f.config.LogPath), "shim.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"other-admitted-lease", func(t *testing.T, f *completionFixture) { f.authority.Executor.Binding.IdentityLeaseID = "other-lease" }},
		{"missing-final-stage", func(t *testing.T, f *completionFixture) { f.authority.Executor.Rootfs = ownership.Receipt{} }},
		{"changed-birth-checksum", func(t *testing.T, f *completionFixture) {
			f.authority.InitReceipt.EvidenceSHA256 = strings.Repeat("9", 64)
		}},
		{"unadopted-bundle", func(t *testing.T, f *completionFixture) { f.authority.Executor.Bundle.Adopted = false }},
		{"other-bundle", func(t *testing.T, f *completionFixture) {
			f.authority.Executor.Bundle.EvidenceSHA256 = strings.Repeat("9", 64)
		}},
		{"other-final-birth", func(t *testing.T, f *completionFixture) {
			root := &f.authority.Executor.Rootfs
			root.Attributes["actor_birth_sha256"] = strings.Repeat("9", 64)
			var err error
			root.EvidenceSHA256, err = ownership.ExecutorActorReceiptDigest(*root)
			if err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newQuotaFixtureForProfile(t, true)
			before := f.authority.Clone()
			test.change(t, &f)
			page, err := completionServiceFixture(f).QuotaLogs(context.Background(), v1.RequestContext{RequestID: "executor-check"}, quotaPageRequest(""))
			if err == nil || len(page.Frames) != 0 || page.Status.State != "" {
				t.Fatalf("invalid authority returned %#v, %v", page, err)
			}
			if test.name != "absent-original-file" && test.name != "same-json-different-bytes" && before.SameIncarnation(f.authority) {
				t.Fatal("changed receipt or admission survived read fence")
			}
		})
	}
}
