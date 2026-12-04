//go:build linux

package filesystem

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/bundle"
	"mydocker/internal/content"
	"mydocker/internal/domain"
	providerapi "mydocker/internal/provider"
)

// TestRestrictedImageProcessAndBundlePreserveSecurity verifies init process
// resolution and the later realized bundle retain one independently cloned
// explicit security request through image defaults and receipt verification.
func TestRestrictedImageProcessAndBundlePreserveSecurity(t *testing.T) {
	fixture := newProviderFixture(t)
	fixture.process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}
	resolved, err := fixture.provider.ResolveProcess(context.Background(), providerapi.ImageProcessRequest{
		ImageDigest: fixture.image.Digest(), Process: fixture.process,
	})
	if err != nil || !reflect.DeepEqual(resolved.Security, fixture.process.Security) || resolved.Security == fixture.process.Security {
		t.Fatalf("resolved restricted process = %#v, %v", resolved, err)
	}
	resolved.Security.UID++
	if fixture.process.Security.UID != 1000 {
		t.Fatal("resolved process aliases input security")
	}
	snapshot := fixture.acquireSnapshot(t)
	overlay := fixture.acquireOverlay(t, snapshot)
	receipt := fixture.acquireBundle(t, snapshot, overlay)
	value, err := fixture.bundles.Get(context.Background(), fixture.attemptID)
	if err != nil || value.SchemaVersion != bundle.RestrictedSchemaVersion || value.EffectiveSecurity == nil {
		t.Fatalf("restricted bundle = %#v, %v", value, err)
	}
	if err := value.EffectiveSecurity.ValidateFor(*fixture.process.Security); err != nil {
		t.Fatal(err)
	}
	digest, err := value.EffectiveSecurity.EvidenceDigest()
	if err != nil || value.SecurityPolicySHA256 != digest {
		t.Fatalf("bundle effective digest = %q, %v", digest, err)
	}
	request := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: receipt}
	runtime, err := fixture.provider.ResolveBundle(context.Background(), request)
	if err != nil || !reflect.DeepEqual(runtime.Process.Security, fixture.process.Security) || runtime.Process.Security == fixture.process.Security {
		t.Fatalf("runtime security projection = %#v, %v", runtime, err)
	}
	runtime.Process.Security.GID++
	if fixture.bundles.lastInput.Process.Security.GID != 1000 {
		t.Fatal("runtime security projection aliases retained bundle input")
	}
	fixture.bundles.setGetHook(func(value bundle.Bundle) bundle.Bundle {
		value.EffectiveSecurity.NoNewPrivileges = false
		return value
	})
	observation, err := fixture.provider.InspectBundle(context.Background(), request)
	if err != nil || observation.Presence != providerapi.PresenceUnknown || observation.Verified {
		t.Fatalf("drifted policy observation = %#v, %v", observation, err)
	}
	if _, err := fixture.provider.ResolveBundle(context.Background(), request); err == nil {
		t.Fatal("drifted effective policy authorized a runtime rootfs")
	}
}

// TestRestrictedImageUserRemainsUnsupported proves an explicit numeric profile
// does not silently reinterpret OCI User, including numeric values matching it.
func TestRestrictedImageUserRemainsUnsupported(t *testing.T) {
	for _, user := range []string{"1000:1000", "1000", "root", "app:app"} {
		t.Run(user, func(t *testing.T) {
			fixture := newProviderFixture(t)
			payload := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["` + fixture.image.DiffIDs[0] + `"]},"config":{"Entrypoint":["/bin/image"],"User":"` + user + `"}}`)
			digest := payloadDigest(payload)
			fixture.image.Config.Digest = digest
			fixture.image.Config.Size = int64(len(payload))
			fixture.images.image = fixture.image.Clone()
			fixture.blobs.descriptor.Digest = content.Digest(digest)
			fixture.blobs.descriptor.Size = int64(len(payload))
			fixture.blobs.payload = payload
			process := domain.ProcessSpec{Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}}
			_, err := fixture.provider.ResolveProcess(context.Background(), providerapi.ImageProcessRequest{
				ImageDigest: fixture.image.Digest(), Process: process,
			})
			if err == nil || !providerapi.IsNoEffect(err) || !strings.Contains(err.Error(), "User is unsupported") {
				t.Fatalf("restricted OCI User resolution = %v", err)
			}
			if got := fixture.log.snapshot(); !reflect.DeepEqual(got, []string{"image.ensure", "blob.open"}) {
				t.Fatalf("unsupported User crossed resource boundary: %v", got)
			}
		})
	}
}
