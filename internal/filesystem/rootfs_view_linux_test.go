//go:build linux

package filesystem

import (
	"context"
	"reflect"
	"testing"

	"mydocker/internal/bundle"
	"mydocker/internal/domain"
	providerapi "mydocker/internal/provider"
)

// rootfsViewBundleRequest prepares only fake dependencies for an explicitly restricted image view.
func rootfsViewBundleRequest(t *testing.T, fixture *providerFixture) providerapi.BundleRequest {
	t.Helper()
	fixture.process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}
	snapshot := fixture.acquireSnapshot(t)
	overlay := fixture.acquireOverlay(t, snapshot)
	return providerapi.BundleRequest{
		Owner: fixture.owner, SandboxID: fixture.sandboxID, AttemptID: fixture.attemptID,
		ImageDigest: fixture.image.Digest(), Snapshot: snapshot, Overlay: overlay,
		Cgroup: fixture.cgroup, PID: fixture.pid, Mount: fixture.mount, SandboxNamespaces: fixture.namespaces,
		Process: fixture.process.Clone(), Limits: fixture.limits.Clone(),
		RootfsView: &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"},
	}
}

// TestRootfsViewBundleResolutionAndReplay keeps one immutable view across builder input,
// receipt publication, exact replay and source resolution without sharing caller pointers.
func TestRootfsViewBundleResolutionAndReplay(t *testing.T) {
	fixture := newProviderFixture(t)
	request := rootfsViewBundleRequest(t, fixture)
	receipt, err := fixture.provider.EnsureBundle(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Attributes["rootfs_view_profile"] != request.RootfsView.Profile {
		t.Fatalf("receipt lost view: %#v", receipt.Attributes)
	}
	fixture.bundles.mu.Lock()
	input := cloneBundleInput(fixture.bundles.lastInput)
	fixture.bundles.mu.Unlock()
	if !reflect.DeepEqual(input.RootfsView, request.RootfsView) || input.RootfsView == request.RootfsView {
		t.Fatalf("builder view = %#v", input.RootfsView)
	}
	value, err := fixture.bundles.Get(context.Background(), fixture.attemptID)
	if err != nil || value.SchemaVersion != bundle.RootfsViewSchemaVersion || value.EffectiveRootfsView == nil {
		t.Fatalf("realized view bundle = %#v, %v", value, err)
	}
	if err := value.Validate(); err != nil {
		t.Fatal(err)
	}
	replay, err := fixture.provider.EnsureBundle(context.Background(), request.Clone())
	if err != nil || !reflect.DeepEqual(receipt, replay) {
		t.Fatalf("replay changed view receipt: %#v, %v", replay, err)
	}
	scope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: receipt}
	resolved, err := fixture.provider.ResolveBundle(context.Background(), scope)
	if err != nil || !reflect.DeepEqual(resolved.RootfsView, request.RootfsView) || resolved.RootfsView == request.RootfsView {
		t.Fatalf("resolved view = %#v, %v", resolved, err)
	}
	resolved.RootfsView.Profile = "caller-mutation"
	request.RootfsView.Profile = "caller-mutation"
	again, err := fixture.provider.ResolveBundle(context.Background(), scope)
	if err != nil || again.RootfsView.Profile != "private-devpts-v1" {
		t.Fatalf("resolution retained caller aliases: %#v, %v", again, err)
	}
	if _, err := fixture.provider.Resolve(context.Background(), again.RootfsSourceID); err != nil {
		t.Fatalf("managed source failed exact bundle resolution: %v", err)
	}
	restarted, err := NewProvider(fixture.images, fixture.blobs, fixture.snapshots, fixture.mounts, fixture.bundles)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Resolve(context.Background(), again.RootfsSourceID); err == nil {
		t.Fatal("fresh provider inferred source authority without bundle resolution")
	}
	restored, err := restarted.ResolveBundle(context.Background(), scope)
	if err != nil || !reflect.DeepEqual(restored.RootfsView, again.RootfsView) {
		t.Fatalf("reconstructed runtime projection = %#v, %v", restored, err)
	}
	if _, err := restarted.Resolve(context.Background(), restored.RootfsSourceID); err != nil {
		t.Fatal(err)
	}
}

// TestRootfsViewProviderRejectsUnsupportedInputsBeforeDependencies verifies invalid
// intent never reaches image content, snapshot, mount inspection or bundle publication.
func TestRootfsViewProviderRejectsUnsupportedInputsBeforeDependencies(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*providerapi.BundleRequest)
	}{
		{"unknown view", func(request *providerapi.BundleRequest) { request.RootfsView.Profile = "private-devpts-v2" }},
		{"missing security", func(request *providerapi.BundleRequest) { request.Process.Security = nil }},
		{"root identity", func(request *providerapi.BundleRequest) { request.Process.Security.UID = 0 }},
		{"missing image", func(request *providerapi.BundleRequest) { request.ImageDigest = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newProviderFixture(t)
			request := rootfsViewBundleRequest(t, fixture)
			test.mutate(&request)
			before := fixture.log.snapshot()
			if _, err := fixture.provider.EnsureBundle(context.Background(), request); err == nil || !providerapi.IsNoEffect(err) {
				t.Fatalf("invalid bundle intent = %v", err)
			}
			if _, err := fixture.provider.ResolveProcess(context.Background(), providerapi.ImageProcessRequest{
				ImageDigest: request.ImageDigest, Process: request.Process, RootfsView: request.RootfsView,
			}); err == nil || !providerapi.IsNoEffect(err) {
				t.Fatalf("invalid process intent = %v", err)
			}
			if after := fixture.log.snapshot(); !reflect.DeepEqual(before, after) {
				t.Fatalf("unsupported intent reached dependencies: before=%v after=%v", before, after)
			}
		})
	}
}

// TestRootfsViewReceiptTamperingNeverAuthorizesResolution rejects both missing
// and changed view attributes even when the original opaque owner is retained.
func TestRootfsViewReceiptTamperingNeverAuthorizesResolution(t *testing.T) {
	for _, profile := range []string{"", "private-devpts-v2"} {
		t.Run(profile, func(t *testing.T) {
			fixture := newProviderFixture(t)
			request := rootfsViewBundleRequest(t, fixture)
			receipt, err := fixture.provider.EnsureBundle(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			if profile == "" {
				delete(receipt.Attributes, "rootfs_view_profile")
			} else {
				receipt.Attributes["rootfs_view_profile"] = profile
			}
			scope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: receipt}
			observation, err := fixture.provider.InspectBundle(context.Background(), scope)
			if err != nil || observation.Presence != providerapi.PresenceUnknown {
				t.Fatalf("tampered view observation = %#v, %v", observation, err)
			}
			if _, err := fixture.provider.ResolveBundle(context.Background(), scope); err == nil {
				t.Fatal("tampered receipt authorized source resolution")
			}
		})
	}
}

// TestRootfsViewResolutionRechecksTheReturnedBundle rejects a valid re-signed
// bundle swapped between initial observation and the later runtime projection read.
func TestRootfsViewResolutionRechecksTheReturnedBundle(t *testing.T) {
	for _, drift := range []string{"legacy-view", "process"} {
		t.Run(drift, func(t *testing.T) {
			fixture := newProviderFixture(t)
			request := rootfsViewBundleRequest(t, fixture)
			receipt, err := fixture.provider.EnsureBundle(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			reads := 0
			fixture.bundles.setGetHook(func(value bundle.Bundle) bundle.Bundle {
				reads++
				if reads == 2 {
					if drift == "legacy-view" {
						value.SchemaVersion = bundle.RestrictedSchemaVersion
						value.RootfsView, value.EffectiveRootfsView, value.RootfsViewSHA256 = nil, nil, ""
					} else {
						value.Process.Environment = append(value.Process.Environment, domain.EnvVar{Name: "BUNDLE_DRIFT", Value: "1"})
					}
					var err error
					value.ChecksumSHA256, err = testBundleChecksum(value)
					if err != nil {
						t.Fatal(err)
					}
					if err := value.Validate(); err != nil {
						t.Fatal(err)
					}
				}
				return value
			})
			if _, err := fixture.provider.ResolveBundle(context.Background(), providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: receipt}); err == nil {
				t.Fatal("bundle replacement between reads authorized a rootfs source")
			}
			if _, err := fixture.provider.Resolve(context.Background(), sourceID(fixture.owner)); err == nil {
				t.Fatal("failed resolution registered an opaque source")
			}
		})
	}
}

// TestRootfsViewNilKeepsLegacyBundleReceiptShape proves ordinary bundles retain
// the old six attributes and no effective view after the new boundary is wired.
func TestRootfsViewNilKeepsLegacyBundleReceiptShape(t *testing.T) {
	fixture := newProviderFixture(t)
	snapshot := fixture.acquireSnapshot(t)
	overlay := fixture.acquireOverlay(t, snapshot)
	receipt := fixture.acquireBundle(t, snapshot, overlay)
	want := bundleAttributes(fixture.owner, fixture.attemptID, fixture.image, snapshot.Attributes["snapshot_key"])
	if !reflect.DeepEqual(receipt.Attributes, want) {
		t.Fatalf("legacy attributes changed: %#v", receipt.Attributes)
	}
	value, err := fixture.bundles.Get(context.Background(), fixture.attemptID)
	if err != nil || value.SchemaVersion != bundle.SchemaVersion || value.RootfsView != nil || value.EffectiveRootfsView != nil || value.RootfsViewSHA256 != "" {
		t.Fatalf("legacy bundle changed: %#v, %v", value, err)
	}
	resolved, err := fixture.provider.ResolveBundle(context.Background(), providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: receipt})
	if err != nil || resolved.RootfsView != nil {
		t.Fatalf("legacy resolution = %#v, %v", resolved, err)
	}
}
