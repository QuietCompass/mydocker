//go:build linux && amd64

package storagequota

import (
	"context"
	"testing"
)

// TestControlParentOriginalFactsSurviveLeafLabeling uses real private files and
// injected kernel facts to require the same complete control parent before and
// after leaf labeling, without allowing sync or quota-use queries during inspect.
func TestControlParentOriginalFactsSurviveLeafLabeling(t *testing.T) {
	h := newDirectoryFixture(t, AttemptUpperWork)
	original, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.m.InspectControlParent(context.Background(), h.r, original.Parent, h.parent); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.PrepareDirectories(context.Background(), h.r, h.binding, h.parent, h.leaves); err != nil {
		t.Fatal(err)
	}
	forbidFreshEffects(t, h.m)
	if err := h.m.InspectControlParent(context.Background(), h.r, original.Parent, h.parent); err != nil {
		t.Fatal(err)
	}
	attrs := h.attrs[original.Parent.Identity.Inode]
	attrs.Flags ^= 0x20
	h.attrs[original.Parent.Identity.Inode] = attrs
	if err := h.m.InspectControlParent(context.Background(), h.r, original.Parent, h.parent); err == nil {
		t.Fatal("changed original parent flags accepted after leaves were prepared")
	}
}

// TestControlParentRejectsWrongOriginalAndCancellation checks exact parent birth
// facts rather than ID-only authority, and forbids reads after context cancellation.
func TestControlParentRejectsWrongOriginalAndCancellation(t *testing.T) {
	h := newDirectoryFixture(t, AttemptUpperWork)
	original, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
	if err != nil {
		t.Fatal(err)
	}
	forbidFreshEffects(t, h.m)
	for _, change := range []func(*FreshDirectoryFacts){
		func(facts *FreshDirectoryFacts) { facts.Identity.Generation++ },
		func(facts *FreshDirectoryFacts) { facts.GID++ },
		func(facts *FreshDirectoryFacts) { facts.MountID++ },
	} {
		bad := original.Parent
		change(&bad)
		if err := h.m.InspectControlParent(context.Background(), h.r, bad, h.parent); err == nil {
			t.Fatal("foreign original parent was accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := h.m.InspectControlParent(ctx, h.r, original.Parent, h.parent); err == nil {
		t.Fatal("canceled parent observation succeeded")
	}
}
