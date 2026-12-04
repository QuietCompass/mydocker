//go:build linux && amd64

package snapshot

import (
	"context"
	"os"
	"testing"
)

// TestActorIOSourcesRequireCreator refuses to enter even a readonly callback
// when the original quota creator or its post-pivot metadata is missing.
func TestActorIOSourcesRequireCreator(t *testing.T) {
	ctx := context.Background()
	callback := func([3]*os.File) error { t.Fatal("unauthenticated directories lent"); return nil }
	for _, s := range []*FileSnapshotter{nil, {}} {
		if err := s.WithActorIOSources(ctx, QuotaNamespaceSourceCheckpoint{}, QuotaNamespaceActorRootfs{}, callback); err == nil {
			t.Fatal("missing creator admitted")
		}
	}
}
