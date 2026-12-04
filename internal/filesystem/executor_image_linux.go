//go:build linux

package filesystem

import (
	"context"

	providerapi "mydocker/internal/provider"
)

// ResolveExecutorImage rechecks the actual immutable Image/config, closes its
// reader, then returns canonical bundle defaults and the exact approved launch.
// It creates no Snapshot, mount, Bundle or process and never adds image defaults
// to an already approved Process without rejecting the changed binding.
func (provider *Provider) ResolveExecutorImage(ctx context.Context, request providerapi.ExecutorImageRequest) (providerapi.ExecutorImageResolution, error) {
	return (&ImageResolver{images: provider.images, blobs: provider.blobs}).ResolveExecutorImage(ctx, request)
}
