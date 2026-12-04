package main

import (
	"context"
	"errors"

	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// requireImageStartupConfiguration prevents omitted image configuration from
// hiding retained Images or unfinished image operations before any constructor,
// state activation or recovery effect. Historical terminal operations alone do
// not require artifacts that a completed RemoveImage may legitimately have removed.
func requireImageStartupConfiguration(ctx context.Context, store state.Store, configured bool) error {
	if store == nil {
		return errors.New("image startup requires the authoritative state store")
	}
	return store.View(ctx, func(reader state.Reader) error {
		images, err := reader.ListImages()
		if err != nil {
			return err
		}
		operations, err := reader.ListOperations()
		if err != nil {
			return err
		}
		required := len(images) != 0
		for _, record := range operations {
			if record.Operation.State.Active() && (record.HostProfile == state.HostProfileStorageM4A || record.Operation.Target.Kind == operation.TargetImage) {
				required = true
			}
		}
		if required && !configured {
			return errors.New("retained Image state or active image operation requires the original image-root configuration")
		}
		return nil
	})
}
