package main

import (
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
)

// runStorageNodeInitialization accepts only an explicit canonical administrator
// configuration path and its complete digest. It has no default/automatic mode,
// and invokes the real fresh-only initializer at most once.
func runStorageNodeInitialization(ctx context.Context, args []string, initialize func(context.Context, string, string) error) error {
	if ctx == nil || ctx.Err() != nil || initialize == nil || len(args) != 2 {
		return errors.New("initialize-storage-node requires a live context, config path and SHA256")
	}
	path, digest := args[0], args[1]
	decoded, err := hex.DecodeString(digest)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, '\x00') || err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != digest || digest == strings.Repeat("0", 64) {
		return errors.New("initialize-storage-node requires canonical config path and nonzero lowercase SHA256")
	}
	return initialize(ctx, path, digest)
}
