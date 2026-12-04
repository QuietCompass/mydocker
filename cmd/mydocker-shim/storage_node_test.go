package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestStorageNodeInitializationExplicitRole proves malformed operator input is
// rejected before any initializer call; the real role never guesses defaults.
func TestStorageNodeInitializationExplicitRole(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, args := range [][]string{nil, {"/operator.json"}, {"/operator.json", digest, "retry"}, {"relative", digest}, {"/a/../operator.json", digest}, {"/operator.json", strings.ToUpper(digest)}, {"/operator.json", strings.Repeat("0", 64)}} {
		calls := 0
		if err := runStorageNodeInitialization(context.Background(), args, func(context.Context, string, string) error { calls++; return nil }); err == nil || calls != 0 {
			t.Fatal("invalid input reached initializer", args, err, calls)
		}
	}
}

// TestStorageNodeInitializationPreservesFirstFailure verifies exact arguments,
// cancellation and error propagation without retrying a partial initialization.
func TestStorageNodeInitializationPreservesFirstFailure(t *testing.T) {
	digest := strings.Repeat("a", 64)
	fault := errors.New("initial journal sync unknown")
	calls := 0
	initialize := func(_ context.Context, path, actual string) error {
		calls++
		if path != "/operator.json" || actual != digest {
			t.Fatal("operator arguments changed")
		}
		return fault
	}
	if err := runStorageNodeInitialization(context.Background(), []string{"/operator.json", digest}, initialize); !errors.Is(err, fault) || calls != 1 {
		t.Fatal(err, calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runStorageNodeInitialization(ctx, []string{"/operator.json", digest}, initialize); err == nil || calls != 1 {
		t.Fatal("cancelled initialization ran", err, calls)
	}
}
