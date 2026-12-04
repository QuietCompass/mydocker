//go:build linux

package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/ownership"
)

// discoverWorkspaceWithoutEffects checks that discovery never writes or syncs
// controlled storage, including every rejection and partially removed tree.
func discoverWorkspaceWithoutEffects(t *testing.T, fixture workspaceStoreFixture, request SourceDiscoveryRequest) (SourceDiscovery, error) {
	t.Helper()
	before := workspaceRemoveTree(t, fixture.root)
	original := fixture.store.syncFile
	fixture.store.syncFile = func(*os.File) error { t.Error("Discover attempted sync"); return errors.New("unexpected sync") }
	defer func() { fixture.store.syncFile = original }()
	observed, err := fixture.store.Discover(context.Background(), request)
	if !reflect.DeepEqual(before, workspaceRemoveTree(t, fixture.root)) {
		t.Fatal("read-only discovery changed names, identities, ownership, permissions or bytes")
	}
	return observed, err
}

// TestWorkspaceDiscoveryPreparationWindows distinguishes a fresh absence from
// durable fresh preparation without adopting markerless or unrecorded leaves.
func TestWorkspaceDiscoveryPreparationWindows(t *testing.T) {
	for _, stage := range []string{"absent", "owner-only", "unrecorded-data", "fresh-data", "prepared", "markerless", "dirty-partial"} {
		t.Run(stage, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			var source *ownership.WorkspaceSourceAuthority
			if stage == "markerless" {
				if err := os.Mkdir(fixture.parentPath(), 0700); err != nil {
					t.Fatal(err)
				}
			} else if stage == "prepared" {
				value := prepareWorkspaceTestSource(t, fixture)
				source = &value
			} else if stage != "absent" {
				target := "data"
				if stage == "owner-only" {
					target = "owner.json"
				} else if stage == "fresh-data" || stage == "dirty-partial" {
					target = "fresh.json"
				}
				fixture.store.syncFile = func(file *os.File) error {
					if file.Name() == target {
						return errors.New("prepare checkpoint")
					}
					return file.Sync()
				}
				if _, err := fixture.store.Prepare(context.Background(), fixture.request); err == nil {
					t.Fatal("checkpoint not reached")
				}
				if stage == "dirty-partial" {
					if err := os.WriteFile(filepath.Join(fixture.parentPath(), "data", "foreign"), []byte("preserve"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			observed, err := discoverWorkspaceWithoutEffects(t, fixture, SourceDiscoveryRequest{Request: fixture.request})
			if stage == "markerless" || stage == "dirty-partial" || stage == "unrecorded-data" {
				if err == nil {
					t.Fatal("unowned/dirty partial accepted")
				}
				return
			}
			want := SourceOwnedPartial
			if stage == "absent" {
				want = SourceAbsent
			}
			if stage == "prepared" {
				want = SourcePresent
			}
			if err != nil || observed.Presence != want || !reflect.DeepEqual(observed.Source, source) {
				t.Fatalf("observation=%+v err=%v", observed, err)
			}
		})
	}
}

// TestWorkspaceDiscoveryPublishedSourceRejectsMissingAndForeign refuses to
// reinterpret a lost Ready source, renamed inode, symlink or damaged metadata.
func TestWorkspaceDiscoveryPublishedSourceRejectsMissingAndForeign(t *testing.T) {
	for _, mutation := range []string{"parent-absent", "data-renamed", "data-symlink", "source-truncated", "source-mismatch"} {
		t.Run(mutation, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			source := prepareWorkspaceTestSource(t, fixture)
			data := filepath.Join(fixture.parentPath(), "data")
			switch mutation {
			case "parent-absent":
				if err := os.Rename(fixture.parentPath(), filepath.Join(fixture.root, "retained")); err != nil {
					t.Fatal(err)
				}
			case "data-renamed", "data-symlink":
				retained := filepath.Join(fixture.root, "retained")
				if err := os.Rename(data, retained); err != nil {
					t.Fatal(err)
				}
				var err error
				if mutation == "data-symlink" {
					err = os.Symlink(retained, data)
				} else {
					err = os.Mkdir(data, 0700)
				}
				if err != nil {
					t.Fatal(err)
				}
			case "source-truncated":
				if err := os.WriteFile(filepath.Join(fixture.parentPath(), "source.json"), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			case "source-mismatch":
				source.Data.Generation++
			}
			if _, err := discoverWorkspaceWithoutEffects(t, fixture, SourceDiscoveryRequest{Request: fixture.request, Expected: &source}); err == nil {
				t.Fatal("foreign/missing source accepted")
			}
		})
	}
}

// TestWorkspaceDiscoveryDeletionWindows reads every irreversible unlink
// checkpoint using the exact surviving journal and rejects other authorities.
func TestWorkspaceDiscoveryDeletionWindows(t *testing.T) {
	for _, stage := range []string{"journal", "data", "source", "fresh", "owner", "parent"} {
		t.Run(stage, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			source := prepareWorkspaceTestSource(t, fixture)
			authority := workspaceRemoveAuthority(t, fixture, &source)
			failed := false
			fixture.store.syncFile = func(file *os.File) error {
				_, parentErr := os.Lstat(fixture.parentPath())
				_, dataErr := os.Lstat(filepath.Join(fixture.parentPath(), "data"))
				_, sourceErr := os.Lstat(filepath.Join(fixture.parentPath(), "source.json"))
				_, ownerErr := os.Lstat(filepath.Join(fixture.parentPath(), "owner.json"))
				_, freshErr := os.Lstat(filepath.Join(fixture.parentPath(), "fresh.json"))
				match := stage == "journal" && file.Name() == deletionName(fixture.request) ||
					stage == "data" && errors.Is(dataErr, os.ErrNotExist) && sourceErr == nil ||
					stage == "source" && errors.Is(sourceErr, os.ErrNotExist) && ownerErr == nil ||
					stage == "fresh" && errors.Is(freshErr, os.ErrNotExist) && ownerErr == nil ||
					stage == "owner" && errors.Is(ownerErr, os.ErrNotExist) && parentErr == nil ||
					stage == "parent" && errors.Is(parentErr, os.ErrNotExist)
				if !failed && match {
					failed = true
					return errors.New("delete checkpoint")
				}
				return file.Sync()
			}
			requireWorkspaceRemoveFailure(t, fixture, &source, authority)
			if !failed {
				t.Fatal("checkpoint not reached")
			}
			if err := fixture.store.Close(); err != nil {
				t.Fatal(err)
			}
			fixture.store = openWorkspaceRemoveStore(t, fixture.root)
			request := SourceDiscoveryRequest{Request: fixture.request, Expected: &source, Cleanup: &authority}
			observed, err := discoverWorkspaceWithoutEffects(t, fixture, request)
			want := SourceCleanupPartial
			if stage == "journal" {
				want = SourcePresent
			}
			if stage == "parent" {
				want = SourceRemoved
			}
			if err != nil || observed.Presence != want {
				t.Fatalf("observation=%+v err=%v", observed, err)
			}
			if _, err := discoverWorkspaceWithoutEffects(t, fixture, SourceDiscoveryRequest{Request: fixture.request, Expected: &source}); err == nil {
				t.Fatal("journal accepted without deletion fence")
			}
			changed := authority
			changed.StateRevision++
			request.Cleanup = &changed
			if _, err := discoverWorkspaceWithoutEffects(t, fixture, request); err == nil {
				t.Fatal("wrong journal authority accepted")
			}
			requireWorkspaceRemoved(t, fixture, &source, authority)
		})
	}
}

// TestWorkspaceDiscoveryRemovedUnconfirmedSource preserves nil lifecycle
// source while accepting an exact journal with independently observed data.
func TestWorkspaceDiscoveryRemovedUnconfirmedSource(t *testing.T) {
	fixture := newWorkspaceRemoveFixture(t)
	prepareWorkspaceTestSource(t, fixture)
	authority := workspaceRemoveAuthority(t, fixture, nil)
	requireWorkspaceRemoved(t, fixture, nil, authority)
	observed, err := discoverWorkspaceWithoutEffects(t, fixture, SourceDiscoveryRequest{Request: fixture.request, Cleanup: &authority})
	if err != nil || observed.Presence != SourceRemoved || observed.Source != nil {
		t.Fatalf("observation=%+v err=%v", observed, err)
	}
	if err := fixture.store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.Discover(context.Background(), SourceDiscoveryRequest{Request: fixture.request, Cleanup: &authority}); err == nil {
		t.Fatal("closed store accepted")
	}
}
