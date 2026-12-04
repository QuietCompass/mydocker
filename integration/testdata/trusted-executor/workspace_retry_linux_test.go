//go:build linux

package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestWorkspaceRetryFixture checks two distinct authenticated roles across
// one temporary Workspace and two uppers. The old FD sees the unlinked inode;
// both later opens see the same replacement. Replays cannot overwrite it.
func TestWorkspaceRetryFixture(t *testing.T) {
	workspace, first, second := t.TempDir(), t.TempDir(), t.TempDir()
	writer := binding{"smoke-sandbox", "retry-write-attempt", strings.Repeat("1a", 24)}
	reader := binding{"smoke-sandbox", "retry-read-attempt", strings.Repeat("b2", 24)}
	a, err := observeWorkspaceRetry(workspace, first, writer)
	if err != nil || a.Role != "writer" || a.UpperMarker != "present" {
		t.Fatal(a, err)
	}
	b, err := observeWorkspaceRetry(workspace, second, reader)
	if err != nil || b.Role != "reader" || b.UpperMarker != "absent" || a.PayloadSHA256 != b.PayloadSHA256 || b.WriterIncarnation != writer.Incarnation {
		t.Fatal(b, err)
	}
	origin, _ := hex.DecodeString(writer.Incarnation)
	if a.Replaced == nil || a.Replaced.Device != a.Current.Device || a.Replaced.Inode == a.Current.Inode || a.Replaced.Links != 0 || a.Current.Links != 1 || !bytes.Equal(a.Replaced.Bytes, append([]byte("Workspace original\x00"), origin...)) {
		t.Fatal("old FD did not retain the original unlinked bytes", a)
	}
	if !bytes.Equal(a.Current.Bytes, append([]byte("Workspace retry\x00"), origin...)) || b.Replaced != nil || !reflect.DeepEqual(b.Current, a.Current) {
		t.Fatal("new Attempt did not read the writer's published file", a, b)
	}
	reused := reader
	reused.Incarnation = writer.Incarnation
	for _, v := range []struct {
		upper string
		owner binding
	}{{first, reader}, {second, writer}, {second, reused}, {second, binding{"smoke-sandbox", "another-attempt", reader.Incarnation}}} {
		if _, err := observeWorkspaceRetry(workspace, v.upper, v.owner); err == nil {
			t.Fatal("accepted incorrect source or Attempt", v)
		}
	}
	if err := os.WriteFile(filepath.Join(workspace, "retry-payload.bin"), []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := observeWorkspaceRetry(workspace, second, reader); err == nil {
		t.Fatal("accepted changed payload")
	}
}
