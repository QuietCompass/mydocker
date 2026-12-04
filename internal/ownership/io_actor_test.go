package ownership

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

// TestIOActorHistory binds the same pivoted mount, inherited runtime directory
// and all six chargeable sources. Changing profile cannot reinterpret old bytes.
func TestIOActorHistory(t *testing.T) {
	base := ioRuntimeIntentFixture(t, 1)
	base.SchemaVersion = 3
	base.Root = base.OverlayRoot
	digest := strings.Repeat("c", 64)
	base.Actor = &IOActorBinding{Incarnation: digest, BirthSHA256: digest, PinSHA256: digest, BundleSHA256: digest, SnapshotSHA256: digest, OverlaySHA256: digest, SourceCheckpointSHA256: digest, RootMetadataSHA256: digest, ProjectionSHA256: digest, RuntimeUUID: base.Sources[1].FilesystemUUID}
	for _, role := range []string{"executor", "spool"} {
		source := base.Sources[0]
		source.Role = role
		base.Sources = append(base.Sources, source)
	}
	sort.Slice(base.Sources, func(i, j int) bool { return base.Sources[i].Role < base.Sources[j].Role })
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var read IOIntent
	if err := json.Unmarshal(raw, &read); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*IOIntent){
		func(v *IOIntent) { v.SchemaVersion = 1 }, func(v *IOIntent) { v.Actor = nil }, func(v *IOIntent) { v.Root.UniqueMountID++ }, func(v *IOIntent) { v.Actor.RuntimeGeneration++ }, func(v *IOIntent) { v.Sources = v.Sources[1:] }, func(v *IOIntent) { v.Actor.BundleSHA256 = "" },
	} {
		v := read.Clone()
		change(&v)
		if v.Validate() == nil {
			t.Fatal("accepted incomplete actor original")
		}
	}
	large := read.Clone()
	large.Cgroup.Inode = 1 << 54
	first, err := large.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	large.Cgroup.Inode++
	second, err := large.EvidenceDigest()
	if err != nil || first == second {
		t.Fatal("v3 seal lost a bit of the original cgroup inode", err)
	}
	if err := read.Validate(); err != nil {
		t.Fatal("clone changed original", err)
	}
}
