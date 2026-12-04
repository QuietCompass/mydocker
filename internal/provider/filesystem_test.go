package provider

import "testing"

// TestFilesystemUsageEvidenceBounds rejects accounting units and OverlayFS
// shapes that the concrete snapshot/mount implementations cannot produce.
func TestFilesystemUsageEvidenceBounds(t *testing.T) {
	validUsage := FilesystemUsage{
		Method:         FilesystemUsageMethodUniqueInodeLstatV1,
		Scope:          FilesystemUsageScopeOverlayWritableUpper,
		AllocatedBytes: 512,
		Inodes:         1,
	}
	if err := validUsage.Validate(); err != nil {
		t.Fatalf("valid usage error = %v", err)
	}
	invalidUsage := validUsage
	invalidUsage.AllocatedBytes = 513
	if err := invalidUsage.Validate(); err == nil {
		t.Fatal("usage accepted a non-stat-block allocated byte count")
	}

	validProfile := FilesystemMountProfile{
		Filesystem:       FilesystemUsageOverlay,
		ReadbackVerified: true,
		LowerdirCount:    FilesystemUsageMaximumLowerdirs,
		OptionNames:      []string{"lowerdir", "upperdir", "workdir"},
	}
	if err := validProfile.Validate(); err != nil {
		t.Fatalf("valid maximum-lowerdir profile error = %v", err)
	}
	invalidProfile := validProfile
	invalidProfile.LowerdirCount++
	if err := invalidProfile.Validate(); err == nil {
		t.Fatal("profile accepted more lowerdirs than OverlaySpec")
	}
}
