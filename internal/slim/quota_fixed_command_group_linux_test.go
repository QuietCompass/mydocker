//go:build linux && amd64

package slim

import (
	"fmt"
	"mydocker/internal/isolation"
	"strings"
	"testing"
)

// TestQuotaFixedPIDMappingRejectsAmbiguity refuses missing/duplicate mappings,
// nested or foreign host PIDs without treating numeric IDs as signal authority.
func TestQuotaFixedPIDMappingRejectsAmbiguity(t *testing.T) {
	for _, raw := range []string{"", "NSpid:\t42\n", "NSpid:\t41 1\n", "NSpid:\t42 1 1\n", "NSpid:\t42 01\n", "NSpid:\t42 0\n", "NSpid:\t42 1\nNSpid:\t42 1\n"} {
		if _, err := quotaFixedPIDMapping([]byte(raw), 42); err == nil {
			t.Fatal("ambiguous mapping accepted", raw)
		}
	}
	if local, err := quotaFixedPIDMapping([]byte("Name:\tfixed\nNSpid:\t42 1\n"), 42); err != nil || local != 1 {
		t.Fatal(local, err)
	}
}

// TestQuotaFixedProcessStatBindsParentAndLifetime preserves tricky comm bytes
// while rejecting changed starts, terminal processes and incomplete observations.
func TestQuotaFixedProcessStatBindsParentAndLifetime(t *testing.T) {
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[1] = "42"
	fields[19] = "123"
	raw := fmt.Sprintf("43 (fixed ) name) %s\n", strings.Join(fields, " "))
	if parent, err := quotaFixedProcessStat([]byte(raw), 43, 123); err != nil || parent != 42 {
		t.Fatal(parent, err)
	}
	for _, bad := range []string{strings.Replace(raw, "43 (", "44 (", 1), strings.Replace(raw, " 123\n", " 124\n", 1), strings.Replace(raw, ") S ", ") Z ", 1), "43 (name) S 42"} {
		if _, err := quotaFixedProcessStat([]byte(bad), 43, 123); err == nil {
			t.Fatal("changed process accepted", bad)
		}
	}
}

// TestQuotaFixedExpectedGraphRejectsForeignOriginals requires unique PID1/E/A/C
// identities and complete original child adoption; an empty inventory proves none.
func TestQuotaFixedExpectedGraphRejectsForeignOriginals(t *testing.T) {
	for _, fault := range []string{"success", "unknown", "unbound", "undone", "duplicate", "zero-start"} {
		t.Run(fault, func(t *testing.T) {
			child := &quotaFixedCommandProcess{anchor: &fixedProcessTestAnchor{identity: isolation.CommandAnchorIdentity{PID: 42, Start: 142}}}
			facts := fixedSessionFacts("written")
			switch fault {
			case "unknown":
				facts.Unknown = true
			case "unbound":
				facts.Commands[0].Child.Bound = false
			case "undone":
				facts.Commands[0].Guard.Detached = false
			case "duplicate":
				facts.Commands[0].Child.PID = facts.Commands[0].Guard.PID
			case "zero-start":
				facts.Commands[0].Child.StartTicks = 0
			}
			members, err := quotaFixedExpectedMembers(child, &facts)
			if fault == "success" {
				if err != nil || len(members) != 4 || members[1].Start != 142 || members[2].Parent != 1 || members[4].Parent != 3 {
					t.Fatal(members, err)
				}
			} else if err == nil {
				t.Fatal("incomplete graph accepted")
			}
		})
	}
}
