//go:build linux

package main

import (
	"golang.org/x/sys/unix"
	"testing"
)

// TestReferenceListenerScope checks the configuration decision before an FD
// is opened, including direct fixtures receiving a runtime-only address.
func TestReferenceListenerScope(t *testing.T) {
	for _, runtimeABI := range []bool{false, true} {
		for _, addr := range []string{"", "127.0.0.1:0", "0.0.0.0:8765", ":8765", "localhost:8765", "[::]:8765", "0.0.0.0:0"} {
			want := ""
			switch addr {
			case "", "127.0.0.1:0":
				want = "127.0.0.1:0"
			case "0.0.0.0:8765":
				if runtimeABI {
					want = addr
				}
			}
			got, err := fixtureListenAddress(addr, runtimeABI)
			if got != want || (err == nil) != (want != "") {
				t.Fatalf("address %q runtime=%t: got %q, %v", addr, runtimeABI, got, err)
			}
		}
	}
}

// TestRuntimeReferenceConfigurationMetadata keeps the new readonly catalog
// contract strict without creating root-owned files on an ordinary test host.
func TestRuntimeReferenceConfigurationMetadata(t *testing.T) {
	good := unix.Stat_t{Mode: unix.S_IFREG | 0444, Size: 64}
	if err := validateRuntimeConfigurationStat(good); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"write", "owner", "group", "private-legacy", "directory", "empty", "oversize"} {
		bad := good
		switch kind {
		case "write":
			bad.Mode |= 0200
		case "owner":
			bad.Uid = 65532
		case "group":
			bad.Gid = 65532
		case "private-legacy":
			bad.Mode = unix.S_IFREG | 0600
		case "directory":
			bad.Mode = unix.S_IFDIR | 0444
		case "empty":
			bad.Size = 0
		case "oversize":
			bad.Size = maxRequestBytes + 1
		}
		if validateRuntimeConfigurationStat(bad) == nil {
			t.Fatal("config drift accepted", kind)
		}
	}
	if _, err := readRuntimeConfiguration("/tmp/config"); err == nil {
		t.Fatal("alternate secret source accepted")
	}
	if err := validateRuntimeSpool("/tmp/spool"); err == nil {
		t.Fatal("unaccounted spool path accepted")
	}
}

// TestRuntimeReferenceSpoolLocation covers the managed image contract without
// depending on a leased runtime directory or creating an application tree.
func TestRuntimeReferenceSpoolLocation(t *testing.T) {
	const parent = "/run/mydocker-executor/spool"
	got, err := runtimeSpoolParentFor(parent + "/application")
	if err != nil || got != parent {
		t.Fatalf("approved runtime spool parent = %q, %v", got, err)
	}
	for _, path := range []string{parent, parent + "/commands", parent + "/application/command", parent + "/./application", "/tmp/application"} {
		if selected, err := runtimeSpoolParentFor(path); err == nil || selected != "" {
			t.Fatalf("selected parent %q for %q", selected, path)
		}
	}
}
