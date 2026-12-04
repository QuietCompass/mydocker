//go:build linux && amd64

// Command executor-apparmor is a standalone acceptance fixture. It is not a
// runtime entry point and never runs a native action without an explicit VM gate.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
)

// main invokes exactly one fixture command and exits on every return path. A
// native command may retain a private mount namespace and locked OS thread;
// neither success nor failure may resume a dispatcher or return it to a pool.
func main() {
	if err := entry(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// entry validates command syntax before dispatching any preparation or VM action.
func entry(args []string) error {
	if len(args) == 0 {
		return errors.New("use prepare or native; no default privileged action")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	out := flags.String("out", "", "new evidence directory")
	plan := flags.String("plan", "", "prepared plan.json")
	uuid := flags.String("vm-uuid", "", "original expected QEMU Q35 UUID")
	scope := flags.String("scope", "", "64 lowercase hex owner tag")
	uid := flags.Uint("uid", 0, "explicit non-root UID")
	gid := flags.Uint("gid", 0, "explicit non-root GID")
	parser := flags.String("parser", "", "pinned offline parser executable")
	probe := flags.String("probe", "", "compiled static probe executable")
	enable := flags.Bool("enable-native", false, "authorize this fresh VM only")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	switch args[0] {
	case "prepare":
		if *enable || *plan != "" || *uid > uint(^uint32(0)) || *gid > uint(^uint32(0)) {
			return errors.New("invalid prepare arguments")
		}
		return prepare(*out, *uuid, *scope, uint32(*uid), uint32(*gid), *parser, *probe)
	case "native":
		if !*enable || *out == "" || *plan == "" || *uuid == "" || *scope != "" || *uid != 0 || *gid != 0 || *parser != "" || *probe != "" {
			return errors.New("native requires only --enable-native --plan --out --vm-uuid")
		}
		return runNative(*plan, *out, *uuid)
	default:
		return errors.New("unknown fixture command")
	}
}
