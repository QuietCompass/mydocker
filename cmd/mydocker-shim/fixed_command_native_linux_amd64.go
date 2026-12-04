//go:build mydocker_rootful && linux && amd64

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"

	"mydocker/internal/shim"
)

// init exposes only the explicit tagged disposable-VM PID1 caller. It exits on
// both outcomes, so an unresolved tracer thread never returns to a serving loop.
func init() {
	if len(os.Args) < 2 || os.Args[1] != "native-fixed-command-pid1" {
		return
	}
	runtime.LockOSThread()
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "native fixed command requires sealed input digest")
		os.Exit(1)
	}
	record, err := shim.RunNativeFixedCommandPID1(os.Args[2])
	encodeErr := json.NewEncoder(os.Stdout).Encode(record)
	if err != nil || encodeErr != nil {
		fmt.Fprintln(os.Stderr, "native fixed command:", err, encodeErr)
		os.Exit(1)
	}
	os.Exit(0)
}
