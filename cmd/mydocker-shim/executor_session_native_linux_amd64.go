//go:build mydocker_rootful && linux && amd64

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"

	"mydocker/internal/shim"
)

// init dispatches only the explicit tagged fresh-VM PID1 session test and exits
// the process. It never returns a potentially contaminated locked thread.
func init() {
	if len(os.Args) < 2 || os.Args[1] != "native-executor-session-pid1" {
		return
	}
	runtime.LockOSThread()
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "native executor session requires sealed input digest")
		os.Exit(1)
	}
	record, err := shim.RunNativeExecutorSessionPID1(os.Args[2])
	encodeErr := json.NewEncoder(os.Stdout).Encode(record)
	if err != nil || encodeErr != nil {
		fmt.Fprintln(os.Stderr, "native executor session:", err, encodeErr)
		os.Exit(1)
	}
	os.Exit(0)
}
