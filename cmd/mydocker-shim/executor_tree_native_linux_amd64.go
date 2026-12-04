//go:build mydocker_rootful && linux && amd64

package main

import (
	"encoding/json"
	"fmt"
	"mydocker/internal/shim"
	"os"
	"runtime"
)

// init consumes the distinct tagged tree PID1 role and always exits; no native
// dispatcher or namespace operation is linked into ordinary shim serving.
func init() {
	if len(os.Args) < 2 || os.Args[1] != "native-executor-tree-pid1" {
		return
	}
	runtime.LockOSThread()
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "tree PID1 requires original sealed input")
		os.Exit(1)
	}
	record, err := shim.RunNativeExecutorTreePID1(os.Args[2])
	encodeErr := json.NewEncoder(os.Stdout).Encode(record)
	if err != nil || encodeErr != nil {
		fmt.Fprintln(os.Stderr, "native tree:", err, encodeErr)
		os.Exit(1)
	}
	os.Exit(0)
}
