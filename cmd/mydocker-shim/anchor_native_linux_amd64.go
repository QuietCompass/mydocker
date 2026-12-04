//go:build mydocker_rootful && linux && amd64

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"

	"mydocker/internal/shim"
)

// init adds a test-build-only PID1 caller. Ordinary builds contain neither this
// selector nor its helper. Production bootstrap and serving dispatch stay intact.
func init() {
	if len(os.Args) < 2 || os.Args[1] != "native-anchor-pid1" {
		return
	}
	runtime.LockOSThread()
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "native anchor requires sealed input digest")
		os.Exit(1)
	}
	record, err := shim.RunNativeAnchorPID1(os.Args[2])
	encodeErr := json.NewEncoder(os.Stdout).Encode(record)
	if err != nil || encodeErr != nil {
		fmt.Fprintln(os.Stderr, "native anchor:", err, encodeErr)
		os.Exit(1)
	}
	os.Exit(0)
}
