//go:build mydocker_rootful && linux && amd64

package main

import (
	"fmt"
	"mydocker/internal/slim"
	"os"
	"runtime"
)

// init dispatches only the explicitly tagged quota PID1 component. The helper
// must exit this process after any result; no tainted thread can reenter serving.
func init() {
	if len(os.Args) < 2 || os.Args[1] != "native-quota-executor-pid1" {
		return
	}
	runtime.LockOSThread()
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "quota executor requires sealed input digest")
		os.Exit(1)
	}
	if err := slim.RunNativeQuotaExecutorPID1(os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "quota executor:", err)
		os.Exit(1)
	}
	os.Exit(0)
}
