//go:build linux && amd64

package main

import (
	"context"
	"os/exec"
	"time"
)

// loaderTrace executes only the pinned parser's interpreter in trace mode with
// no ambient environment, recording the libraries the native compile would use.
func loaderTrace(path string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, path)
	command.Env = []string{"LANG=C", "LC_ALL=C", "LD_TRACE_LOADED_OBJECTS=1"}
	return command.Output()
}
