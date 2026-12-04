//go:build linux && amd64

package main

import "syscall"

// unixSysProcAttr requests the initial trusted-image trace stop; all later role
// changes are held by TRACEEXEC on the same locked supervisor OS thread.
var unixSysProcAttr = syscall.SysProcAttr{Ptrace: true, Pdeathsig: syscall.SIGKILL}
