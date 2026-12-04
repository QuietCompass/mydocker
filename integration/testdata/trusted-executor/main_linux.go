//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mydocker/pkg/executorabi"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// main runs only an explicitly configured trusted fixture and reports startup or shutdown failure to its caller.
func main() {
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "-fixture-stream-burst":
			os.Exit(fixtureStreamBurst(true, os.Stdin, os.Stdout, os.Stderr))
		case "-fixture-interactive-background":
			os.Exit(runInteractiveBackground())
		case "-fixture-interactive-pty":
			runPTYFixtureChild()
		}
	}
	path := flag.String("config", "", "absolute path to private trusted fixture configuration")
	runtimeABI := flag.Bool("runtime-abi", false, "use original inherited Executor runtime ABI")
	workspaceIO := flag.Bool("fixture-workspace-io", false, "verify a bounded file in the dedicated Workspace fixture")
	workspaceRetry := flag.Bool("fixture-workspace-retry", false, "verify the two fixed sequential Workspace roles")
	interactive := flag.Bool("fixture-interactive-session", false, "check both original command outcomes on fixed interactive shutdown")
	memorySample := flag.Bool("fixture-memory-sample", false, "process one fixed 160 MiB buffer after the approved readiness handshake")
	flag.Parse()
	if err := runFixtureWithRuntime(*path, *runtimeABI, runtimeFixtureOptions{workspaceIO: *workspaceIO, interactive: *interactive, workspaceRetry: *workspaceRetry, memorySample: *memorySample}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// runFixture binds loopback only and drains its known direct child on shutdown without claiming process-tree isolation.
func runFixture(path string) error {
	return runFixtureWithRuntime(path, false, runtimeFixtureOptions{})
}

// fixtureListenAddress selects the private bridge port only for an explicit
// image configuration used with the runtime ABI. Historical configurations
// and direct child fixtures use an ephemeral loopback listener.
func fixtureListenAddress(configured string, runtimeABI bool) (string, error) {
	if configured == "" || configured == "127.0.0.1:0" {
		return "127.0.0.1:0", nil
	}
	if runtimeABI && configured == "0.0.0.0:8765" {
		return configured, nil
	}
	return "", errors.New("unsupported fixture listen address for this launch mode")
}

type runtimeFixtureOptions struct {
	workspaceIO, interactive, workspaceRetry, memorySample bool
}

// runFixtureWithRuntime keeps HTTP/auth/spool in this external application. Its
// opt-in approved launch uses the inherited ABI; legacy direct-child fixtures
// remain separate and never acquire runtime isolation claims.
func runFixtureWithRuntime(path string, runtimeABI bool, fixture runtimeFixtureOptions) error {
	workspaceIO, interactive, workspaceRetry := fixture.workspaceIO, fixture.interactive, fixture.workspaceRetry
	if fixture.memorySample && (!runtimeABI || workspaceIO || interactive || workspaceRetry) {
		return errors.New("memory fixture requires a dedicated runtime launch")
	}
	if workspaceRetry && (!runtimeABI || workspaceIO || interactive) {
		return errors.New("Workspace retry fixture requires its own runtime launch")
	}
	if interactive && (!runtimeABI || workspaceIO) {
		return errors.New("interactive fixture requires its own runtime launch")
	}
	if workspaceIO && !runtimeABI {
		return errors.New("Workspace fixture requires the approved runtime launch")
	}
	if !cleanAbsolute(path) {
		return fmt.Errorf("-config must be a clean absolute path")
	}
	var data []byte
	var err error
	if runtimeABI {
		data, err = readRuntimeConfiguration(path)
		if err != nil {
			return err
		}
	} else {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maxRequestBytes {
			return fmt.Errorf("config must be a bounded private regular file")
		}
		data, err = os.ReadFile(path)
		if err != nil {
			return err
		}
	}
	var c config
	if err := decodeStrict(data, &c); err != nil {
		return err
	}
	address, err := fixtureListenAddress(c.ListenAddress, runtimeABI)
	if err != nil {
		return err
	}
	if c.MaxCommandDeadlineMS != 0 && !runtimeABI {
		return errors.New("command deadline policy requires the original runtime parent")
	}
	var parent runtimeParent
	if runtimeABI {
		parent, err = connectRuntimeConfiguration(&c)
		if err != nil {
			return err
		}
		if err := validateRuntimeSpool(c.SpoolRoot); err != nil {
			return err
		}
	}
	e, err := newExecutor(c)
	if err != nil {
		return err
	}
	if runtimeABI {
		e.parent = parent
		e.runtimeConfigSHA256 = executorabi.Digest(data)
	}
	if workspaceIO {
		if err := verifyWorkspaceIOFile("/workspace", e.owner.Incarnation); err != nil {
			return err
		}
	}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(e.serveHTTP), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	serveDone := make(chan error, 1)
	if !runtimeABI {
		go func() { serveDone <- server.Serve(listener) }()
	}
	ready := struct {
		Address string  `json:"address"`
		Owner   binding `json:"owner"`
	}{listener.Addr().String(), e.owner}
	var readyErr error
	if workspaceRetry {
		proof, err := observeWorkspaceRetry("/workspace", "/home/retry", e.owner)
		if err != nil {
			return err
		}
		readyErr = e.runtimeReady(struct {
			Address string             `json:"address"`
			Owner   binding            `json:"owner"`
			Proof   workspaceRetryFact `json:"workspace_retry"`
		}{ready.Address, ready.Owner, proof})
	} else if runtimeABI {
		readyErr = e.runtimeReady(ready)
	} else {
		readyErr = json.NewEncoder(os.Stdout).Encode(ready)
	}
	if err := readyErr; err != nil {
		if runtimeABI {
			return errors.Join(err, listener.Close(), e.close(context.Background()))
		}
		return errors.Join(err, server.Close(), e.close(context.Background()))
	}
	if fixture.memorySample {
		// A single fixed scratch buffer is larger than the preflight-verified
		// 128 MiB Attempt. Returning a digest makes unexpected completion observable.
		sample := bytes.Repeat([]byte{0x5a}, 160<<20)
		return fmt.Errorf("fixed memory sample completed: %x", sha256.Sum256(sample))
	}
	// Root must validate the actual config/budget echo before any HTTP handler
	// can submit a command, including a client that guessed the bound port.
	if runtimeABI {
		go func() { serveDone <- server.Serve(listener) }()
	}
	select {
	case <-ctx.Done():
	case err := <-serveDone:
		if err != http.ErrServerClosed {
			_ = e.close(context.Background())
			return err
		}
	}
	shutdown, done := context.WithTimeout(context.Background(), 15*time.Second)
	defer done()
	serverErr := server.Shutdown(shutdown)
	childErr := e.close(shutdown)
	if serverErr != nil {
		return serverErr
	}
	if childErr == nil && interactive {
		return e.checkInteractiveShutdown()
	}
	return childErr
}

// fixtureStreamBurst writes the fixed 1 MiB per stream used by ordinary and
// OCI fixture commands. The gated command waits for one input byte before the
// burst. It ignores TERM before announcing readiness so the fixed command exercises
// the original tree escalation; the writer still stops normally on unexpected stdin EOF.
func fixtureStreamBurst(gated bool, in io.Reader, out, stderr io.Writer) int {
	if gated {
		signal.Ignore(syscall.SIGTERM)
		if _, err := io.WriteString(out, "ready\n"); err != nil {
			return 108
		}
		var release [1]byte
		if _, err := io.ReadFull(in, release[:]); err != nil || release[0] != 1 {
			return 109
		}
	}
	block := bytes.Repeat([]byte{0, 255, 'a', '\n'}, 1024)
	for i := 0; i < 256; i++ {
		if n, err := out.Write(block); err != nil || n != len(block) {
			return 102
		}
		if n, err := stderr.Write(block); err != nil || n != len(block) {
			return 103
		}
	}
	if gated {
		_, _ = io.Copy(io.Discard, in)
		return 110
	}
	return 0
}
