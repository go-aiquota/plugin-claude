// Copyright (c) the go-aiquota authors.
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"fmt"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
)

// hostPIDEnv names the optional variable in which a host passes its own pid.
// With it the plugin can tell that the host died even before the plugin read
// its parent pid (a host killed between fork and exec leaves the plugin already
// reparented, so a baseline read afterwards would be the reaper's pid).
// Without it, the plugin falls back to the parent pid read at start.
const hostPIDEnv = "AIQUOTA_HOST_PID"

// served holds the gRPC server go-plugin runs, so the exit path can Stop it:
// that closes the listener, and go-plugin's listener wrapper (rmListener,
// server.go) removes the Unix socket file it created in the temp directory.
// os.Exit alone would skip that and leak one socket per host crash. go-plugin
// exposes no path for the socket, so closing the server is the only way.
var served atomic.Pointer[grpc.Server]

// newGRPCServer is hcplugin.ServeConfig.GRPCServer: the default server, kept.
func newGRPCServer(opts []grpc.ServerOption) *grpc.Server {
	s := grpc.NewServer(opts...)
	served.Store(s)
	return s
}

// hostPID returns the pid the host passed, or 0 when there is none or it does
// not parse as a positive integer.
func hostPID() int {
	n, err := strconv.Atoi(os.Getenv(hostPIDEnv))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// exitWhenParentDies makes the process exit (status 0) once the process that
// launched it is gone, however it went: SIGKILL, a crash, a signal that skips
// its defers.
//
// go-plugin's Serve never does this on its own: it returns only when the
// controller service's Shutdown is called (doneCh) or, in test mode, when a
// context is cancelled, and it merely ignores os.Interrupt. So a host that dies
// without running Client.Kill leaves the plugin running forever, reparented to
// init.
//
// The baseline is read HERE, synchronously, before Serve: if the parent is
// already gone the process exits at once; otherwise a goroutine waits for it
// (watcher, per platform). Call it before Serve.
func exitWhenParentDies() {
	wait, gone := newWatcher(hostPID())
	if gone {
		exitNow()
	}
	go func() {
		wait()
		exitNow()
	}()
}

// exitNow stops the gRPC server if there is one (removing the socket file) and
// exits.
func exitNow() {
	if s := served.Load(); s != nil {
		s.Stop()
		time.Sleep(100 * time.Millisecond) // let Serve's listener cleanup run
	}
	os.Exit(0)
}

// cannotWatch is the watcher for a parent that cannot be observed: it never
// returns, so the plugin keeps serving instead of exiting spuriously.
func cannotWatch(why string) func() {
	fmt.Fprintln(os.Stderr, "plugin-claude: cannot watch the host process, an orphan will not exit by itself:", why)
	return func() { select {} }
}
