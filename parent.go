// Copyright (c) the go-aiquota authors.
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"os"
	"time"
)

// parentPollInterval is how often the Unix watcher looks at os.Getppid. A
// dead host is noticed within one interval; the cost is one syscall.
const parentPollInterval = 500 * time.Millisecond

// exitWhenParentDies makes the process exit (status 0) once the process that
// launched it is gone, however it went: SIGKILL, a crash, a signal that skips
// its defers.
//
// go-plugin's Serve never does this on its own: it returns only when the
// controller service's Shutdown is called (doneCh) or, in test mode, when a
// context is cancelled, and it merely ignores os.Interrupt. So a host that
// dies without running Client.Kill leaves the plugin running forever,
// reparented to init.
//
// Start it before Serve. The mechanism is per platform (watchParent).
func exitWhenParentDies() {
	go func() {
		watchParent()
		os.Exit(0)
	}()
}
