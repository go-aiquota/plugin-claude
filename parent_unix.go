// Copyright (c) the go-aiquota authors.
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package main

import (
	"os"
	"time"
)

// parentPollInterval is how often the Unix watcher looks at os.Getppid. A
// dead host is noticed within one interval; the cost is one syscall.
const parentPollInterval = 500 * time.Millisecond

// getppid is os.Getppid, replaceable by a test.
var getppid = os.Getppid

// newWatcher reads the parent pid now. gone reports a parent that is already
// dead: the pid the host passed (want, when > 0) differs from the actual
// parent, or, with no pid passed, the parent is already init (pid 1; a host
// that is itself pid 1, as in a container, needs to pass AIQUOTA_HOST_PID=1).
// Otherwise wait returns when the parent changes: on Linux and macOS a child
// whose parent dies is reparented (to init or a subreaper).
func newWatcher(want int) (wait func(), gone bool) {
	ppid := getppid()
	if want > 0 && ppid != want {
		return nil, true
	}
	if want == 0 && ppid == 1 {
		return nil, true
	}
	return func() {
		for getppid() == ppid {
			time.Sleep(parentPollInterval)
		}
	}, false
}
