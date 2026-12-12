// Copyright (c) the go-aiquota authors.
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package main

import (
	"os"
	"time"
)

// watchParent returns when the parent process has changed: on Linux and macOS
// a child whose parent dies is reparented (to init or a subreaper), so
// os.Getppid differs from the value read at start.
func watchParent() {
	ppid := os.Getppid()
	for os.Getppid() == ppid {
		time.Sleep(parentPollInterval)
	}
}
