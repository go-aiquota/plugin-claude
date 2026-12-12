// Copyright (c) the go-aiquota authors.
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

import (
	"os"
	"syscall"
	"time"
)

// errInvalidParameter is ERROR_INVALID_PARAMETER, which OpenProcess returns for
// a process id that no longer exists (package syscall does not name it).
const errInvalidParameter = syscall.Errno(87)

// watchParent returns when the parent process has exited. Windows does not
// reparent: os.Getppid keeps returning the dead parent's id, so the watcher
// opens a handle on the parent with SYNCHRONIZE access and waits on it. If the
// handle cannot be opened (the parent is already gone, or the id was reused
// and is protected) it returns only when the parent is already gone; any other
// failure keeps the plugin running rather than killing it spuriously.
func watchParent() {
	ppid := uint32(os.Getppid())
	h, err := syscall.OpenProcess(syscall.SYNCHRONIZE, false, ppid)
	if err != nil {
		if errno, ok := err.(syscall.Errno); ok && errno == errInvalidParameter {
			return // no process with that id: the parent is already dead
		}
		for {
			time.Sleep(time.Hour)
		}
	}
	defer syscall.CloseHandle(h)
	_, _ = syscall.WaitForSingleObject(h, syscall.INFINITE)
}
