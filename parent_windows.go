// Copyright (c) the go-aiquota authors.
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

// errInvalidParameter is ERROR_INVALID_PARAMETER, which OpenProcess returns for
// a process id that no longer exists (package syscall does not name it).
const errInvalidParameter = syscall.Errno(87)

func filetime(ft syscall.Filetime) uint64 {
	return uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
}

// creationTime returns when the process behind h was created.
func creationTime(h syscall.Handle) (uint64, error) {
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0, err
	}
	return filetime(creation), nil
}

// newWatcher opens the parent with SYNCHRONIZE access (Windows does not
// reparent, so os.Getppid keeps naming a dead parent) and waits on the handle.
// The pid is the one the host passed (want), else os.Getppid, which is -1 when
// the process snapshot failed. Pids are reused, so the parent must have been
// created BEFORE this process: a younger process under that pid is not our host
// and means the host is gone. Any other failure to observe the parent keeps the
// plugin running (cannotWatch) rather than killing it spuriously; only "no such
// process" proves the parent is gone.
func newWatcher(want int) (wait func(), gone bool) {
	pid := want
	if pid <= 0 {
		pid = os.Getppid()
	}
	if pid <= 0 {
		return cannotWatch(fmt.Sprintf("parent pid unknown (%d)", pid)), false
	}
	h, err := syscall.OpenProcess(syscall.SYNCHRONIZE|syscall.PROCESS_QUERY_INFORMATION, false, uint32(pid))
	if err != nil {
		if errno, ok := err.(syscall.Errno); ok && errno == errInvalidParameter {
			return nil, true
		}
		return cannotWatch("OpenProcess: " + err.Error()), false
	}
	parent, perr := creationTime(h)
	self, serr := syscall.GetCurrentProcess()
	var own uint64
	if serr == nil {
		own, serr = creationTime(self)
	}
	if perr == nil && serr == nil && parent > own {
		_ = syscall.CloseHandle(h)
		return nil, true // the pid now belongs to a process younger than us
	}
	return func() {
		defer syscall.CloseHandle(h)
		_, _ = syscall.WaitForSingleObject(h, syscall.INFINITE)
	}, false
}
