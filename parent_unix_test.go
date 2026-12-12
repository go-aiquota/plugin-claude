// Copyright (c) the go-aiquota authors.
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package main

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestNewWatcherBaseline(t *testing.T) {
	for _, c := range []struct {
		name       string
		ppid, want int
		gone       bool
	}{
		{"host pid matches", 4242, 4242, false},
		{"host died before the baseline: reparented", 1, 4242, true},
		{"host pid differs from a live parent", 777, 4242, true},
		{"no host pid, live parent", 4242, 0, false},
		{"no host pid, already init", 1, 0, true},
		{"host is pid 1 and says so", 1, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			old := getppid
			defer func() { getppid = old }()
			getppid = func() int { return c.ppid }
			wait, gone := newWatcher(c.want)
			if gone != c.gone {
				t.Fatalf("gone = %v, want %v", gone, c.gone)
			}
			if (wait == nil) != c.gone {
				t.Fatalf("wait nil = %v with gone = %v", wait == nil, gone)
			}
		})
	}
}

func TestWatcherReturnsWhenParentChanges(t *testing.T) {
	var cur atomic.Int64
	cur.Store(4242)
	old := getppid
	defer func() { getppid = old }()
	getppid = func() int { return int(cur.Load()) }
	wait, gone := newWatcher(0)
	if gone {
		t.Fatal("live parent reported gone")
	}
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
		t.Fatal("wait returned while the parent was unchanged")
	case <-time.After(2 * parentPollInterval):
	}
	cur.Store(1)
	select {
	case <-done:
	case <-time.After(4 * parentPollInterval):
		t.Fatal("wait did not return after the parent changed")
	}
}

func TestHostPID(t *testing.T) {
	for in, want := range map[string]int{"": 0, "abc": 0, "-5": 0, "0": 0, "123": 123} {
		t.Setenv(hostPIDEnv, in)
		if got := hostPID(); got != want {
			t.Errorf("hostPID(%q) = %d, want %d", in, got, want)
		}
	}
}
