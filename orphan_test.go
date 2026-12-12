// Copyright (c) the go-aiquota authors.
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	hcplugin "github.com/hashicorp/go-plugin"

	"github.com/go-aiquota/proto/plugin"
)

// hostEnv turns this test binary into a helper HOST: it starts the real plugin
// the way go-aiquota/tray does, prints the plugin's pid, then sleeps until it
// is killed.
const hostEnv = "PLUGIN_CLAUDE_TEST_HOST"

func hostMain() {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "host:", err)
		os.Exit(2)
	}
	// go-plugin appends os.Environ() to the child's environment, so the host
	// marker must leave THIS process's environment or the plugin would become
	// a host itself and start another, without end.
	_ = os.Unsetenv(hostEnv)
	cmd := exec.Command(exe, "-test.run=^TestMain$")
	cmd.Env = append(os.Environ(), reexecEnv+"=1")
	client := hcplugin.NewClient(&hcplugin.ClientConfig{
		HandshakeConfig:  plugin.Handshake,
		Plugins:          plugin.Map(nil),
		Cmd:              cmd,
		AllowedProtocols: []hcplugin.Protocol{hcplugin.ProtocolGRPC},
		AutoMTLS:         true,
	})
	if _, err := client.Client(); err != nil {
		fmt.Fprintln(os.Stderr, "host:", err)
		os.Exit(2)
	}
	fmt.Printf("PLUGIN_PID %d\n", client.ReattachConfig().Pid)
	time.Sleep(time.Hour) // no Kill, no Close: the host is about to be SIGKILLed
}

// alive reports whether pid still exists (signal 0 probes without delivering).
func alive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

// TestPluginExitsWhenHostIsKilled is the regression test for the orphans:
// a host that dies without running Client.Kill (SIGKILL skips every defer)
// must not leave the plugin running. 175 such plugins were found on one
// machine, 1 to 17 days old, all reparented to PID 1.
func TestPluginExitsWhenHostIsKilled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGKILL of the host is Unix-only; the Windows watcher waits on the parent handle")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	host := exec.Command(exe, "-test.run=^TestMain$")
	host.Env = append(os.Environ(), hostEnv+"=1")
	host.Stderr = os.Stderr
	out, err := host.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := host.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = host.Process.Kill(); _ = host.Wait() }()

	line := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "PLUGIN_PID ") {
				line <- sc.Text()
				return
			}
		}
		line <- ""
	}()
	var pid int
	select {
	case l := <-line:
		pid, err = strconv.Atoi(strings.TrimPrefix(l, "PLUGIN_PID "))
		if err != nil {
			t.Fatalf("host did not report the plugin pid: %q", l)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("host did not start the plugin in time")
	}
	t.Cleanup(func() {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill() // never leave an orphan behind, whatever the verdict
		}
	})
	if !alive(pid) {
		t.Fatalf("plugin %d is not running before the host is killed", pid)
	}

	if err := host.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = host.Wait()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !alive(pid) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("plugin %d still running 5s after its host was SIGKILLed (orphaned)", pid)
}
