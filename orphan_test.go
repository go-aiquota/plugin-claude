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
	cmd.Env = append(os.Environ(), reexecEnv+"=1", hostPIDEnv+"="+strconv.Itoa(os.Getpid()))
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

// psField reads one column of `ps` for pid ("" when the process is unknown).
func psField(pid int, field string) string {
	out, err := exec.Command("ps", "-o", field+"=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// alive reports whether pid is a running process: signal 0 probes without
// delivering, and a zombie (state Z, exited but not yet reaped) is dead.
func alive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil || p.Signal(syscall.Signal(0)) != nil {
		return false
	}
	return !strings.HasPrefix(psField(pid, "stat"), "Z")
}

// killIfOurs kills pid only while it is still the plugin this test started:
// alive, a test binary, and parented by init or by this test (an orphan, or a
// plugin whose host is us). A pid reused by anything else is left alone.
func killIfOurs(pid int) {
	if !alive(pid) || !strings.Contains(psField(pid, "command"), ".test") {
		return
	}
	if pp := psField(pid, "ppid"); pp != "1" && pp != strconv.Itoa(os.Getpid()) {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

// TestPluginExitsWhenHostPidDiffers covers a host that died before the plugin
// read its parent pid: the pid the host passed no longer matches the parent, so
// the plugin must exit at once instead of taking the reaper's pid as baseline.
func TestPluginExitsWhenHostPidDiffers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix parent semantics")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestMain$")
	// Without go-plugin's magic cookie the plugin would refuse to start and
	// exit by itself, proving nothing.
	cmd.Env = append(os.Environ(), reexecEnv+"=1", hostPIDEnv+"="+strconv.Itoa(os.Getpid()+1),
		plugin.Handshake.MagicCookieKey+"="+plugin.Handshake.MagicCookieValue)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("plugin kept running although the host pid it was given is not its parent")
	}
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
	// A private, short TMPDIR (a Unix socket path is limited to ~104 bytes):
	// go-plugin creates its socket there, and it must be gone after the exit.
	sockDir, err := os.MkdirTemp("", "pc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	host.Env = append(os.Environ(), hostEnv+"=1", "TMPDIR="+sockDir)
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
	t.Cleanup(func() { killIfOurs(pid) }) // never leave an orphan behind, whatever the verdict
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
			// the plugin stopped its server on the way out: its socket is gone
			for time.Now().Before(deadline) {
				if left, _ := os.ReadDir(sockDir); len(left) == 0 {
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Fatalf("plugin %d exited but left its socket in %s", pid, sockDir)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("plugin %d still running 5s after its host was SIGKILLed (orphaned)", pid)
}
