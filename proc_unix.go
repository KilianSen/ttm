//go:build !windows

package main

import (
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Own process group, so a graceful stop reaches claude and everything it spawned.
func childSysProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

func procAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil || syscall.Kill(pid, 0) == syscall.EPERM
}

func procLooksLikeClaude(pid int) bool {
	var cmdline string
	if runtime.GOOS == "linux" {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
		if err != nil {
			return false
		}
		cmdline = string(b)
	} else {
		out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "command=").Output()
		if err != nil {
			return false
		}
		cmdline = string(out)
	}
	return strings.Contains(strings.ToLower(cmdline), "claude")
}

// procStop: SIGINT to the group (Claude then preserves its remote-control
// environment), SIGKILL if still alive after grace.
func procStop(pid int, grace time.Duration) {
	if pid <= 0 {
		return
	}
	target := -pid
	if pg, err := syscall.Getpgid(pid); err != nil || pg != pid {
		target = pid
	}
	syscall.Kill(target, syscall.SIGINT)
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if syscall.Kill(pid, 0) != nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	syscall.Kill(target, syscall.SIGKILL)
}

func detachDaemon(exe string) error {
	cmd := exec.Command(exe, "daemon")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start()
}

func quiet(c *exec.Cmd) *exec.Cmd    { return c }
func addToUserPath(dir string) error { return nil }
func setRunEntry(cmd string) error   { return nil }
func removeRunEntry()                {}
func enableVTOutput()                {}
