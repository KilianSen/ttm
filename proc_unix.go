//go:build !windows

package main

import (
	"errors"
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
	if pid <= 0 {
		return false // kill(0/-1, …) would address whole process groups
	}
	if err := syscall.Kill(pid, 0); err != nil && err != syscall.EPERM {
		return false
	}
	return !isZombie(pid) // a zombie is dead for our purposes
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
		if !procAlive(pid) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	if procAlive(pid) { // gone already: its pid (group) may belong to someone else by now
		syscall.Kill(target, syscall.SIGKILL)
	}
}

func detachDaemon(exe string) error {
	cmd := exec.Command(exe, "daemon")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func quiet(c *exec.Cmd) *exec.Cmd    { return c }
func addToUserPath(dir string) error { return nil }
func setRunEntry(cmd string) error   { return nil }
func removeRunEntry()                {}
func enableVTOutput() func()         { return func() {} }

// listProcs: pid, parent and command line of every process (ps works on Linux and macOS).
func listProcs() []procEntry {
	out, err := exec.Command("ps", "-axo", "pid=,ppid=,args=").Output()
	if err != nil {
		return nil
	}
	var ps []procEntry
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		pid, e1 := strconv.Atoi(f[0])
		ppid, e2 := strconv.Atoi(f[1])
		if e1 != nil || e2 != nil {
			continue
		}
		ps = append(ps, procEntry{PID: pid, PPID: ppid, Args: strings.Join(f[2:], " ")})
	}
	return ps
}

func procCwd(pid int) string {
	if runtime.GOOS == "linux" {
		d, _ := os.Readlink("/proc/" + strconv.Itoa(pid) + "/cwd")
		return d
	}
	out, err := exec.Command("lsof", "-a", "-p", strconv.Itoa(pid), "-d", "cwd", "-Fn").Output()
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "n") {
			return l[1:]
		}
	}
	return ""
}

// procTerminate: SIGTERM (an interactive claude treats SIGINT as "clear input"),
// SIGKILL after grace.
func procTerminate(pid int, grace time.Duration) {
	if pid <= 0 {
		return
	}
	target := pid // the whole group if it leads one (TTM's sessions do), so tools it started end too
	if pg, err := syscall.Getpgid(pid); err == nil && pg == pid {
		target = -pid
	}
	syscall.Kill(target, syscall.SIGTERM)
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if !procAlive(pid) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	if procAlive(pid) { // gone already: its pid (group) may belong to someone else by now
		syscall.Kill(target, syscall.SIGKILL)
	}
}

const sigHUP = syscall.SIGHUP

func ctrlCHelper(pid int) error { return errors.New("windows only") }
