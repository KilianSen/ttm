//go:build windows

package main

import (
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const createNoWindow = 0x08000000

func childSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow | windows.CREATE_NEW_PROCESS_GROUP}
}

func procAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

func procLooksLikeClaude(pid int) bool {
	out, err := exec.Command("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/FO", "CSV", "/NH").Output()
	return err == nil && strings.Contains(strings.ToLower(string(out)), "claude")
}

// Windows has no SIGINT for windowless processes: try a polite taskkill, then force the tree.
func procStop(pid int, grace time.Duration) {
	if pid <= 0 {
		return
	}
	quiet(exec.Command("taskkill", "/T", "/PID", strconv.Itoa(pid))).Run()
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if !procAlive(pid) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	quiet(exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid))).Run()
}

func quiet(c *exec.Cmd) *exec.Cmd {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return c
}

func detachDaemon(exe string) error {
	cmd := exec.Command(exe, "daemon")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true,
		CreationFlags: createNoWindow | windows.CREATE_NEW_PROCESS_GROUP | 0x00000008 /* DETACHED_PROCESS */}
	return cmd.Start()
}

// listProcs via a toolhelp snapshot: pid, parent and exe name (Windows doesn't
// expose other processes' command lines cheaply; servers are found via their sessions).
func listProcs() []procEntry {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var ps []procEntry
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		ps = append(ps, procEntry{PID: int(e.ProcessID), PPID: int(e.ParentProcessID), Args: windows.UTF16ToString(e.ExeFile[:])})
	}
	return ps
}

func procCwd(pid int) string { return "" }

func procTerminate(pid int, grace time.Duration) { procStop(pid, grace) }
