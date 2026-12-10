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
	if pid <= 0 {
		return false
	}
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
	if pid <= 0 {
		return false
	}
	out, err := quiet(exec.Command("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/FO", "CSV", "/NH")).Output()
	return err == nil && strings.Contains(strings.ToLower(string(out)), "claude")
}

// Windows has no SIGINT for windowless processes. Ask politely first (only that
// process, so sessions it spawned aren't taken down with it); force the process
// tree only if it is still alive after the grace period.
func procStop(pid int, grace time.Duration) {
	if pid <= 0 || !procAlive(pid) {
		return
	}
	if quiet(exec.Command("taskkill", "/PID", strconv.Itoa(pid))).Run() != nil {
		grace = 0 // a windowless process can't take the polite request: go straight to force
	}
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if !procAlive(pid) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	if procAlive(pid) { // its pid may be reused once it's gone: never force-kill a stranger's tree
		quiet(exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid))).Run()
	}
}

func quiet(c *exec.Cmd) *exec.Cmd {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return c
}

func detachDaemon(exe string) error {
	cmd := exec.Command(exe, "daemon")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | 0x00000008 /* DETACHED_PROCESS */}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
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

const sigHUP = syscall.Signal(0x1) // SIGHUP; Windows delivers only os.Interrupt in practice
