//go:build windows

package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const createNoWindow = 0x08000000

// childSysProcAttr: a hidden console of its own (CREATE_NO_WINDOW), and no new
// process group: that would make it ignore Ctrl+C, the only graceful stop a
// windowless node process understands (see procStop).
func childSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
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
	if err != nil {
		return false
	}
	img := strings.ToLower(string(out))
	if strings.Contains(img, "claude") {
		return true
	}
	if !strings.Contains(img, "node") && !strings.Contains(img, "bun") {
		return false
	}
	// npm-installed Claude Code runs as node.exe: look at its command line
	return strings.Contains(strings.ToLower(procCommandLine(pid)), "claude")
}

// procCommandLine via CIM (tasklist only knows image names). Slow (~1 s), so
// only used when the image name is a generic runtime.
func procCommandLine(pid int) string {
	out, err := quiet(exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"(Get-CimInstance Win32_Process -Filter 'ProcessId="+strconv.Itoa(pid)+"').CommandLine")).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// procStop: the graceful stop is Ctrl+C on the process's own (hidden) console,
// which node turns into SIGINT, so a Claude server says "Environment preserved"
// and its sessions reconnect later. A helper (`ttm _ctrlc PID`, no console of
// its own) delivers it, so our terminal is never detached. Then the polite
// taskkill; the process tree is forced only after the grace period.
func procStop(pid int, grace time.Duration) {
	if pid <= 0 || !procAlive(pid) {
		return
	}
	if !sendCtrlC(pid) && quiet(exec.Command("taskkill", "/PID", strconv.Itoa(pid))).Run() != nil {
		grace = 0 // neither Ctrl+C nor the polite request could be delivered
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

func sendCtrlC(pid int) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	cmd := exec.Command(exe, "_ctrlc", strconv.Itoa(pid))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.DETACHED_PROCESS}
	return cmd.Run() == nil
}

// ctrlCHelper runs as `ttm _ctrlc PID` (started without a console): join the
// target's console and send Ctrl+C to everything attached to it.
func ctrlCHelper(pid int) error {
	freeConsole()
	if err := attachConsole(uint32(pid)); err != nil {
		return err
	}
	defer freeConsole()
	setConsoleCtrlHandler(0, 1) // don't stop ourselves
	return windows.GenerateConsoleCtrlEvent(windows.CTRL_C_EVENT, 0)
}

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsole     = kernel32.NewProc("AttachConsole")
	procSetConsoleCtrlHdl = kernel32.NewProc("SetConsoleCtrlHandler")
	procFreeConsole       = kernel32.NewProc("FreeConsole")
)

func freeConsole() { procFreeConsole.Call() }

func attachConsole(pid uint32) error {
	if r, _, err := procAttachConsole.Call(uintptr(pid)); r == 0 {
		return err
	}
	return nil
}

func setConsoleCtrlHandler(handler, add uintptr) {
	procSetConsoleCtrlHdl.Call(handler, add)
}
