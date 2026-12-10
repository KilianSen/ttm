//go:build windows

package main

import (
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"unsafe"
)

// enableVTOutput lets the classic Windows console render the session's escape
// codes; the returned func restores the previous console mode.
func enableVTOutput() func() {
	h := windows.Handle(os.Stdout.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return func() {}
	}
	windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	// classic conhost may use an OEM code page: UTF-8 for the QR's block characters
	cp, cpErr := windows.GetConsoleOutputCP()
	windows.SetConsoleOutputCP(65001)
	return func() {
		windows.SetConsoleMode(h, mode)
		if cpErr == nil {
			windows.SetConsoleOutputCP(cp)
		}
	}
}

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func setRunEntry(cmd string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue("TTM", cmd)
}

func removeRunEntry() {
	if k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE); err == nil {
		k.DeleteValue("TTM")
		k.Close()
	}
}

// addToUserPath appends dir to the user's PATH (HKCU\Environment) if missing.
func addToUserPath(dir string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	cur, typ, err := k.GetStringValue("Path")
	if err != nil && err != registry.ErrNotExist {
		return err
	}
	for _, p := range strings.Split(cur, ";") {
		if strings.EqualFold(strings.TrimRight(p, `\`), strings.TrimRight(dir, `\`)) {
			return nil
		}
	}
	nv := dir
	if cur != "" {
		nv = strings.TrimRight(cur, ";") + ";" + dir
	}
	if typ == registry.EXPAND_SZ || err == registry.ErrNotExist {
		err = k.SetExpandStringValue("Path", nv)
	} else {
		err = k.SetStringValue("Path", nv)
	}
	if err != nil {
		return err
	}
	// tell running programs (Explorer) that the environment changed
	env, _ := windows.UTF16PtrFromString("Environment")
	user32 := windows.NewLazySystemDLL("user32.dll")
	user32.NewProc("SendMessageTimeoutW").Call(0xffff, 0x001A, 0, uintptr(unsafe.Pointer(env)), 0x0002, 5000, 0)
	runtime.KeepAlive(env)
	return nil
}
