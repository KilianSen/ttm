//go:build windows

package main

import (
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// The test binary doubles as the `ttm _ctrlc PID` helper procStop starts.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "_ctrlc" {
		pid, _ := strconv.Atoi(os.Args[2])
		if ctrlCHelper(pid) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// A windowless child started like a Claude server must stop on the graceful
// path (Ctrl+C), long before procStop's force-kill deadline.
func TestProcStopGracefulOnWindows(t *testing.T) {
	cmd := exec.Command("ping", "-n", "60", "127.0.0.1")
	cmd.SysProcAttr = childSysProcAttr()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	time.Sleep(time.Second)
	start := time.Now()
	go procStop(cmd.Process.Pid, 20*time.Second)
	select {
	case <-done:
		t.Logf("stopped gracefully in %v", time.Since(start))
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatal("Ctrl+C did not stop the windowless child (only the force-kill would have)")
	}
}
