package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestE2EPeers runs two real daemons on loopback and exercises pairing, remote
// commands and the security checks end to end.
func TestE2EPeers(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "ttm")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	type node struct{ home string }
	mk := func(name string, port int) node {
		h := filepath.Join(dir, name)
		os.MkdirAll(h, 0o700)
		os.WriteFile(filepath.Join(h, "config.json"), []byte(fmt.Sprintf(
			`{"claude":"claude-not-needed","prefix":%q,"hosts":[],"net":{"enabled":false,"port":%d},"no_auto_update":true}`, name, port)), 0o600)
		return node{h}
	}
	run := func(n node, args ...string) (string, error) {
		c := exec.Command(bin, args...)
		c.Env = append(os.Environ(), "TTM_HOME="+n.home)
		out, err := c.CombinedOutput()
		return string(out), err
	}
	startDaemon := func(n node) {
		c := exec.Command(bin, "daemon")
		c.Env = append(os.Environ(), "TTM_HOME="+n.home)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			os.WriteFile(filepath.Join(n.home, "state", "requests", "_daemon.stop"), nil, 0o600)
			done := make(chan struct{})
			go func() { c.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				c.Process.Kill()
			}
		})
	}
	a, b, g := mk("alpha", 47911), mk("beta", 47912), mk("gamma", 47913)
	startDaemon(a)
	startDaemon(b)
	time.Sleep(time.Second)

	codeRe := regexp.MustCompile(`[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}`)
	out, err := run(a, "pair", "--accept")
	code := codeRe.FindString(out)
	if err != nil || code == "" {
		t.Fatalf("pair --accept: %v\n%s", err, out)
	}
	// a wrong code is rejected and uses the code up
	if out, err := run(g, "pair", "127.0.0.1:47911", "AAAA-BBBB-CCCC"); err == nil || !strings.Contains(out, "wrong pairing code") {
		t.Fatalf("wrong code accepted? %v\n%s", err, out)
	}
	if out, err := run(b, "pair", "127.0.0.1:47911", code); err == nil {
		t.Fatalf("a used-up code still worked:\n%s", out)
	}
	out, _ = run(a, "pair", "--accept")
	code = codeRe.FindString(out)
	if out, err := run(b, "pair", "127.0.0.1:47911", code); err != nil || !strings.Contains(out, "X25519MLKEM768") {
		t.Fatalf("pairing failed: %v\n%s", err, out)
	}
	if out, err := run(b, "@alpha", "version"); err != nil || !strings.HasPrefix(out, "ttm ") {
		t.Fatalf("remote version: %v\n%s", err, out)
	}
	// path traversal via a remote `logs` call is refused
	os.WriteFile(filepath.Join(dir, "secret.log"), []byte("TOPSECRET\n"), 0o600)
	if out, _ := run(b, "@alpha", "logs", "../../secret"); strings.Contains(out, "TOPSECRET") {
		t.Fatalf("path traversal read a foreign file:\n%s", out)
	}
	if out, err := run(b, "@alpha", "logs", "daemon", "-f"); err == nil || !strings.Contains(out, "can't be used remotely") {
		t.Fatalf("remote logs -f not refused: %v\n%s", err, out)
	}
	if out, err := run(b, "@alpha", "install"); err == nil || !strings.Contains(out, "can't be run remotely") {
		t.Fatalf("install allowed remotely? %v\n%s", err, out)
	}
	// an unpaired computer that copies beta's peer entry is refused (no keys)
	bcfg, _ := os.ReadFile(filepath.Join(b.home, "config.json"))
	gcfg := strings.Replace(string(bcfg), `"prefix": "beta"`, `"prefix": "gamma"`, 1)
	os.WriteFile(filepath.Join(g.home, "config.json"), []byte(gcfg), 0o600)
	if out, err := run(g, "@alpha", "version"); err == nil {
		t.Fatalf("impostor accepted:\n%s", out)
	}
	// unpairing takes effect immediately
	if _, err := run(a, "unpair", "beta"); err != nil {
		t.Fatal(err)
	}
	if out, err := run(b, "@alpha", "version"); err == nil || !strings.Contains(out, "not paired") {
		t.Fatalf("still accepted after unpair: %v\n%s", err, out)
	}
}
