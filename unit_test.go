package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func tempHome(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Setenv("TTM_HOME", d)
	return d
}

func TestSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"v1.2.3", "1.2.2", true}, {"1.2.3", "1.2.3", false}, {"v1.10.0", "1.9.9", true},
		{"v0.5.0", "dev", true}, {"dev", "0.1.0", false}, {"garbage", "0.1.0", false},
	}
	for _, c := range cases {
		if got := newer(c.a, c.b); got != c.want {
			t.Errorf("newer(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestCheckGitHubURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://github.com/x/y/releases/download/v1/ttm":  true,
		"https://objects.githubusercontent.com/abc":        true,
		"https://release-assets.githubusercontent.com/abc": true,
		"http://github.com/x":                              false,
		"https://evil.example/ttm":                         false,
		"https://github.com.evil.example/ttm":              false,
		"https://evilgithubusercontent.com/ttm":            false,
	} {
		u, _ := url.Parse(raw)
		if (checkGitHubURL(u) == nil) != ok {
			t.Errorf("checkGitHubURL(%s) ok=%v, want %v", raw, !ok, ok)
		}
	}
}

func TestReleaseSignature(t *testing.T) {
	seedEd := bytes.Repeat([]byte{1}, 32)
	ed := ed25519.NewKeyFromSeed(seedEd)
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sums := []byte("abc  ttm-linux-amd64\n")
	mlSig, _ := ml.Sign(nil, sums, &mldsa.Options{Context: releaseSigContext})
	sig, _ := json.Marshal(map[string][]byte{
		"ed25519": ed25519.Sign(ed, append([]byte(releaseSigContext+":"), sums...)),
		"mldsa65": mlSig,
	})
	edK := base64.StdEncoding.EncodeToString(ed.Public().(ed25519.PublicKey))
	mlK := base64.StdEncoding.EncodeToString(ml.PublicKey().Bytes())
	if err := verifyReleaseWith(edK, mlK, sums, sig); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if verifyReleaseWith(edK, mlK, []byte("tampered"), sig) == nil {
		t.Fatal("tampered SHA256SUMS accepted")
	}
	// only one of the two signatures valid -> rejected (hybrid needs both)
	var half map[string][]byte
	json.Unmarshal(sig, &half)
	half["mldsa65"][0] ^= 0xff
	bad, _ := json.Marshal(half)
	if verifyReleaseWith(edK, mlK, sums, bad) == nil {
		t.Fatal("signature with a broken ML-DSA part accepted")
	}
	if verifyReleaseWith("", "", sums, sig) == nil {
		t.Fatal("verification without keys must fail")
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{"my app": "my-app", "../x": "x", "": "project", "a.b": "a.b", ".hidden.": "hidden"} {
		if got := sanitizeName(in); got != want {
			t.Errorf("sanitizeName(%q)=%q want %q", in, got, want)
		}
	}
	for _, n := range []string{"ttm", "daemon", "all", "ALL", "_x"} {
		if !reservedName(n) {
			t.Errorf("%q should be reserved", n)
		}
	}
	if reservedName("api") || reservedName("project") {
		t.Error("ordinary names must not be reserved")
	}
	for n, ok := range map[string]bool{"api": true, "../etc": false, "a/b": false, "..": false, "": false} {
		if validLogName(n) != ok {
			t.Errorf("validLogName(%q) != %v", n, ok)
		}
	}
}

func TestWriteFileAtomic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "f.json")
	if err := writeFileAtomic(p, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(p, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "two" {
		t.Fatalf("got %q", b)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".tmp-*")); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

// Concurrent updateConfig calls must never lose each other's changes.
func TestUpdateConfigConcurrent(t *testing.T) {
	tempHome(t)
	if err := saveConfig(&Config{Prefix: "t"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := updateConfig(func(c *Config) error {
				c.Hosts = append(c.Hosts, &Host{Name: fmt.Sprintf("h%02d", i), Mode: "server"})
				return nil
			}); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	c, _ := loadConfig()
	if len(c.Hosts) != 20 {
		t.Fatalf("lost updates: %d hosts, want 20", len(c.Hosts))
	}
}

func TestDaemonLockSingleton(t *testing.T) {
	tempHome(t)
	l, err := tryLock(daemonLockPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tryLock(daemonLockPath()); err != errLocked {
		t.Fatalf("second lock: %v, want errLocked", err)
	}
	if daemonPID() == 0 {
		t.Fatal("daemonPID must report a running daemon while the lock is held")
	}
	l.Unlock()
	if daemonPID() != 0 {
		t.Fatal("daemonPID must be 0 once the lock is released")
	}
}

func TestBackoff(t *testing.T) {
	if backoff(0) != 3*time.Second || backoff(1) != 5*time.Second || backoff(2) != 10*time.Second {
		t.Fatal("unexpected backoff steps")
	}
	if backoff(100) != maxBackoff {
		t.Fatal("backoff not capped")
	}
}

func TestCappedLogConcurrent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	l, err := openCappedLog(p)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	chunk := bytes.Repeat([]byte("x"), 64<<10)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ { // 8*30*64KiB = 15 MiB: forces rotations
				l.Write(chunk)
			}
		}()
	}
	go l.Close() // closing while writers run must not race or panic
	wg.Wait()
	if _, err := l.Write([]byte("late")); err == nil {
		t.Fatal("write after close succeeded")
	}
}

func TestHandleRequestsDottedName(t *testing.T) {
	tempHome(t)
	os.MkdirAll(requestDir(), 0o700)
	os.WriteFile(filepath.Join(requestDir(), "my.app.restart"), nil, 0o600)
	d := &daemon{runners: map[string]*runner{}, failures: map[string]int{"my.app": 3}, state: &State{Hosts: map[string]*HostState{}}}
	d.handleRequests()
	if d.failures["my.app"] != 0 {
		t.Fatal("restart request for a dotted host name was not applied")
	}
}

func TestTailAndStrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	os.WriteFile(p, []byte("a\n\x1b[31mred\x1b[0m\r\n\nlast\n"), 0o600)
	if got := tailFile(p, 2); got != "red\nlast" {
		t.Fatalf("tail=%q", got)
	}
	if got := tailFile(p, -1); !strings.Contains(got, "last") {
		t.Fatal("negative n must not panic and must return lines")
	}
}

func TestClaudeJSONPreservesNumbersAndTrust(t *testing.T) {
	cd := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", cd)
	orig := `{"userID":"u","big":12345678901234567890,"ms":1796850189777,"projects":{"/other":{"x":1}}}`
	os.WriteFile(filepath.Join(cd, ".claude.json"), []byte(orig), 0o600)
	proj := filepath.Join(t.TempDir(), "code")
	os.MkdirAll(filepath.Join(proj, "app"), 0o700)
	if trustedBy(filepath.Join(proj, "app")) != "" {
		t.Fatal("untrusted dir reported trusted")
	}
	if err := trustDir(proj); err != nil {
		t.Fatal(err)
	}
	if by := trustedBy(filepath.Join(proj, "app")); by != proj {
		t.Fatalf("subfolder not covered by parent trust: %q", by)
	}
	b, _ := os.ReadFile(filepath.Join(cd, ".claude.json"))
	if !strings.Contains(string(b), "12345678901234567890") || !strings.Contains(string(b), "1796850189777") {
		t.Fatalf("numbers were altered: %s", b)
	}
	if !strings.Contains(string(b), `"/other"`) {
		t.Fatal("other projects lost")
	}
}

func TestOneLineUTF8(t *testing.T) {
	s := oneLine(strings.Repeat("ä", 100))
	if !strings.HasSuffix(s, "...") || strings.ContainsRune(s, '�') {
		t.Fatalf("bad truncation: %q", s)
	}
}

func TestFrames(t *testing.T) {
	var b bytes.Buffer
	writeFrame(&b, frameData, []byte("hello"))
	writeFrame(&b, frameResize, resizePayload(100, 30))
	if typ, d, err := readFrame(&b); err != nil || typ != frameData || string(d) != "hello" {
		t.Fatalf("frame 1: %c %q %v", typ, d, err)
	}
	if typ, d, err := readFrame(&b); err != nil || typ != frameResize || len(d) != 4 {
		t.Fatalf("frame 2: %c %v", typ, err)
	}
	big := make([]byte, 5)
	big[0], big[1] = frameData, 0xff // 4 GiB length
	if _, _, err := readFrame(bytes.NewReader(big)); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

// A client attaching after the session's output ended must not hang.
func TestTapClosedDoesNotHang(t *testing.T) {
	tp := &ptyTap{clients: map[chan []byte]bool{}, closed: true, done: make(chan struct{})}
	var out bytes.Buffer
	ok := make(chan struct{})
	rw := struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(nil), &out}
	go func() { tp.serve(rw, false, 80, 24); close(ok) }()
	select {
	case <-ok:
	case <-time.After(2 * time.Second):
		t.Fatal("serve hung on a closed session")
	}
	if typ, _, _ := readFrame(&out); typ != frameExit {
		t.Fatal("expected an exit frame")
	}
}

func TestPairMACBindsKeys(t *testing.T) {
	a := pairMAC("ABCD-EFGH-JKLM", "client", []byte("k1"), []byte("k2"))
	if !bytes.Equal(a, pairMAC("abcdefghjklm", "client", []byte("k1"), []byte("k2"))) {
		t.Fatal("code normalisation")
	}
	if bytes.Equal(a, pairMAC("ABCD-EFGH-JKLM", "server", []byte("k1"), []byte("k2"))) {
		t.Fatal("roles must differ")
	}
	if bytes.Equal(a, pairMAC("ABCD-EFGH-JKLM", "client", []byte("k1k"), []byte("2"))) {
		t.Fatal("keys must be length-prefixed")
	}
}

func TestAddPeerNeverOverwritesOtherComputer(t *testing.T) {
	c := &Config{Prefix: "me"}
	n1 := addPeer(c, "laptop", []byte("key-1"), []byte("ml-1"), "a:1")
	n2 := addPeer(c, "laptop", []byte("key-2"), []byte("ml-2"), "b:1")
	if n1 != "laptop" || n2 == "laptop" || len(c.Peers) != 2 {
		t.Fatalf("names %q %q, peers %d", n1, n2, len(c.Peers))
	}
	if n := addPeer(c, "laptop", []byte("key-1"), []byte("ml-1b"), "c:1"); n != "laptop" || len(c.Peers) != 2 {
		t.Fatalf("re-pairing the same computer should replace it: %q, %d", n, len(c.Peers))
	}
	if n := addPeer(c, "all", []byte("key-3"), []byte("ml-3"), "d:1"); reservedName(n) {
		t.Fatalf("reserved peer name kept: %q", n)
	}
}

func TestDiscoverReturns(t *testing.T) {
	done := make(chan struct{})
	go func() { discover(300 * time.Millisecond); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("discover did not return")
	}
}
