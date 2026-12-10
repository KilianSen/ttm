package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	defer l.Unlock()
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

func TestCappedLogRotates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	l, err := openCappedLog(p)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("x"), 1<<20)
	for i := 0; i < 7; i++ { // 7 MiB > 5 MiB cap
		if _, err := l.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	cur, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.Stat(p + ".1")
	if err != nil || cur.Size() > maxLogBytes || old.Size() == 0 {
		t.Fatalf("no rotation: cur=%v old=%v err=%v", cur.Size(), old, err)
	}
}

func TestCappedLogConcurrentClose(t *testing.T) {
	l, err := openCappedLog(filepath.Join(t.TempDir(), "x.log"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var written atomic.Int64
	rotated := make(chan struct{})
	var once sync.Once
	chunk := bytes.Repeat([]byte("x"), 64<<10)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				l.Write(chunk) // may fail once closed; must not race or panic
				if written.Add(int64(len(chunk))) > maxLogBytes {
					once.Do(func() { close(rotated) })
				}
			}
		}()
	}
	closed := make(chan struct{})
	go func() { <-rotated; l.Close(); close(closed) }() // close while rotations are under way
	wg.Wait()
	<-closed
	if _, err := l.Write([]byte("late")); err == nil {
		t.Fatal("write after close succeeded")
	}
}

func TestHandleRequestsDottedName(t *testing.T) {
	tempHome(t)
	os.MkdirAll(requestDir(), 0o700)
	os.WriteFile(filepath.Join(requestDir(), "my.app.restart"), nil, 0o600)
	os.WriteFile(filepath.Join(requestDir(), "ghost.restart"), nil, 0o600)
	d := &daemon{runners: map[string]*runner{}, failures: map[string]int{"my.app": 3}, state: &State{Hosts: map[string]*HostState{}},
		cfg: &Config{Hosts: []*Host{{Name: "my.app"}}}}
	d.handleRequests()
	if d.failures["my.app"] != 0 {
		t.Fatal("restart request for a dotted host name was not applied")
	}
	if _, ok := d.state.Hosts["ghost"]; ok {
		t.Fatal("restart of an unknown host must not create state for it")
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
	tempHome(t) // the lock file lives in ttm's config dir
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

func TestPrereleaseVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v0.7.0", "0.7.0-rc.1", true}, {"0.7.0-rc.2", "0.7.0-rc.1", true}, {"0.7.0-rc.10", "0.7.0-rc.9", true},
		{"0.7.0-rc.1", "0.7.0", false}, {"0.7.0+build5", "0.7.0", false}, {"0.7.0-beta", "0.7.0-alpha", true},
		{"1.-1.0", "0.0.1", false}, {"01.0.0", "0.0.1", false},
	} {
		if got := newer(c.a, c.b); got != c.want {
			t.Errorf("newer(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestParseSums(t *testing.T) {
	sum, ver := parseSums([]byte("# version 0.7.0\nabc  ttm-linux-amd64\ndef *ttm-windows-amd64.exe\n"), "ttm-windows-amd64.exe")
	if sum != "def" || ver != "0.7.0" {
		t.Fatalf("got %q %q", sum, ver)
	}
	if _, ver := parseSums([]byte("abc  ttm-linux-amd64\n"), "ttm-linux-amd64"); ver != "" {
		t.Fatal("unsigned-version file must report no version")
	}
}

// The keys built into the binary must be the ones in release.pub (which CI
// verifies every release signature against).
func TestEmbeddedReleaseKeysMatchReleasePub(t *testing.T) {
	b, err := os.ReadFile("release.pub")
	if err != nil {
		t.Fatal(err)
	}
	pub := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			pub[f[0]] = f[1]
		}
	}
	if pub["ed25519"] != releaseKeyEd25519 || pub["mldsa65"] != releaseKeyMLDSA65 || releaseKeyEd25519 == "" {
		t.Fatal("release_keys.go does not match release.pub")
	}
}

// tools/sign output must verify with the updater's verification code.
func TestSignToolRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go")
	}
	dir := t.TempDir()
	seed := filepath.Join(dir, "seed")
	out, err := exec.Command("go", "run", "./tools/sign", "keygen", seed).Output()
	if err != nil {
		t.Fatal(err)
	}
	if exec.Command("go", "run", "./tools/sign", "keygen", seed).Run() == nil {
		t.Fatal("keygen overwrote an existing key file")
	}
	pub := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			pub[f[0]] = f[1]
		}
	}
	sums := filepath.Join(dir, "SHA256SUMS")
	os.WriteFile(sums, []byte("# version 1.2.3\nabc  ttm-linux-amd64\n"), 0o644)
	sb, _ := os.ReadFile(seed)
	cmd := exec.Command("go", "run", "./tools/sign", "sign", sums)
	cmd.Env = append(os.Environ(), "TTM_SIGNING_SEED="+string(sb))
	if o, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	msg, _ := os.ReadFile(sums)
	sig, _ := os.ReadFile(sums + ".sig")
	if err := verifyReleaseWith(pub["ed25519"], pub["mldsa65"], msg, sig); err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(dir, "release.pub")
	os.WriteFile(pubFile, out, 0o644)
	if o, err := exec.Command("go", "run", "./tools/sign", "verify", sums, pubFile).CombinedOutput(); err != nil {
		t.Fatalf("verify rejected a good signature: %v %s", err, o)
	}
	os.WriteFile(sums, append(msg, "evil  ttm-linux-amd64\n"...), 0o644)
	if exec.Command("go", "run", "./tools/sign", "verify", sums, pubFile).Run() == nil {
		t.Fatal("verify accepted a modified file")
	}
}

func TestFailLimiterPerIP(t *testing.T) {
	var l failLimiter
	a := &http.Request{RemoteAddr: "10.0.0.1:5"}
	for i := 0; i < 25; i++ {
		l.fail(a)
	}
	if l.allow("10.0.0.1") {
		t.Fatal("noisy address not limited")
	}
	if !l.allow("10.0.0.2") {
		t.Fatal("other addresses must not be limited")
	}
}

func TestCappedBuf(t *testing.T) {
	var b cappedBuf
	b.Write(bytes.Repeat([]byte("x"), 900<<10))
	n, _ := b.Write(bytes.Repeat([]byte("y"), 300<<10))
	if n != 300<<10 || len(b.b) != 1<<20 || !b.over {
		t.Fatalf("len=%d over=%v", len(b.b), b.over)
	}
}

func TestAdoptParsing(t *testing.T) {
	for args, ok := range map[string]bool{
		"/home/u/.local/bin/claude rc":                   true,
		"claude remote-control --spawn worktree":         true,
		"node /usr/lib/node_modules/@x/claude/cli.js rc": true,
		"claude --continue":                              false,
		"claude mcp serve rc":                            false,
		"vim rc":                                         false,
		"claude --model opus rc":                         true,
		"claude --name rc":                               false,
		"claude -p fix rc bug":                           false,
		"claude --name x -- rc":                          false,
		"claude --model opus mcp serve rc":               false,
	} {
		if isServerArgs(args) != ok {
			t.Errorf("isServerArgs(%q) != %v", args, ok)
		}
	}
	f := strings.Fields("claude rc --spawn=worktree --capacity 4")
	if flagValue(f, "--spawn") != "worktree" || flagValue(f, "--capacity") != "4" || flagValue(f, "--x") != "" {
		t.Fatal("flagValue")
	}
}

func TestPairLink(t *testing.T) {
	tempHome(t)
	id, err := loadIdentity()
	if err != nil {
		t.Fatal(err)
	}
	link := pairLink(&Config{Prefix: "office-pc", Net: NetConfig{Port: 47821}}, id, "ABCD-EFGH-JKLM")
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "ttm" || u.Host != "pair" {
		t.Fatalf("bad link %q", link)
	}
	q := u.Query()
	kc, _ := base64.RawURLEncoding.DecodeString(q.Get("kc"))
	km, _ := base64.RawURLEncoding.DecodeString(q.Get("km"))
	wantC, wantM := sha256.Sum256(id.clPub()), sha256.Sum256(id.mlPub())
	if q.Get("code") != "ABCD-EFGH-JKLM" || q.Get("name") != "office-pc" || !bytes.Equal(kc, wantC[:]) || !bytes.Equal(km, wantM[:]) {
		t.Fatalf("link content wrong: %v", q)
	}
	qrText, err := renderQR(link)
	if err != nil || strings.Count(qrText, "\n") < 20 {
		t.Fatalf("QR not rendered: %v", err)
	}
	if !virtualIface("docker0") || !virtualIface("br-1234") || virtualIface("en0") || virtualIface("eth0") {
		t.Fatal("virtualIface")
	}
}

func TestLimiterIPv6BucketsAndFullTable(t *testing.T) {
	r := func(addr string) *http.Request { return &http.Request{RemoteAddr: addr} }
	if remoteIP(r("[2001:db8:1:2::1]:5")) != remoteIP(r("[2001:db8:1:2:ffff::9]:5")) {
		t.Fatal("addresses in one /64 must share a bucket")
	}
	if remoteIP(r("10.0.0.1:5")) != "10.0.0.1" {
		t.Fatal("ipv4 bucket")
	}
	var l failLimiter
	for i := 0; i < 20; i++ {
		l.fail(r("10.9.9.9:1"))
	}
	for i := 0; i < limiterMaxSources+10; i++ {
		l.fail(r(fmt.Sprintf("[2001:db8:%x::1]:1", i)))
	}
	if l.allow("10.9.9.9") {
		t.Fatal("a full table must not forget a blocked source")
	}
	if l.allow("192.0.2.77") {
		t.Fatal("a full table refuses new sources")
	}
}

func TestParseVersionRejectsEmptyIdentifiers(t *testing.T) {
	for _, v := range []string{"1.2.3-rc..1", "1.2.3-", "+1.2.3", "1.+2.3", ""} {
		if parseVersion(v) != nil {
			t.Errorf("parseVersion(%q) accepted", v)
		}
	}
}

func TestIdentityMigrationKeepsMLDSA(t *testing.T) {
	tempHome(t)
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	seed := make([]byte, mldsa.PrivateKeySize)
	rand.Read(seed)
	old := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: mlSeedBlock, Bytes: seed})...)
	os.MkdirAll(configDir(), 0o700)
	if err := os.WriteFile(identityPath(), old, 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := loadIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if id.cl.Curve != elliptic.P384() || len(id.clPub()) != 97 || !bytes.Equal(id.ml.Bytes(), seed) {
		t.Fatal("migration must create a P-384 key and keep the ML-DSA seed")
	}
	again, err := loadIdentity()
	if err != nil || !bytes.Equal(again.clPub(), id.clPub()) {
		t.Fatal("the new identity must be stable")
	}
	os.WriteFile(identityPath(), []byte("garbage"), 0o600)
	if _, err := loadIdentity(); err == nil {
		t.Fatal("an unreadable identity must not be replaced silently")
	}
}

func TestSignedSumsRefuseDowngrade(t *testing.T) {
	line := "abc  " + assetName() + "\n"
	sums := func(v string) []byte { return []byte("# version " + v + "\n" + line) }
	if w, err := checkSignedSums("v0.9.2", sums("0.9.2"), "0.9.1", false); err != nil || w != "abc" {
		t.Fatalf("a newer signed release must pass: %q %v", w, err)
	}
	cases := []struct {
		tag, signed, running string
		force                bool
	}{
		{"v0.9.0", "0.9.0", "0.9.1", false}, // older
		{"v0.9.1", "0.9.1", "0.9.1", false}, // same
		{"v1.0.0", "0.5.0", "0.9.1", false}, // old signed file re-published under a newer tag
		{"v1.0.0", "0.5.0", "0.9.1", true},  // ... also with --force
		{"", "", "0.9.1", true},             // no version at all
		{"v", "", "0.9.1", true},
	}
	for _, c := range cases {
		s := sums(c.signed)
		if c.signed == "" {
			s = []byte(line) // pre-0.6 file without a version line
		}
		if _, err := checkSignedSums(c.tag, s, c.running, c.force); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	if _, err := checkSignedSums("v0.9.0", sums("0.9.0"), "0.9.1", true); err != nil {
		t.Fatal("--force may reinstall an older, correctly signed release")
	}
}

func TestPruneUnpairedClosesStreams(t *testing.T) {
	ns := &netServer{hj: map[net.Conn]string{}}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 97))
	if !ns.trackHijack(a, key) {
		t.Fatal("track")
	}
	ns.pruneUnpaired(&Config{Peers: []*Peer{{PubKey: key}}})
	if len(ns.hj) != 1 {
		t.Fatal("a paired stream must stay")
	}
	ns.pruneUnpaired(&Config{})
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); err == nil || len(ns.hj) != 0 {
		t.Fatal("an unpaired computer's stream must be closed")
	}
	for i := 0; i < maxAttachStreams; i++ {
		c, d := net.Pipe()
		t.Cleanup(func() { c.Close(); d.Close() })
		ns.trackHijack(c, key)
	}
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	if ns.trackHijack(c, key) {
		t.Fatal("more than maxAttachStreams streams")
	}
}

func TestPairLinkAddresses(t *testing.T) {
	for ip, want := range map[string]int{"192.168.1.5": 0, "10.1.2.3": 0, "100.101.102.103": 1, "8.8.8.8": 2,
		"2001:db8::1": 3, "127.0.0.1": -1, "169.254.1.1": -1, "fe80::1": -1, "0.0.0.0": -1, "224.0.0.1": -1} {
		if got := addrTier(net.ParseIP(ip)); got != want {
			t.Errorf("addrTier(%s) = %d, want %d", ip, got, want)
		}
	}
	for _, n := range []string{"vEthernet (WSL)", "VMware Network Adapter VMnet8", "VirtualBox Host-Only Network", "awdl0", "llw0", "bridge100", "anpi0", "ap1"} {
		if !virtualIface(n) {
			t.Errorf("%q should count as virtual", n)
		}
	}
	for _, n := range []string{"Ethernet", "Wi-Fi", "en0", "utun3", "tailscale0", "wlan0"} {
		if virtualIface(n) {
			t.Errorf("%q must not count as virtual", n)
		}
	}
	tempHome(t)
	id, _ := loadIdentity()
	if l := pairLink(&Config{Prefix: "my pc"}, id, "AAAA-BBBB-CCCC"); strings.Contains(l, "+") || !strings.Contains(l, "name=my%20pc") {
		t.Fatalf("spaces must be %%20 for iOS: %s", l)
	}
}

func TestDamagedIdentityNotReplaced(t *testing.T) {
	tempHome(t)
	if _, err := loadIdentity(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(identityPath())
	os.WriteFile(identityPath(), b[:len(b)-200], 0o600) // truncated ML-DSA block
	if _, err := loadIdentity(); err == nil {
		t.Fatal("a truncated identity must not be regenerated silently")
	}
}

// The control session may run only read-only commands without a prompt.
func TestControlSessionAllowlistIsReadOnly(t *testing.T) {
	tempHome(t)
	bin := filepath.Join(t.TempDir(), "ttm")
	if err := writeControlDir(bin); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(controlDir(), ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Permissions struct{ Allow []string }
	}
	if err := json.Unmarshal(b, &st); err != nil || len(st.Permissions.Allow) == 0 {
		t.Fatalf("settings.json: %v %s", err, b)
	}
	readOnly := map[string]bool{"ls": true, "logs": true, "sessions": true, "peers": true, "doctor": true,
		"version": true, "adopt --list": true, "attach --list": true, "update --check": true}
	for _, rule := range st.Permissions.Allow {
		inner, ok := strings.CutPrefix(rule, "Bash(")
		inner, ok2 := strings.CutSuffix(inner, ":*)")
		if !ok || !ok2 {
			t.Fatalf("unexpected rule %q", rule)
		}
		var sub string
		for _, prog := range []string{"ttm ", filepath.ToSlash(bin) + " "} {
			if s, ok := strings.CutPrefix(inner, prog); ok {
				sub = s
			}
		}
		if !readOnly[sub] {
			t.Errorf("rule %q auto-approves a command that isn't read-only", rule)
		}
	}
}

func TestTranscriptTitleFromTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.jsonl")
	var b strings.Builder
	b.WriteString(`{"type":"user","message":{"content":"first question"}}` + "\n")
	b.WriteString(`{"type":"summary","summary":"early title"}` + "\n")
	b.WriteString(`{"type":"assistant","message":{"content":"mentions \"summary\" and \"ai-title\""}}` + "\n")
	for i := 0; i < 6000; i++ { // past the head scan
		b.WriteString(`{"type":"assistant","message":{"content":"x"}}` + "\n")
	}
	b.WriteString(`{"type":"ai-title","aiTitle":"late title"}` + "\n")
	os.WriteFile(p, []byte(b.String()), 0o600)
	if got := transcriptTitle(p); got != "late title" {
		t.Fatalf("title = %q, want the latest one from the tail", got)
	}
	os.WriteFile(p, []byte(`{"type":"user","message":{"content":[{"type":"text","text":"hello  there"}]}}`+"\n"), 0o600)
	if got := transcriptTitle(p); got != "hello there" {
		t.Fatalf("no title: want the first user message, got %q", got)
	}
}

func TestAnsweredErrorsStopRetries(t *testing.T) {
	if !isAnswer(fmt.Errorf("x: %w", answered(errNotPairedThere))) || !errors.Is(answered(errNotPairedThere), errNotPairedThere) {
		t.Fatal("answered errors must be recognisable and unwrap")
	}
	if !isAnswer(&httpStatusError{Status: 503}) || isAnswer(errors.New("dial tcp: network is unreachable")) {
		t.Fatal("isAnswer")
	}
}

func TestAttachQuotaPerPeer(t *testing.T) {
	ns := &netServer{hj: map[net.Conn]string{}}
	for i := 0; i < maxAttachPerPeer; i++ {
		c, d := net.Pipe()
		t.Cleanup(func() { c.Close(); d.Close() })
		if !ns.trackHijack(c, "phone") {
			t.Fatal("under the per-peer quota")
		}
	}
	if ns.hasRoom("phone") || !ns.hasRoom("laptop") {
		t.Fatal("one peer may hold at most maxAttachPerPeer streams; others still get in")
	}
}

func TestTrimServerLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.log")
	f, _ := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	defer f.Close()
	f.Write(bytes.Repeat([]byte("x"), maxLogBytes+10))
	trimServerLog(p)
	f.Write([]byte("after")) // the writer keeps its handle and continues at the start
	b, _ := os.ReadFile(p)
	old, _ := os.Stat(p + ".1")
	if string(b) != "after" || old == nil || old.Size() != maxLogBytes+10 {
		t.Fatalf("log not trimmed in place: %d bytes, .1=%v", len(b), old)
	}
}
