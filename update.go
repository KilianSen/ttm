package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	defaultRepo   = "KilianSen/ttm"
	updateEvery   = 6 * time.Hour
	firstCheckIn  = 2 * time.Minute
	maxBinarySize = 100 << 20
)

// httpClient only talks HTTPS to GitHub, also across redirects (release
// downloads redirect to GitHub's asset hosts).
var httpClient = &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
	if len(via) > 5 {
		return errors.New("too many redirects")
	}
	return checkGitHubURL(req.URL)
}}

func checkGitHubURL(u *url.URL) error {
	h := strings.ToLower(u.Hostname())
	if u.Scheme != "https" || !(h == "github.com" || h == "api.github.com" || strings.HasSuffix(h, ".githubusercontent.com")) {
		return fmt.Errorf("refusing to download from %s", u.Redacted())
	}
	return nil
}

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*$`) // no "." / ".." parts

func (c *Config) repo() string {
	if c != nil && c.UpdateRepo != "" && repoRe.MatchString(c.UpdateRepo) {
		return c.UpdateRepo
	}
	return defaultRepo
}

func assetName() string {
	n := "ttm-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		n += ".exe"
	}
	return n
}

type release struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func (r *release) asset(name string) string {
	for _, a := range r.Assets {
		if a.Name == name {
			return a.URL
		}
	}
	return ""
}

func latestRelease(repo string) (*release, error) {
	if !repoRe.MatchString(repo) {
		return nil, fmt.Errorf("bad update repo %q", repo)
	}
	req, err := http.NewRequest("GET", "https://api.github.com/repos/"+repo+"/releases/latest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ttm-updater")
	if t := os.Getenv("GITHUB_TOKEN"); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, fmt.Errorf("no release found in github.com/%s", repo)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("github api: %s", resp.Status)
	}
	var r release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// newer reports whether version tag a is newer than b ("v1.2.3", "1.2.3-rc.1").
// A release is newer than its prereleases; non-release builds ("dev") are older
// than everything.
func newer(a, b string) bool {
	va, vb := parseVersion(a), parseVersion(b)
	if va == nil {
		return false
	}
	if vb == nil {
		return true
	}
	return compareVersions(va, vb) > 0
}

type ver struct {
	core [3]int
	pre  []string // empty for a release
}

// semver is kept for callers that only need "is this a real version".
func semver(v string) []int {
	p := parseVersion(v)
	if p == nil {
		return nil
	}
	return p.core[:]
}

func parseVersion(v string) *ver {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v, _, _ = strings.Cut(v, "+") // build metadata doesn't count
	core, pre, hasPre := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 || (hasPre && pre == "") {
		return nil
	}
	var out ver
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p[0] < '0' || p[0] > '9' || (len(p) > 1 && p[0] == '0') {
			return nil
		}
		out.core[i] = n
	}
	if hasPre {
		out.pre = strings.Split(pre, ".")
		for _, id := range out.pre {
			if id == "" {
				return nil // "1.2.3-rc..1"
			}
		}
	}
	return &out
}

func compareVersions(a, b *ver) int {
	for i := 0; i < 3; i++ {
		if a.core[i] != b.core[i] {
			return cmpInt(a.core[i], b.core[i])
		}
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1 // release > prerelease
	case len(b.pre) == 0:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		x, ex := strconv.Atoi(a.pre[i])
		y, ey := strconv.Atoi(b.pre[i])
		switch {
		case ex == nil && ey == nil && x != y:
			return cmpInt(x, y)
		case ex == nil && ey != nil:
			return -1 // numeric identifiers sort first
		case ex != nil && ey == nil:
			return 1
		case ex != nil && a.pre[i] != b.pre[i]:
			return strings.Compare(a.pre[i], b.pre[i])
		}
	}
	return cmpInt(len(a.pre), len(b.pre))
}

func cmpInt(a, b int) int {
	switch {
	case a > b:
		return 1
	case a < b:
		return -1
	}
	return 0
}

func download(url string, w io.Writer, maxBytes int64) error {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	if err := checkGitHubURL(req.URL); err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ttm-updater")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download %s: %s", url, resp.Status)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, maxBytes+1))
	if err == nil && n > maxBytes {
		return fmt.Errorf("download %s: larger than %d bytes", url, maxBytes)
	}
	return err
}

func selfPath() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	p = strings.TrimSuffix(p, " (deleted)") // Linux, after the binary was replaced on disk
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p
}

// selfUpdate replaces the running binary with the latest release if it is newer
// (or always, with force). Returns the new version when it updated.
func selfUpdate(cfg *Config, force bool) (string, error) {
	rel, err := latestRelease(cfg.repo())
	if err != nil {
		return "", err
	}
	return installRelease(rel, force)
}

// installRelease replaces the running binary with rel's build for this platform,
// if it is newer (or always, with force). The release's SHA256SUMS must carry a
// valid signature from the TTM release key (ed25519 AND ML-DSA-65), and the
// binary must match its checksum and run, before anything is replaced.
func installRelease(rel *release, force bool) (string, error) {
	if !force && !newer(rel.Tag, version) {
		return "", nil
	}
	l, err := waitLock(filepath.Join(stateDir(), "update.lock"), 5*time.Minute)
	if err != nil {
		return "", err
	}
	defer l.Unlock()
	relVer := strings.TrimPrefix(rel.Tag, "v")
	if parseVersion(relVer) == nil {
		return "", fmt.Errorf("release tag %q is not a version; not installing it", rel.Tag)
	}
	// Another updater (CLI vs daemon) may have installed it while we waited for the lock.
	if !force {
		if v := binaryVersion(selfPath()); v != "" && !newer(relVer, v) {
			return "", nil
		}
	}
	binURL, sumURL, sigURL := rel.asset(assetName()), rel.asset("SHA256SUMS"), rel.asset("SHA256SUMS.sig")
	if binURL == "" || sumURL == "" {
		return "", fmt.Errorf("release %s has no %s or SHA256SUMS", rel.Tag, assetName())
	}
	if sigURL == "" {
		return "", fmt.Errorf("release %s is not signed (no SHA256SUMS.sig); not installing it", rel.Tag)
	}
	var sums, sig bytes.Buffer
	if err := download(sumURL, &sums, 1<<20); err != nil {
		return "", err
	}
	if err := download(sigURL, &sig, 1<<20); err != nil {
		return "", err
	}
	if err := verifyRelease(sums.Bytes(), sig.Bytes()); err != nil {
		return "", fmt.Errorf("release %s: %w; not installing it", rel.Tag, err)
	}
	want, err := checkSignedSums(rel.Tag, sums.Bytes(), version, force)
	if err != nil {
		return "", err
	}

	target := selfPath()
	if target == "" {
		return "", fmt.Errorf("cannot locate own binary")
	}
	pattern := ".ttm-update-*"
	if runtime.GOOS == "windows" {
		pattern += ".exe" // Windows only runs files with an executable extension
	}
	f, err := os.CreateTemp(filepath.Dir(target), pattern)
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op once renamed into place
	h := sha256.New()
	err = download(binURL, io.MultiWriter(f, h), maxBinarySize)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return "", fmt.Errorf("checksum mismatch for %s: got %s, want %s", assetName(), got, want)
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return "", err
	}
	// the new binary must run here and say it is the signed version
	if v := binaryVersion(tmp); v != relVer {
		return "", fmt.Errorf("downloaded binary does not run or reports the wrong version (%q, want %s)", v, relVer)
	}
	if err := replaceBinary(tmp, target); err != nil {
		return "", err
	}
	return strings.TrimPrefix(rel.Tag, "v"), nil
}

// parseSums returns the checksum for asset and the version the file declares.
func parseSums(sums []byte, asset string) (sum, ver string) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 3 && f[0] == "#" && f[1] == "version" {
			ver = f[2]
		}
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == asset {
			sum = strings.ToLower(f[0])
		}
	}
	return sum, ver
}

// replaceBinary moves src over dst. Windows can't overwrite a running exe but
// can rename it away, so the old one goes to dst.old (removed at next start).
func replaceBinary(src, dst string) error {
	if runtime.GOOS == "windows" {
		os.Remove(dst + ".old")
		if err := retryRename(dst, dst+".old"); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := retryRename(src, dst); err != nil {
		if runtime.GOOS == "windows" {
			retryRename(dst+".old", dst) // roll back
		}
		return err
	}
	return nil
}

// retryRename: on Windows, antivirus or indexers briefly hold new files open.
func retryRename(from, to string) error {
	var err error
	for i := 0; i < 20; i++ {
		if err = os.Rename(from, to); err == nil || runtime.GOOS != "windows" || os.IsNotExist(err) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

// verifyRelease checks the hybrid release signature over SHA256SUMS.
func verifyRelease(sums, sigJSON []byte) error {
	return verifyReleaseWith(releaseKeyEd25519, releaseKeyMLDSA65, sums, sigJSON)
}

func verifyReleaseWith(edKey, mlKey string, sums, sigJSON []byte) error {
	edPub, err1 := base64.StdEncoding.DecodeString(edKey)
	mlRaw, err2 := base64.StdEncoding.DecodeString(mlKey)
	if err1 != nil || err2 != nil || len(edPub) != ed25519.PublicKeySize || len(mlRaw) == 0 {
		return errors.New("this build has no release key, so it can't verify updates")
	}
	mlPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), mlRaw)
	if err != nil {
		return err
	}
	var sig struct {
		Ed25519 []byte `json:"ed25519"`
		MLDSA65 []byte `json:"mldsa65"`
	}
	if err := json.Unmarshal(sigJSON, &sig); err != nil {
		return errors.New("malformed signature file")
	}
	if !ed25519.Verify(edPub, append([]byte(releaseSigContext+":"), sums...), sig.Ed25519) {
		return errors.New("ed25519 release signature invalid")
	}
	if mldsa.Verify(mlPub, sums, sig.MLDSA65, &mldsa.Options{Context: releaseSigContext}) != nil {
		return errors.New("ML-DSA release signature invalid")
	}
	return nil
}

// underServiceManager: systemd / launchd restart us when we exit.
func underServiceManager() bool {
	return os.Getenv("INVOCATION_ID") != "" || os.Getenv("XPC_SERVICE_NAME") == serviceLabel
}

func cmdUpdate(args []string) error {
	check, force := false, false
	for _, a := range args {
		switch a {
		case "--check":
			check = true
		case "--force":
			force = true
		default:
			return fmt.Errorf("usage: ttm update [--check] [--force]")
		}
	}
	cfg, _ := loadConfig()
	rel, err := latestRelease(cfg.repo())
	if err != nil {
		return err
	}
	fmt.Printf("installed: %s   latest: %s (github.com/%s)\n", version, strings.TrimPrefix(rel.Tag, "v"), cfg.repo())
	if check {
		return nil
	}
	if !force && !newer(rel.Tag, version) {
		fmt.Println("✓ up to date")
		return nil
	}
	nv, err := installRelease(rel, force)
	if err != nil {
		return err
	}
	if nv == "" { // another updater (the daemon?) installed it while we waited
		fmt.Println("✓ already up to date (installed meanwhile)")
		return nil
	}
	fmt.Println("✓ updated", selfPath(), "to", nv)
	if daemonPID() != 0 {
		os.MkdirAll(requestDir(), 0o700)
		if err := os.WriteFile(filepath.Join(requestDir(), "_daemon.reexec"), nil, 0o600); err != nil {
			return fmt.Errorf("updated, but could not ask the daemon to restart (run `ttm restart`?): %w", err)
		}
		fmt.Println("✓ daemon restarting on the new version (running sessions stay connected)")
	}
	return nil
}

func cmdAutoUpdate(args []string) error {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return fmt.Errorf("usage: ttm autoupdate on|off")
	}
	defer lockConfigCmd()()
	cfg := mustConfig()
	cfg.NoAutoUpdate = args[0] == "off"
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Println("✓ auto-update", args[0])
	return nil
}

// binaryVersion runs "BIN version" (bounded in time) and returns the version it
// reports, or "" if it doesn't run or answer like ttm.
func binaryVersion(bin string) string {
	if bin == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := quiet(exec.CommandContext(ctx, bin, "version")).Output()
	if f := strings.Fields(string(out)); err == nil && len(f) >= 2 && f[0] == "ttm" {
		return f[1]
	}
	return ""
}

// checkSignedSums applies the version rules to a SHA256SUMS whose signature
// has already been verified, and returns this platform's checksum. The signed
// file names its version ("# version X"): an old, validly signed release can't
// be re-published under a newer tag to downgrade us.
func checkSignedSums(tag string, sums []byte, running string, force bool) (string, error) {
	relVer := strings.TrimPrefix(tag, "v")
	want, signedVer := parseSums(sums, assetName())
	if signedVer == "" || parseVersion(signedVer) == nil || signedVer != relVer {
		return "", fmt.Errorf("release %s: signed version is %q, not %q; not installing it", tag, signedVer, relVer)
	}
	if !force && !newer(signedVer, running) {
		return "", fmt.Errorf("release %s is not newer than %s; not installing it", signedVer, running)
	}
	if want == "" {
		return "", fmt.Errorf("SHA256SUMS of %s lists no %s", tag, assetName())
	}
	return want, nil
}
