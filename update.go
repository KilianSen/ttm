package main

import (
	"bufio"
	"bytes"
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

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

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
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// newer reports whether version tag a is newer than b ("v1.2.3" or "1.2.3").
// Non-release builds ("dev") are never considered up to date by comparison.
func newer(a, b string) bool {
	pa, pb := semver(a), semver(b)
	if pb == nil {
		return pa != nil
	}
	if pa == nil {
		return false
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func semver(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v, _, _ = strings.Cut(v, "-")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out[i] = n
	}
	return out
}

func download(url string, w io.Writer) error {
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
	_, err = io.Copy(w, io.LimitReader(resp.Body, maxBinarySize))
	return err
}

func selfPath() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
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
	binURL, sumURL, sigURL := rel.asset(assetName()), rel.asset("SHA256SUMS"), rel.asset("SHA256SUMS.sig")
	if binURL == "" || sumURL == "" {
		return "", fmt.Errorf("release %s has no %s or SHA256SUMS", rel.Tag, assetName())
	}
	if sigURL == "" {
		return "", fmt.Errorf("release %s is not signed (no SHA256SUMS.sig); not installing it", rel.Tag)
	}
	var sums, sig bytes.Buffer
	if err := download(sumURL, &sums); err != nil {
		return "", err
	}
	if err := download(sigURL, &sig); err != nil {
		return "", err
	}
	if err := verifyRelease(sums.Bytes(), sig.Bytes()); err != nil {
		return "", fmt.Errorf("release %s: %w; not installing it", rel.Tag, err)
	}
	want := ""
	sc := bufio.NewScanner(bytes.NewReader(sums.Bytes()))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == assetName() {
			want = strings.ToLower(f[0])
		}
	}
	if want == "" {
		return "", fmt.Errorf("SHA256SUMS of %s lists no %s", rel.Tag, assetName())
	}

	target := selfPath()
	if target == "" {
		return "", fmt.Errorf("cannot locate own binary")
	}
	f, err := os.CreateTemp(filepath.Dir(target), ".ttm-update-*")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op once renamed into place
	h := sha256.New()
	err = download(binURL, io.MultiWriter(f, h))
	f.Close()
	if err != nil {
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return "", fmt.Errorf("checksum mismatch for %s: got %s, want %s", assetName(), got, want)
	}
	os.Chmod(tmp, 0o755)
	// make sure the new binary actually runs on this machine before swapping
	if out, err := quiet(exec.Command(tmp, "version")).Output(); err != nil || !strings.HasPrefix(string(out), "ttm ") {
		return "", fmt.Errorf("downloaded binary does not run: %v", err)
	}
	if err := replaceBinary(tmp, target); err != nil {
		return "", err
	}
	return strings.TrimPrefix(rel.Tag, "v"), nil
}

// replaceBinary moves src over dst. Windows can't overwrite a running exe but
// can rename it away, so the old one goes to dst.old (removed at next start).
func replaceBinary(src, dst string) error {
	if runtime.GOOS == "windows" {
		os.Remove(dst + ".old")
		if err := os.Rename(dst, dst+".old"); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Rename(src, dst); err != nil {
		if runtime.GOOS == "windows" {
			os.Rename(dst+".old", dst) // roll back
		}
		return err
	}
	return nil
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
	fmt.Println("✓ updated", selfPath(), "to", nv)
	if daemonPID() != 0 {
		os.MkdirAll(requestDir(), 0o700)
		os.WriteFile(filepath.Join(requestDir(), "_daemon.reexec"), nil, 0o600)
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
