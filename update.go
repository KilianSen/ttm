package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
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

var httpClient = &http.Client{Timeout: 2 * time.Minute}

func (c *Config) repo() string {
	if c != nil && c.UpdateRepo != "" {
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
	req, _ := http.NewRequest("GET", "https://api.github.com/repos/"+repo+"/releases/latest", nil)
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
	req, _ := http.NewRequest("GET", url, nil)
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
	if !force && !newer(rel.Tag, version) {
		return "", nil
	}
	binURL, sumURL := rel.asset(assetName()), rel.asset("SHA256SUMS")
	if binURL == "" || sumURL == "" {
		return "", fmt.Errorf("release %s has no %s or SHA256SUMS", rel.Tag, assetName())
	}
	var sums strings.Builder
	if err := download(sumURL, &sums); err != nil {
		return "", err
	}
	want := ""
	sc := bufio.NewScanner(strings.NewReader(sums.String()))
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
	tmp := target + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	err = download(binURL, io.MultiWriter(f, h))
	f.Close()
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		os.Remove(tmp)
		return "", fmt.Errorf("checksum mismatch for %s: got %s, want %s", assetName(), got, want)
	}
	// make sure the new binary actually runs on this machine before swapping
	if out, err := quiet(exec.Command(tmp, "version")).Output(); err != nil || !strings.HasPrefix(string(out), "ttm ") {
		os.Remove(tmp)
		return "", fmt.Errorf("downloaded binary does not run: %v", err)
	}
	if runtime.GOOS == "windows" {
		os.Remove(target + ".old")
		if err := os.Rename(target, target+".old"); err != nil {
			os.Remove(tmp)
			return "", err
		}
	}
	if err := os.Rename(tmp, target); err != nil {
		if runtime.GOOS == "windows" {
			os.Rename(target+".old", target)
		}
		os.Remove(tmp)
		return "", err
	}
	return strings.TrimPrefix(rel.Tag, "v"), nil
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
	nv, err := selfUpdate(cfg, force)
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
	cfg := mustConfig()
	cfg.NoAutoUpdate = args[0] == "off"
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Println("✓ auto-update", args[0])
	return nil
}
