package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Host is one directory that TTM keeps a Claude remote-control process alive in.
type Host struct {
	Name string `json:"name"`
	Dir  string `json:"dir"`
	// Mode "server": `claude remote-control` (app can spawn many sessions in Dir).
	// Mode "session": one interactive `claude --resume/--continue --remote-control`
	// held in a background PTY; survives any outage as long as the transcript exists.
	Mode           string `json:"mode"`
	Session        string `json:"session,omitempty"` // session mode: transcript id, or "" = --continue
	Spawn          string `json:"spawn,omitempty"`   // server mode: same-dir | worktree | session
	Capacity       int    `json:"capacity,omitempty"`
	PermissionMode string `json:"permission_mode,omitempty"`
	Disabled       bool   `json:"disabled,omitempty"`
	Control        bool   `json:"control,omitempty"` // the built-in TTM control host
}

type Config struct {
	Claude       string            `json:"claude"`                   // absolute path to the claude binary
	Prefix       string            `json:"prefix"`                   // shown before every session name, default: hostname
	Env          map[string]string `json:"env,omitempty"`            // extra env for children (PATH captured at install)
	UpdateRepo   string            `json:"update_repo,omitempty"`    // GitHub owner/repo for self-update (default KilianSen/ttm)
	NoAutoUpdate bool              `json:"no_auto_update,omitempty"` // daemon checks releases every 6h unless set
	Net          NetConfig         `json:"net"`                      // peer-to-peer remote management (off until pairing)
	Peers        []*Peer           `json:"peers,omitempty"`          // paired computers allowed to manage this one
	Hosts        []*Host           `json:"hosts"`
}

func configDir() string {
	if d := os.Getenv("TTM_HOME"); d != "" {
		return d
	}
	d, err := os.UserConfigDir()
	if err != nil {
		h, _ := os.UserHomeDir()
		d = filepath.Join(h, ".config")
	}
	return filepath.Join(d, "ttm")
}

func configPath() string      { return filepath.Join(configDir(), "config.json") }
func stateDir() string        { return filepath.Join(configDir(), "state") }
func logDir() string          { return filepath.Join(configDir(), "logs") }
func controlDir() string      { return filepath.Join(configDir(), "control") }
func statePath() string       { return filepath.Join(stateDir(), "state.json") }
func pidPath() string         { return filepath.Join(stateDir(), "daemon.pid") }
func requestDir() string      { return filepath.Join(stateDir(), "requests") }
func daemonLog() string       { return filepath.Join(logDir(), "daemon.log") }
func hostLog(n string) string { return filepath.Join(logDir(), n+".log") }

func loadConfig() (*Config, error) {
	b, err := os.ReadFile(configPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("ttm is not installed yet: run `ttm install`")
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", configPath(), err)
	}
	return &c, nil
}

func saveConfig(c *Config) error {
	sort.SliceStable(c.Hosts, func(i, j int) bool {
		if c.Hosts[i].Control != c.Hosts[j].Control {
			return c.Hosts[i].Control
		}
		return c.Hosts[i].Name < c.Hosts[j].Name
	})
	b, _ := json.MarshalIndent(c, "", "  ")
	return writeFileAtomic(configPath(), b, 0o600)
}

func (c *Config) host(name string) *Host {
	for _, h := range c.Hosts {
		if h.Name == name {
			return h
		}
	}
	return nil
}

func (c *Config) displayName(h *Host) string {
	if h.Control {
		return c.Prefix + " · TTM"
	}
	return c.Prefix + "/" + h.Name
}

var nameRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitizeName(s string) string {
	s = strings.Trim(nameRe.ReplaceAllString(s, "-"), "-.")
	if s == "" {
		s = "project"
	}
	return s
}

// reservedName: names with a meaning of their own on the command line or on disk.
func reservedName(n string) bool {
	switch strings.ToLower(n) {
	case "ttm", "daemon", "all", "_daemon", "launchd", "project":
		return n != "project" // "project" is only the fallback, still allowed
	}
	return strings.HasPrefix(n, "_")
}

func writeFileAtomic(path string, b []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if _, err := f.Write(b); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil { // contents on disk before the rename
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	os.Chmod(tmp, perm)
	for i := 0; ; i++ {
		err = os.Rename(tmp, path)
		if err == nil || i >= 10 {
			break
		}
		time.Sleep(50 * time.Millisecond) // Windows: target briefly open elsewhere
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// ---- runtime state, written by the daemon, read by the CLI ----

type HostState struct {
	Status    string    `json:"status"` // running | backoff | stopped | error | disabled
	PID       int       `json:"pid,omitempty"`
	Started   time.Time `json:"started,omitempty"`
	Restarts  int       `json:"restarts"`
	LastExit  string    `json:"last_exit,omitempty"`
	LastError string    `json:"last_error,omitempty"`
	NextTry   time.Time `json:"next_try,omitempty"`
	Spec      string    `json:"spec,omitempty"` // what the running process was started with
}

type State struct {
	DaemonPID int                   `json:"daemon_pid"`
	Updated   time.Time             `json:"updated"`
	Hosts     map[string]*HostState `json:"hosts"`
}

func loadState() *State {
	var s State
	b, err := os.ReadFile(statePath())
	if err == nil {
		json.Unmarshal(b, &s)
	}
	if s.Hosts == nil {
		s.Hosts = map[string]*HostState{}
	}
	return &s
}

func absDir(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) { // not ~user
		h, _ := os.UserHomeDir()
		p = filepath.Join(h, p[1:])
	}
	p, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	st, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s is not a directory", p)
	}
	return p, nil
}
