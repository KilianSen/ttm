package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const serviceLabel = "com.ttm.daemon"

// systemdEscape: systemd expands %-specifiers in unit values; keep them literal.
func systemdEscape(s string) string { return strings.ReplaceAll(s, "%", "%%") }

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// installedBinPath: where `ttm install` copies itself.
func installedBinPath() string {
	h, _ := os.UserHomeDir()
	if runtime.GOOS == "windows" {
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			base = filepath.Join(h, "AppData", "Local")
		}
		return filepath.Join(base, "Programs", "ttm", "ttm.exe")
	}
	return filepath.Join(h, ".local", "bin", "ttm")
}

func copySelf(dst string) error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	if s, _ := filepath.EvalSymlinks(src); s != "" {
		src = s
	}
	if d, _ := filepath.EvalSymlinks(dst); d == src {
		return nil
	}
	os.MkdirAll(filepath.Dir(dst), 0o755)
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(dst), ".ttm-install-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	defer os.Remove(tmp) // no-op once renamed into place
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		os.Remove(tmp)
		return err
	}
	return replaceBinary(tmp, dst)
}

// ---- service registration ----

func registerService(bin string, env map[string]string) (string, error) {
	switch runtime.GOOS {
	case "linux":
		return registerSystemd(bin, env)
	case "darwin":
		return registerLaunchd(bin, env)
	case "windows":
		return registerWindows(bin)
	}
	return "", fmt.Errorf("unsupported OS %s", runtime.GOOS)
}

func registerSystemd(bin string, env map[string]string) (string, error) {
	if exec.Command("systemctl", "--user", "show-environment").Run() != nil {
		return registerCron(bin)
	}
	h, _ := os.UserHomeDir()
	unit := filepath.Join(h, ".config", "systemd", "user", "ttm.service")
	var envLines strings.Builder
	for k, v := range env {
		fmt.Fprintf(&envLines, "Environment=%s\n", systemdEscape(strconv.Quote(k+"="+v)))
	}
	content := fmt.Sprintf(`[Unit]
Description=TTM - keeps Claude remote-control sessions alive
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s daemon
Restart=always
RestartSec=5
# Signal only the daemon: it stops its claude children gracefully on shutdown,
# and leaves them running across a self-update so the new version adopts them.
KillMode=process
TimeoutStopSec=40
%s
[Install]
WantedBy=default.target
`, systemdEscape(strconv.Quote(bin)), envLines.String())
	if err := writeFileAtomic(unit, []byte(content), 0o644); err != nil {
		return "", err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "ttm.service"}, {"restart", "ttm.service"}} {
		if out, err := exec.Command("systemctl", append([]string{"--user"}, args...)...).CombinedOutput(); err != nil {
			return "", fmt.Errorf("systemctl --user %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	msg := "systemd user service ttm.service (enabled, running)"
	// Without lingering, user services only start once you log in.
	u, err := user.Current()
	if err != nil {
		return msg + "\n  ! could not look up your user name to enable linger: " + err.Error(), nil
	}
	if out, _ := exec.Command("loginctl", "show-user", u.Username, "-p", "Linger").Output(); !strings.Contains(string(out), "yes") {
		if exec.Command("loginctl", "enable-linger", u.Username).Run() == nil {
			msg += "; enabled linger so it starts at boot without logging in"
		} else {
			msg += "\n  ! could not enable linger: it will start at login, not at boot. To fix: sudo loginctl enable-linger " + u.Username
		}
	}
	return msg, nil
}

func registerCron(bin string) (string, error) {
	line := "@reboot " + shellQuote(bin) + " daemon >/dev/null 2>&1 # ttm-autostart"
	cur, _ := exec.Command("crontab", "-l").Output()
	if !strings.Contains(string(cur), "# ttm-autostart") {
		c := exec.Command("crontab", "-")
		c.Stdin = strings.NewReader(strings.TrimRight(string(cur), "\n") + "\n" + line + "\n")
		if out, err := c.CombinedOutput(); err != nil {
			return "", fmt.Errorf("no systemd user session and crontab failed: %v: %s", err, out)
		}
	}
	if err := restartDetached(bin); err != nil {
		return "", err
	}
	return "crontab @reboot entry (no systemd user session available)", nil
}

func launchdPlist() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, "Library", "LaunchAgents", serviceLabel+".plist")
}

func registerLaunchd(bin string, env map[string]string) (string, error) {
	var envXML strings.Builder
	for k, v := range env {
		fmt.Fprintf(&envXML, "\t\t<key>%s</key><string>%s</string>\n", xmlEsc(k), xmlEsc(v))
	}
	content := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>%s</string>
	<key>ProgramArguments</key><array><string>%s</string><string>daemon</string></array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>ExitTimeOut</key><integer>40</integer>
	<key>StandardErrorPath</key><string>%s</string>
	<key>EnvironmentVariables</key>
	<dict>
%s	</dict>
</dict>
</plist>
`, serviceLabel, xmlEsc(bin), xmlEsc(filepath.Join(logDir(), "launchd.err")), envXML.String())
	os.MkdirAll(logDir(), 0o700) // launchd won't create the folder for StandardErrorPath
	if err := writeFileAtomic(launchdPlist(), []byte(content), 0o644); err != nil {
		return "", err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	exec.Command("launchctl", "bootout", domain+"/"+serviceLabel).Run()
	// bootout sends SIGTERM; stopping the hosts can take a while: let the old
	// daemon release its lock before launchd starts the new one
	if err := waitDaemonGone(45 * time.Second); err != nil {
		return "", err
	}
	if out, err := exec.Command("launchctl", "bootstrap", domain, launchdPlist()).CombinedOutput(); err != nil {
		return "", fmt.Errorf("launchctl bootstrap: %v: %s", err, out)
	}
	return "LaunchAgent " + serviceLabel + " (starts at login; for unattended reboots enable automatic login)", nil
}

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// Windows: a per-user Run entry (HKCU\...\CurrentVersion\Run). Unlike a logon
// scheduled task it needs no admin rights.
func registerWindows(bin string) (string, error) {
	if err := setRunEntry(`"` + bin + `" daemon --detach`); err != nil {
		return "", fmt.Errorf("autostart registry entry: %w", err)
	}
	if err := restartDetached(bin); err != nil {
		return "", err
	}
	if err := addToUserPath(filepath.Dir(bin)); err != nil {
		fmt.Println("  ! could not add", filepath.Dir(bin), "to your PATH:", err)
	}
	return "starts at sign-in (HKCU Run entry \"TTM\"); for unattended reboots enable automatic sign-in", nil
}

func unregisterService() error {
	switch runtime.GOOS {
	case "linux":
		exec.Command("systemctl", "--user", "disable", "--now", "ttm.service").Run()
		h, _ := os.UserHomeDir()
		os.Remove(filepath.Join(h, ".config", "systemd", "user", "ttm.service"))
		exec.Command("systemctl", "--user", "daemon-reload").Run()
		if cur, err := exec.Command("crontab", "-l").Output(); err == nil && strings.Contains(string(cur), "# ttm-autostart") {
			var keep []string
			for _, l := range strings.Split(strings.TrimRight(string(cur), "\n"), "\n") {
				if !strings.Contains(l, "# ttm-autostart") {
					keep = append(keep, l)
				}
			}
			c := exec.Command("crontab", "-")
			c.Stdin = strings.NewReader(strings.Join(keep, "\n") + "\n")
			c.Run()
		}
	case "darwin":
		exec.Command("launchctl", "bootout", "gui/"+strconv.Itoa(os.Getuid())+"/"+serviceLabel).Run()
		os.Remove(launchdPlist())
	case "windows":
		removeRunEntry()
	}
	return stopDaemonAndWait()
}

// stopDaemonAndWait asks a running daemon to shut down (it stops its sessions gracefully).
func stopDaemonAndWait() error {
	if daemonPID() == 0 {
		return nil
	}
	os.MkdirAll(requestDir(), 0o700)
	stopFile := filepath.Join(requestDir(), "_daemon.stop")
	if err := os.WriteFile(stopFile, nil, 0o600); err != nil {
		return err
	}
	defer os.Remove(stopFile) // never leave it for the next daemon
	return waitDaemonGone(60 * time.Second)
}

func waitDaemonGone(limit time.Duration) error {
	for deadline := time.Now().Add(limit); daemonPID() != 0; time.Sleep(250 * time.Millisecond) {
		if time.Now().After(deadline) {
			return fmt.Errorf("the ttm daemon (pid %d) did not stop within %v", daemonPIDFile(), limit)
		}
	}
	return nil
}

func restartDetached(bin string) error {
	if err := stopDaemonAndWait(); err != nil {
		return err
	}
	return detachDaemon(bin)
}

// ---- the control host: a Claude session that manages TTM from the app ----

func writeControlDir(bin string) error {
	dir := controlDir()
	if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o700); err != nil {
		return err
	}
	q := bin
	if strings.ContainsAny(q, " ") {
		q = `"` + q + `"`
	}
	md := strings.ReplaceAll(controlMD, "TTM_BIN", q)
	md = strings.ReplaceAll(md, "TTM_OS", runtime.GOOS)
	if err := os.WriteFile(filepath.Join(dir, "CLAUDE.md"), []byte(md), 0o600); err != nil {
		return err
	}
	// Only read-only commands run without asking. Anything that changes this or
	// another computer (add, trust, rm, adopt, pair, @PC ...) shows a permission
	// prompt in the app, so a confused or prompt-injected session can't act alone.
	var allow []string
	for _, prog := range []string{"ttm", filepath.ToSlash(bin)} {
		for _, sub := range []string{"ls", "logs", "sessions", "peers", "doctor", "version", "adopt --list", "attach --list", "update --check"} {
			allow = append(allow, fmt.Sprintf("Bash(%s %s:*)", prog, sub))
		}
	}
	b, err := json.MarshalIndent(map[string]any{"permissions": map[string]any{"allow": allow}}, "", "  ")
	if err != nil {
		return err
	}
	settings := string(b) + "\n"
	return os.WriteFile(filepath.Join(dir, ".claude", "settings.json"), []byte(settings), 0o600)
}

const controlMD = `# TTM control session

You are running inside the TTM control session on this computer (OS: TTM_OS).
The user talks to you from the Claude app to manage which project folders on THIS
computer have a Claude remote-control session running. Use the ` + "`ttm`" + ` CLI for
everything (full path: ` + "`TTM_BIN`" + `). Do not edit TTM's config files by hand.

## Commands

| Goal | Command |
|---|---|
| What is running | ` + "`ttm ls`" + ` |
| Host a folder (app can open new sessions there) | ` + "`ttm add <dir> [--name NAME]`" + ` |
| Same, for a folder never opened with Claude before | ` + "`ttm add <dir> --trust`" + ` |
| Trust a folder (and all below it) | ` + "`ttm trust <dir>`" + ` |
| Remove / stop / start / restart | ` + "`ttm rm NAME`" + `, ` + "`ttm stop NAME`" + `, ` + "`ttm start NAME`" + `, ` + "`ttm restart NAME`" + ` |
| Why did it fail | ` + "`ttm logs NAME`" + ` |
| Old conversations in a host's folder | ` + "`ttm sessions NAME`" + ` |
| Bring back a conversation (any age) as its own session | ` + "`ttm resume NAME [SESSION_ID|latest]`" + ` |
| One interactive session the user can also attach to from a terminal | ` + "`ttm add <dir> --terminal`" + ` |
| Claude processes started outside TTM / take one over | ` + "`ttm adopt --list`" + `, ` + "`ttm adopt PID --yes`" + ` (only with the user's OK: a terminal session closes where it runs) |
| Health check (login, daemon, trust) | ` + "`ttm doctor`" + ` |
| Update TTM now / check | ` + "`ttm update`" + `, ` + "`ttm update --check`" + ` (sessions stay connected) |

## Other computers

Paired computers can be managed from here with ` + "`ttm @PC <command>`" + `, e.g.
` + "`ttm @laptop ls`" + `, ` + "`ttm @laptop add '~/code/shop' --trust`" + `, ` + "`ttm @all ls`" + `.
` + "`ttm peers`" + ` lists them (and unpaired TTM computers on this network).
Quote paths starting with ~ so they resolve on the TARGET computer.
Pairing: ` + "`ttm pair --accept`" + ` on one computer shows a code; ` + "`ttm pair <pc> <code>`" + `
on the other completes it. To pair the user's phone (TTM iOS app), run
` + "`ttm pair --accept --no-qr`" + ` and give the user the ` + "`ttm://pair?...`" + ` link it prints:
tapping it on the phone opens the app. Only pair or unpair when the user asks. When the user
names another computer, use ` + "`@`" + `; otherwise commands act on this computer.

Hosts appear in the app as ` + "`<computer>/<name>`" + `. After ` + "`ttm add`" + ` the new entry
shows up within a few seconds.

Note: ` + "`ttm attach`" + ` needs a real keyboard/terminal, so you can't use it yourself; tell
the user to run ` + "`ttm attach NAME`" + ` (or ` + "`ttm @PC attach NAME`" + `) in their own terminal.
To see what a terminal/pinned session is doing, use ` + "`ttm logs NAME`" + `.

Read-only commands (ls, logs, sessions, peers, doctor, version, adopt --list,
update --check) run without asking; anything that changes a computer shows the user
a permission prompt in the app. That's intended: say what you're about to do first.

## Rules

- Only use ` + "`--trust`" + ` / ` + "`ttm trust`" + ` when the user asked for that folder to be trusted,
  or clearly asked to host a folder they own. Trusting lets that folder's hooks,
  MCP servers and settings run. Never trust home directories or system folders
  unless the user names them explicitly.
- To find a folder, list or search the filesystem first (e.g. "my api project" ->
  look under ~/code, ~/projects, ~/src) and confirm the path if it is ambiguous.
- Never ` + "`ttm rm`" + ` or ` + "`ttm stop`" + ` the control host (named ` + "`ttm`" + `): it is this session.
- Keep answers short: the user is usually on a phone.
`
