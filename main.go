// ttm - keeps Claude Code remote-control sessions alive on this computer,
// one per project folder, across reboots, crashes and network outages.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

var version = "dev" // set by release builds: -ldflags "-X main.version=1.2.3"

const usage = `ttm - keep Claude remote-control sessions alive, one per project folder

Setup (once per computer, after ` + "`claude auth login`" + `):
  ttm install [--prefix NAME] [--trust DIR]...   install, autostart, control session

Hosts:
  ttm add DIR [--name N] [--trust] [--terminal] [--spawn same-dir|worktree|session]
              [--capacity N] [--permission-mode MODE]
  ttm rm NAME                remove a host (its sessions go offline)
  ttm ls [--json]            list hosts and their status
  ttm start|stop|restart NAME|all
  ttm logs NAME [-n LINES] [-f]
  ttm adopt --list [--json]  Claude processes running outside TTM
  ttm adopt PID [--name N] [--yes]
                             take one over: a terminal session becomes a pinned,
                             attachable host; a remote-control server is restarted
                             under TTM (its sessions reconnect)
  ttm attach NAME [--view]   look into / type into a terminal or pinned session
  ttm attach --list [--json] hosts you can attach to
                             (Ctrl+] detaches; the session keeps running)
  ttm @PC attach NAME        same, on another computer
  ttm trust DIR              trust DIR and everything below it for Claude Code
  ttm sessions NAME|DIR [--json]
                             conversations saved on disk for that folder
  ttm resume NAME [ID|latest] [--as NEWNAME]
                             keep one conversation alive as its own host,
                             resumable after any outage (not just 4 hours)

Other computers (paired peer-to-peer, found via mDNS on the local network):
  ttm peers [--json]         this computer's id, paired and discovered computers
  ttm pair --accept          show a one-time code on this computer...
  ttm pair PC|HOST CODE      ...and enter it on the other one
  ttm @PC <command>          run any host command on a paired computer,
                             e.g. ttm @laptop ls, ttm @laptop add '~/code/x' --trust
  ttm @all ls                every computer at once
  ttm unpair PC              revoke a computer
  ttm peer addr PC HOST[:PORT]  address for a peer outside this network (VPN)
  ttm net [on [--port N] [--bind IP] | off]
                             accept remote commands (on after pairing)

Other:
  ttm update [--check]      update to the latest GitHub release (daemon also
                             checks every 6h; running sessions stay connected)
  ttm autoupdate on|off
  ttm doctor                 check claude, login, daemon, trust
  ttm daemon [--detach]      run the supervisor (normally started by the service)
  ttm uninstall              remove autostart (keeps config)
  ttm version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	if strings.HasPrefix(cmd, "@") && len(cmd) > 1 {
		if err := cmdRemote(cmd[1:], args); err != nil {
			fmt.Fprintln(os.Stderr, "ttm:", err)
			os.Exit(1)
		}
		return
	}
	switch cmd {
	case "_ctrlc": // internal (Windows): deliver Ctrl+C to another console
		pid, _ := strconv.Atoi(strings.Join(args, ""))
		if ctrlCHelper(pid) != nil {
			os.Exit(1)
		}
		return
	case "install":
		err = cmdInstall(args)
	case "uninstall":
		if len(args) > 0 {
			if args[0] == "-h" || args[0] == "--help" {
				fmt.Println("usage: ttm uninstall   removes autostart and stops the daemon (config and logs are kept)")
				return
			}
			err = fmt.Errorf("ttm uninstall takes no arguments (got %q)", args[0])
		} else if err = unregisterService(); err == nil {
			fmt.Println("autostart removed and daemon stopped; config kept in", configDir())
		}
	case "daemon":
		switch {
		case len(args) == 1 && args[0] == "--detach":
			var exe string
			if exe, err = os.Executable(); err == nil {
				err = detachDaemon(exe)
			}
		case len(args) == 0:
			err = runDaemon()
		default:
			err = errors.New("usage: ttm daemon [--detach]")
		}
	case "add":
		err = cmdAdd(args)
	case "rm", "remove":
		err = cmdRm(args)
	case "ls", "list", "status":
		err = cmdLs(args)
	case "start", "stop":
		err = cmdEnable(args, cmd == "start")
	case "restart":
		err = cmdRestart(args)
	case "logs", "log":
		err = cmdLogs(args)
	case "trust":
		err = cmdTrust(args)
	case "sessions":
		err = cmdSessions(args)
	case "resume":
		err = cmdResume(args)
	case "update":
		err = cmdUpdate(args)
	case "autoupdate":
		err = cmdAutoUpdate(args)
	case "adopt":
		err = cmdAdopt(args)
	case "attach":
		err = cmdAttach(args, "")
	case "peers":
		err = cmdPeers(args)
	case "pair":
		err = cmdPair(args)
	case "unpair":
		err = cmdUnpair(args)
	case "peer":
		err = cmdPeer(args)
	case "net":
		err = cmdNet(args)
	case "doctor":
		err = cmdDoctor()
	case "version", "--version", "-v":
		fmt.Println("ttm", version, runtime.GOOS+"/"+runtime.GOARCH)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ttm:", err)
		os.Exit(1)
	}
}

// parse lets flags appear before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) []string {
	fs.SetOutput(os.Stderr)
	var pos, rest []string
	for i, a := range args { // everything after "--" is positional
		if a == "--" {
			args, rest = args[:i], args[i+1:]
			break
		}
	}
	for {
		if err := fs.Parse(args); err != nil {
			os.Exit(2)
		}
		args = fs.Args()
		if len(args) == 0 {
			return append(pos, rest...)
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }

func defaultPrefix() string {
	h, _ := os.Hostname()
	h, _, _ = strings.Cut(h, ".")
	return strings.ToLower(sanitizeName(h))
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	prefix := fs.String("prefix", "", "name shown before every session (default: hostname)")
	var trusts multiFlag
	fs.Var(&trusts, "trust", "also trust this folder and everything below it (repeatable)")
	parse(fs, args)

	claude, err := exec.LookPath("claude")
	if err != nil {
		h, _ := os.UserHomeDir()
		for _, c := range []string{filepath.Join(h, ".local", "bin", "claude"), filepath.Join(h, ".local", "bin", "claude.exe"), filepath.Join(h, ".claude", "local", "claude")} {
			if _, e := os.Stat(c); e == nil {
				claude, err = c, nil
				break
			}
		}
		if err != nil {
			return fmt.Errorf("claude not found on PATH: install Claude Code and run `claude auth login` first")
		}
	}
	claude, _ = filepath.Abs(claude)

	bin := installedBinPath()
	if err := copySelf(bin); err != nil {
		return fmt.Errorf("copy ttm to %s: %w", bin, err)
	}
	fmt.Println("✓ installed", bin)
	if runtime.GOOS != "windows" && !onPath(filepath.Dir(bin)) {
		fmt.Printf("  ! %s is not on your PATH: add it (e.g. in ~/.profile) to run `ttm` without the full path\n", filepath.Dir(bin))
	}

	unlock := lockConfigCmd() // released right after saving, not across service setup
	defer unlock()
	cfg, err := loadConfig()
	if _, statErr := os.Stat(configPath()); os.IsNotExist(statErr) {
		cfg = &Config{}
	} else if err != nil {
		return fmt.Errorf("existing config is unreadable, not overwriting it: %w", err)
	}
	cfg.Claude = claude
	if *prefix != "" {
		cfg.Prefix = sanitizeName(*prefix)
	} else if cfg.Prefix == "" {
		cfg.Prefix = defaultPrefix()
	}
	// Services start with a minimal environment: give claude (and its tools) the user's PATH.
	path := os.Getenv("PATH")
	if !strings.Contains(path, filepath.Dir(bin)) {
		path = filepath.Dir(bin) + string(os.PathListSeparator) + path
	}
	if cfg.Env == nil {
		cfg.Env = map[string]string{}
	}
	cfg.Env["PATH"] = path

	if err := writeControlDir(bin); err != nil {
		return fmt.Errorf("control dir: %w", err)
	}
	if trustedBy(controlDir()) == "" {
		if err := trustDir(controlDir()); err != nil {
			return err
		}
	}
	if cfg.host("ttm") == nil {
		cfg.Hosts = append(cfg.Hosts, &Host{Name: "ttm", Dir: controlDir(), Mode: "server", Control: true})
	}
	if err := saveConfig(cfg); err != nil {
		return err
	}
	unlock()
	fmt.Println("✓ config", configPath(), "(prefix:", cfg.Prefix+")")
	fmt.Println("✓ control session", controlDir(), "→ appears in the app as", cfg.displayName(cfg.host("ttm")))

	for _, t := range trusts {
		d, err := absDir(t)
		if err != nil {
			return err
		}
		if err := trustDir(d); err != nil {
			return err
		}
		fmt.Println("✓ trusted", d, "and everything below it")
	}

	msg, err := registerService(bin, map[string]string{"PATH": path})
	if err != nil {
		return err
	}
	fmt.Println("✓ autostart:", msg)
	fmt.Println("\nOne-time check: if this computer has never used Remote Control, run `claude remote-control`")
	fmt.Println("once in any trusted folder and answer the \"Enable Remote Control?\" question, then Ctrl+C.")
	return nil
}

func mustConfig() *Config {
	c, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ttm:", err)
		os.Exit(1)
	}
	return c
}

func cmdAdd(args []string) error {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	name := fs.String("name", "", "host name (default: folder name)")
	trust := fs.Bool("trust", false, "trust the folder for Claude Code (needed if Claude never ran there)")
	spawn := fs.String("spawn", "", "server spawn mode: same-dir | worktree | session")
	capacity := fs.Int("capacity", 0, "max concurrent sessions (server mode)")
	perm := fs.String("permission-mode", "", "permission mode for sessions, e.g. acceptEdits, auto, plan")
	terminal := fs.Bool("terminal", false, "one interactive session in a hidden terminal you can `ttm attach` to (instead of a server for app-started sessions)")
	pos := parse(fs, args)
	if len(pos) != 1 {
		return errors.New("usage: ttm add DIR [--name N] [--trust]")
	}
	switch *spawn {
	case "", "same-dir", "worktree", "session":
	default:
		return fmt.Errorf("--spawn must be same-dir, worktree or session (not %q)", *spawn)
	}
	if *capacity < 0 || *capacity > 1000 {
		return fmt.Errorf("--capacity must be between 1 and 1000")
	}
	if *terminal && (*spawn != "" || *capacity != 0) {
		return errors.New("--spawn and --capacity apply to server hosts, not --terminal")
	}
	dir, err := absDir(pos[0])
	if err != nil {
		return err
	}
	defer lockConfigCmd()()
	cfg := mustConfig()
	n := *name
	if n == "" {
		n = filepath.Base(dir)
	}
	n = sanitizeName(n)
	if reservedName(n) {
		return fmt.Errorf("%q is a reserved name; pick another --name", n)
	}
	for _, h := range cfg.Hosts {
		if samePath(h.Dir, dir) && h.Mode == "server" && !*terminal {
			return fmt.Errorf("%s is already hosted as %q", dir, h.Name)
		}
	}
	if hostNameTaken(cfg, n) {
		return fmt.Errorf("a host named %q already exists (use --name)", n)
	}
	if *trust {
		if err := trustDir(dir); err != nil {
			return err
		}
		fmt.Println("✓ trusted", dir)
	} else if trustedBy(dir) == "" {
		return fmt.Errorf("%s is not trusted by Claude Code yet.\n  Re-run with --trust to trust it (lets its hooks/MCP servers/settings run), or `ttm trust` a parent folder once", dir)
	}
	mode := "server"
	if *terminal {
		mode = "session"
	}
	cfg.Hosts = append(cfg.Hosts, &Host{Name: n, Dir: dir, Mode: mode, Spawn: *spawn, Capacity: *capacity, PermissionMode: *perm})
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("✓ added %q → appears in the app as %s within a few seconds\n", n, cfg.displayName(cfg.host(n)))
	warnNoDaemon()
	return nil
}

func cmdRm(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: ttm rm NAME")
	}
	defer lockConfigCmd()()
	cfg := mustConfig()
	h := cfg.host(args[0])
	if h == nil {
		return fmt.Errorf("no host %q", args[0])
	}
	if h.Control {
		return errors.New("the control host can't be removed (use `ttm uninstall`)")
	}
	var keep []*Host
	for _, x := range cfg.Hosts {
		if x != h {
			keep = append(keep, x)
		}
	}
	cfg.Hosts = keep
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("✓ removed %q (its process stops within a few seconds)\n", h.Name)
	return nil
}

func selectHosts(cfg *Config, arg string) ([]*Host, error) {
	if arg == "all" {
		var hs []*Host
		for _, h := range cfg.Hosts {
			if !h.Control {
				hs = append(hs, h)
			}
		}
		return hs, nil
	}
	if h := cfg.host(arg); h != nil {
		return []*Host{h}, nil
	}
	return nil, fmt.Errorf("no host %q (see `ttm ls`)", arg)
}

func cmdEnable(args []string, on bool) error {
	if len(args) != 1 {
		return errors.New("usage: ttm start|stop NAME|all")
	}
	defer lockConfigCmd()()
	cfg := mustConfig()
	hs, err := selectHosts(cfg, args[0])
	if err != nil {
		return err
	}
	for _, h := range hs {
		if h.Control && !on {
			return errors.New("refusing to stop the control host; use `ttm uninstall` to stop TTM")
		}
		h.Disabled = !on
	}
	if err := saveConfig(cfg); err != nil {
		return err
	}
	verb := map[bool]string{true: "started", false: "stopped (stays stopped across reboots until `ttm start`)"}[on]
	for _, h := range hs {
		fmt.Printf("✓ %s %s\n", h.Name, verb)
	}
	warnNoDaemon()
	return nil
}

func cmdRestart(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: ttm restart NAME|all")
	}
	cfg := mustConfig()
	var hs []*Host
	if args[0] == "all" {
		hs = cfg.Hosts
	} else {
		var err error
		if hs, err = selectHosts(cfg, args[0]); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(requestDir(), 0o700); err != nil {
		return err
	}
	for _, h := range hs {
		if err := os.WriteFile(filepath.Join(requestDir(), h.Name+".restart"), nil, 0o600); err != nil {
			return fmt.Errorf("restart %s: %w", h.Name, err)
		}
		fmt.Printf("✓ restart requested for %s\n", h.Name)
	}
	warnNoDaemon()
	return nil
}

func warnNoDaemon() {
	if daemonPID() == 0 {
		fmt.Println("  ! the ttm daemon is not running: run `ttm install` (or `ttm daemon --detach`)")
	}
}

func cmdLs(args []string) error {
	cfg := mustConfig()
	st := loadState()
	if len(args) > 0 && args[0] == "--json" {
		out := []map[string]any{}
		for _, h := range cfg.Hosts {
			out = append(out, map[string]any{"host": h, "app_name": cfg.displayName(h), "state": st.Hosts[h.Name], "trusted_by": trustedBy(h.Dir)})
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	alive := daemonPID() != 0
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATUS\tUPTIME\tRESTARTS\tMODE\tDIR")
	for _, h := range cfg.Hosts {
		hs := st.Hosts[h.Name]
		status, up, restarts := "?", "-", "0"
		if hs != nil {
			status, restarts = hs.Status, fmt.Sprint(hs.Restarts)
			if hs.Status == "running" && !hs.Started.IsZero() {
				up = shortDur(time.Since(hs.Started))
			}
			if hs.Status == "backoff" {
				status = "retry in " + shortDur(time.Until(hs.NextTry))
			}
		}
		if h.Disabled {
			status = "stopped"
		}
		if !alive {
			status = "daemon down"
		}
		mode := h.Mode
		if h.Mode == "session" {
			mode = "terminal"
			if h.Session != "" {
				mode = "pinned:" + h.Session[:min(8, len(h.Session))]
			}
		}
		name := h.Name
		if h.Control {
			name += " (control)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", name, status, up, restarts, mode, h.Dir)
	}
	tw.Flush()
	for _, h := range cfg.Hosts {
		if hs := st.Hosts[h.Name]; hs != nil && hs.LastError != "" && hs.Status != "running" {
			fmt.Printf("  %s: %s\n", h.Name, hs.LastError)
		}
	}
	if !alive {
		fmt.Println("\n! daemon not running: `ttm install` or `ttm daemon --detach`")
	}
	return nil
}

func shortDur(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

func cmdLogs(args []string) error {
	fs := flag.NewFlagSet("logs", flag.ExitOnError)
	n := fs.Int("n", 40, "lines")
	follow := fs.Bool("f", false, "keep printing new output")
	pos := parse(fs, args)
	if len(pos) != 1 {
		return errors.New("usage: ttm logs NAME|daemon [-n LINES]")
	}
	if *n <= 0 {
		*n = 40
	}
	if *follow && os.Getenv("TTM_REMOTE_FROM") != "" {
		return errors.New("logs -f can't be used remotely; run it on that computer (or `ttm @PC logs NAME` repeatedly)")
	}
	var p string
	if pos[0] == "daemon" {
		p = daemonLog()
	} else {
		cfg := mustConfig()
		if cfg.host(pos[0]) == nil && !validLogName(pos[0]) {
			return fmt.Errorf("no host %q (see `ttm ls`)", pos[0])
		}
		p = hostLog(pos[0])
	}
	out := tailFile(p, *n)
	if out == "" && !*follow {
		return fmt.Errorf("no log at %s", p)
	}
	fmt.Println(out)
	if !*follow {
		return nil
	}
	st, _ := os.Stat(p)
	var off int64
	if st != nil {
		off = st.Size()
	}
	for {
		time.Sleep(500 * time.Millisecond)
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if st.Size() < off {
			off = 0 // rotated
		}
		if st.Size() > off {
			f, err := os.Open(p)
			if err != nil {
				continue
			}
			f.Seek(off, 0)
			b := make([]byte, st.Size()-off)
			nr, _ := io.ReadFull(f, b)
			f.Close()
			off += int64(nr)
			os.Stdout.WriteString(stripANSI(string(b[:nr])))
		}
	}
}

// validLogName: a removed host's log may still be read, but only plain names
// inside the log directory (never paths).
func validLogName(n string) bool {
	return n != "" && n == sanitizeName(n) && !strings.ContainsAny(n, `/\`) && n != "." && n != ".."
}

func cmdTrust(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: ttm trust DIR")
	}
	dir, err := absDir(args[0])
	if err != nil {
		return err
	}
	if by := trustedBy(dir); by != "" {
		fmt.Printf("✓ %s is already trusted (via %s)\n", dir, by)
		return nil
	}
	if err := trustDir(dir); err != nil {
		return err
	}
	fmt.Printf("✓ trusted %s and everything below it\n", dir)
	return nil
}

func dirFor(cfg *Config, arg string) (string, *Host, error) {
	if h := cfg.host(arg); h != nil {
		return h.Dir, h, nil
	}
	d, err := absDir(arg)
	return d, nil, err
}

func cmdSessions(args []string) error {
	args, asJSON := cutFlag(args, "--json")
	if len(args) != 1 {
		return errors.New("usage: ttm sessions NAME|DIR [--json]")
	}
	dir, _, err := dirFor(mustConfig(), args[0])
	if err != nil {
		return err
	}
	ts := transcriptsFor(dir, 20)
	if asJSON {
		type session struct {
			ID         string    `json:"id"`
			LastActive time.Time `json:"last_active"`
			Title      string    `json:"title"`
		}
		out := struct {
			Dir      string    `json:"dir"`
			Sessions []session `json:"sessions"`
		}{Dir: dir, Sessions: []session{}}
		for i, t := range ts {
			if i >= 20 {
				break
			}
			out.Sessions = append(out.Sessions, session{t.ID, t.Modified, t.Title})
		}
		return printJSON(out)
	}
	if len(ts) == 0 {
		fmt.Println("no saved conversations for", dir)
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SESSION ID\tLAST ACTIVE\tTITLE")
	for i, t := range ts {
		if i >= 20 {
			break
		}
		fmt.Fprintf(tw, "%s\t%s ago\t%s\n", t.ID, shortDur(time.Since(t.Modified)), t.Title)
	}
	tw.Flush()
	return nil
}

func cmdResume(args []string) error {
	fs := flag.NewFlagSet("resume", flag.ExitOnError)
	as := fs.String("as", "", "name for the new host (default: NAME-<id prefix>)")
	pos := parse(fs, args)
	if len(pos) < 1 || len(pos) > 2 {
		return errors.New("usage: ttm resume NAME|DIR [SESSION_ID|latest] [--as NEWNAME]")
	}
	defer lockConfigCmd()()
	cfg := mustConfig()
	dir, src, err := dirFor(cfg, pos[0])
	if err != nil {
		return err
	}
	ts := transcriptsFor(dir, 0) // ids only: no need to read titles
	if len(ts) == 0 {
		return fmt.Errorf("no saved conversations for %s", dir)
	}
	id := ts[0].ID
	if len(pos) == 2 && pos[1] != "latest" {
		id = ""
		for _, t := range ts {
			if strings.HasPrefix(t.ID, pos[1]) {
				id = t.ID
				break
			}
		}
		if id == "" {
			return fmt.Errorf("no conversation %q in %s (see `ttm sessions %s`)", pos[1], dir, pos[0])
		}
	}
	base := filepath.Base(dir)
	if src != nil {
		base = src.Name
	}
	n := *as
	if n == "" {
		n = base + "-" + id[:min(8, len(id))]
	}
	n = sanitizeName(n)
	if reservedName(n) {
		return fmt.Errorf("%q is a reserved name (use --as)", n)
	}
	if hostNameTaken(cfg, n) {
		return fmt.Errorf("host %q already exists (use --as)", n)
	}
	if trustedBy(dir) == "" {
		return fmt.Errorf("%s is not trusted: `ttm trust %s` first", dir, dir)
	}
	h := &Host{Name: n, Dir: dir, Mode: "session", Session: id}
	if src != nil {
		h.PermissionMode = src.PermissionMode
	}
	cfg.Hosts = append(cfg.Hosts, h)
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("✓ %q keeps conversation %s alive → appears in the app as %s\n", n, id, cfg.displayName(h))
	fmt.Println("  remove it with `ttm rm " + n + "` when you're done with that conversation")
	warnNoDaemon()
	return nil
}

func cmdDoctor() error {
	failed := 0
	ok := func(good bool, msg string) {
		mark := "✓"
		if !good {
			mark = "✗"
			failed++
		}
		fmt.Println(mark, msg)
	}
	defer func() {
		if failed > 0 {
			fmt.Fprintf(os.Stderr, "%d check(s) failed\n", failed)
			os.Exit(1)
		}
	}()
	cfg, err := loadConfig()
	ok(err == nil, "config "+configPath())
	if err != nil {
		return nil
	}
	ver, verr := quiet(exec.Command(cfg.Claude, "--version")).Output()
	ok(verr == nil, "claude "+cfg.Claude+" "+strings.TrimSpace(string(ver)))
	out, _ := quiet(exec.Command(cfg.Claude, "auth", "status")).Output()
	var auth struct {
		LoggedIn   bool   `json:"loggedIn"`
		AuthMethod string `json:"authMethod"`
	}
	json.Unmarshal(out, &auth)
	ok(auth.LoggedIn && auth.AuthMethod == "claude.ai", fmt.Sprintf("claude login: logged in=%v, method=%s (remote control needs claude.ai)", auth.LoggedIn, auth.AuthMethod))
	pid := daemonPID()
	ok(pid != 0, map[bool]string{true: fmt.Sprintf("daemon (pid %d)", pid), false: "daemon"}[pid > 0])
	if rel, err := latestRelease(cfg.repo()); err != nil {
		ok(false, "update check: "+err.Error())
	} else {
		ok(!newer(rel.Tag, version), fmt.Sprintf("ttm %s (latest %s, auto-update %s)", version, strings.TrimPrefix(rel.Tag, "v"), map[bool]string{true: "off", false: "on"}[cfg.NoAutoUpdate]))
	}
	for _, h := range cfg.Hosts {
		by := trustedBy(h.Dir)
		ok(by != "", fmt.Sprintf("host %s: %s trusted%s", h.Name, h.Dir, map[bool]string{true: " via " + by, false: ": NO — `ttm trust " + h.Dir + "`"}[by != ""]))
	}
	logs, _ := filepath.Glob(filepath.Join(logDir(), "*.log"))
	for _, f := range logs {
		if s := tailFile(f, 200); strings.Contains(s, "sign-in ends") {
			fmt.Println("! " + filepath.Base(f) + " mentions the sign-in expiring: run `claude auth login` on this computer soon")
			break
		}
	}
	return nil
}

func onPath(dir string) bool {
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if filepath.Clean(p) == filepath.Clean(dir) {
			return true
		}
	}
	return false
}

// printJSON writes v as indented JSON (the --json output of listing commands).
func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

// cutFlag removes every occurrence of flag from args and reports whether it was there.
func cutFlag(args []string, flag string) ([]string, bool) {
	var out []string
	found := false
	for _, a := range args {
		if a == flag {
			found = true
		} else {
			out = append(out, a)
		}
	}
	return out, found
}
