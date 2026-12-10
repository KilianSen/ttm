package main

// ttm adopt: take Claude processes that were started outside TTM under its control.
//
//   - interactive sessions (claude in someone's terminal): their conversation becomes
//     a pinned host (claude --resume ID --remote-control in a hidden, attachable
//     terminal); the original process is asked to exit first, because two processes
//     writing one conversation would conflict.
//   - remote-control servers (claude remote-control / claude rc): stopped gracefully
//     ("environment preserved") and restarted by TTM in the same folder, so their
//     sessions reconnect.
//
// Discovery uses Claude Code's registry of running instances (<config>/sessions/<pid>.json:
// pid, sessionId, cwd, kind, name) plus the process table for servers. The *.key files
// in that directory hold tokens and are never read.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
)

type claudeProc struct {
	PID       int    `json:"pid"`
	SessionID string `json:"sessionId"`
	Cwd       string `json:"cwd"`
	Kind      string `json:"kind"`
	Entry     string `json:"entrypoint"`
	Name      string `json:"name"`
	Bridge    string `json:"bridgeSessionId"`
	StartedMS int64  `json:"startedAt"`
}

type adoptable struct {
	PID      int
	Kind     string // "terminal" | "server"
	Dir      string
	Name     string
	Session  string // terminal: conversation id
	Started  time.Time
	Children []claudeProc // server: sessions it spawned
	Args     string
}

func claudeSessionsDir() string {
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return filepath.Join(d, "sessions")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".claude", "sessions")
}

func readClaudeRegistry() []claudeProc {
	files, _ := filepath.Glob(filepath.Join(claudeSessionsDir(), "*.json")) // never *.key
	var out []claudeProc
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var p claudeProc
		if json.Unmarshal(b, &p) != nil || p.PID <= 0 {
			continue
		}
		if procAlive(p.PID) && procLooksLikeClaude(p.PID) {
			out = append(out, p)
		}
	}
	return out
}

// managedPIDs: processes TTM already runs (and everything below them), plus the
// chain of processes that invoked this ttm (so a session never adopts itself).
func excludedPIDs(procs []procEntry) map[int]bool {
	ex := map[int]bool{}
	st := loadState()
	for _, hs := range st.Hosts {
		if hs.PID > 0 {
			ex[hs.PID] = true
		}
	}
	parent := map[int]int{}
	for _, p := range procs {
		parent[p.PID] = p.PPID
	}
	// descendants of managed processes
	for changed := true; changed; {
		changed = false
		for _, p := range procs {
			if !ex[p.PID] && ex[p.PPID] {
				ex[p.PID] = true
				changed = true
			}
		}
	}
	// ancestors of this process
	for pid, i := os.Getpid(), 0; pid > 1 && i < 64; i++ {
		ex[pid] = true
		pid = parent[pid]
	}
	return ex
}

// isServerArgs recognises `claude remote-control` / `claude rc`, also when started
// through a wrapper such as `node /path/to/claude/cli.js rc`.
func isServerArgs(args string) bool {
	f := strings.Fields(args)
	sawClaude := false
	for i := 0; i < len(f); i++ {
		a := f[i]
		if !sawClaude {
			l := strings.ToLower(a)
			sawClaude = strings.Contains(strings.ToLower(filepath.Base(a)), "claude") || strings.Contains(l, "/claude") || strings.Contains(l, `\claude`)
			continue
		}
		switch {
		case a == "--" || a == "-p" || a == "--print":
			return false // the rest is a prompt: claude -p "fix rc bug"
		case strings.HasPrefix(a, "-"):
			if claudeValueFlags[a] {
				i++ // skip its value: claude --name rc
			}
		case strings.HasSuffix(a, ".js") || strings.HasSuffix(a, ".mjs"):
			// node wrapper: node …/claude/cli.js rc
		default:
			return a == "remote-control" || a == "rc" // the first positional is the subcommand
		}
	}
	return false
}

// claudeValueFlags: global claude flags that take a separate value.
var claudeValueFlags = map[string]bool{"--name": true, "-n": true, "--model": true, "--resume": true, "-r": true,
	"--permission-mode": true, "--session-id": true, "--settings": true, "--add-dir": true, "--agent": true,
	"--agents": true, "--append-system-prompt": true, "--system-prompt": true, "--allowedTools": true,
	"--allowed-tools": true, "--disallowedTools": true, "--disallowed-tools": true, "--mcp-config": true,
	"--output-format": true, "--input-format": true, "--fallback-model": true, "--remote-control": true,
	"--spawn": true, "--capacity": true, "--setting-sources": true, "--plugin-dir": true}

// hostNameTaken: is name used already (case-insensitively on Windows, where
// log files and the like would collide)?
func hostNameTaken(c *Config, name string) bool {
	for _, x := range c.Hosts {
		if x.Name == name || (runtime.GOOS == "windows" && strings.EqualFold(x.Name, name)) {
			return true
		}
	}
	return false
}

// samePath compares folders the way the OS does (case-insensitive on Windows).
func samePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// flagValue reads --name value or --name=value from a command line.
func flagValue(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
	}
	return ""
}

func findAdoptable() []adoptable {
	procs := listProcs()
	ex := excludedPIDs(procs)
	byPID := map[int]procEntry{}
	for _, p := range procs {
		byPID[p.PID] = p
	}
	servers := map[int]*adoptable{}
	addServer := func(pid int) *adoptable {
		if s := servers[pid]; s != nil {
			return s
		}
		s := &adoptable{PID: pid, Kind: "server", Dir: procCwd(pid), Args: byPID[pid].Args}
		servers[pid] = s
		return s
	}
	for _, p := range procs { // servers visible in the process table (Linux/macOS)
		if !ex[p.PID] && isServerArgs(p.Args) {
			addServer(p.PID)
		}
	}
	var out []adoptable
	for _, c := range readClaudeRegistry() {
		if ex[c.PID] {
			continue
		}
		pp := byPID[c.PID].PPID
		if s := servers[pp]; s != nil || (c.Entry == "sdk-cli" && pp > 1 && !ex[pp] && procLooksLikeClaude(pp)) {
			s = addServer(pp)
			s.Children = append(s.Children, c)
			if s.Dir == "" {
				s.Dir = c.Cwd
			}
			continue
		}
		if c.Kind != "interactive" {
			continue
		}
		delete(servers, c.PID) // registered as an interactive session: not a server, never listed twice
		var started time.Time
		if c.StartedMS > 0 {
			started = time.UnixMilli(c.StartedMS)
		}
		out = append(out, adoptable{PID: c.PID, Kind: "terminal", Dir: c.Cwd, Name: c.Name, Session: c.SessionID,
			Started: started})
	}
	for _, s := range servers {
		if s.Dir == "" {
			continue // can't tell where it runs (Windows, no sessions open)
		}
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

func cmdAdopt(args []string) error {
	list, yes, asJSON := false, false, false
	var name, target string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--list" || a == "-l":
			list = true
		case a == "--json":
			asJSON = true
		case a == "--yes" || a == "-y":
			yes = true
		case a == "--name" && i+1 < len(args):
			i++
			name = args[i]
		case strings.HasPrefix(a, "--name="):
			name = strings.TrimPrefix(a, "--name=")
		case !strings.HasPrefix(a, "-") && target == "":
			target = a
		default:
			return errors.New("usage: ttm adopt --list [--json]   |   ttm adopt PID [--name N] [--yes]")
		}
	}
	found := findAdoptable()
	if asJSON && !list && target != "" {
		return errors.New("--json goes with --list")
	}
	if list || target == "" {
		if asJSON {
			type child struct {
				PID     int    `json:"pid"`
				Session string `json:"session"`
				Dir     string `json:"dir"`
				Name    string `json:"name,omitempty"`
			}
			type entry struct {
				PID      int       `json:"pid"`
				Kind     string    `json:"kind"` // terminal | server
				Dir      string    `json:"dir"`
				Name     string    `json:"name,omitempty"`
				Session  string    `json:"session,omitempty"`
				Started  time.Time `json:"started,omitzero"`
				Children []child   `json:"sessions,omitempty"` // server: sessions it spawned
			}
			out := []entry{}
			for _, a := range found {
				e := entry{PID: a.PID, Kind: a.Kind, Dir: a.Dir, Name: a.Name, Session: a.Session, Started: a.Started}
				for _, c := range a.Children {
					e.Children = append(e.Children, child{c.PID, c.SessionID, c.Cwd, c.Name})
				}
				out = append(out, e)
			}
			return printJSON(out)
		}
		if len(found) == 0 {
			fmt.Println("no Claude processes outside TTM found")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "PID\tKIND\tNAME\tDIR\tRUNNING\tADOPTING DOES")
		for _, a := range found {
			up, does := "-", ""
			if !a.Started.IsZero() {
				up = shortDur(time.Since(a.Started))
			}
			n := a.Name
			if a.Kind == "terminal" {
				does = "pin conversation " + a.Session[:min(8, len(a.Session))] + "; its terminal's claude exits"
			} else {
				does = fmt.Sprintf("restart under TTM; %d open session(s) reconnect", len(a.Children))
				n = "(server)"
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n", a.PID, a.Kind, n, a.Dir, up, does)
		}
		tw.Flush()
		if target == "" {
			fmt.Println("\nadopt one with: ttm adopt PID [--name N]")
		}
		return nil
	}

	pid, err := strconv.Atoi(target)
	if err != nil {
		return errors.New("adopt takes a PID from `ttm adopt --list`")
	}
	var a *adoptable
	for i := range found {
		if found[i].PID == pid {
			a = &found[i]
		}
	}
	if a == nil {
		return fmt.Errorf("pid %d is not an adoptable Claude process (see `ttm adopt --list`)", pid)
	}
	var cfg *Config
	cfg = mustConfig()
	n := name
	if n == "" {
		n = filepath.Base(a.Dir)
		if a.Kind == "terminal" && a.Name != "" {
			n = a.Name
		}
	}
	n = sanitizeName(n)
	if reservedName(n) {
		return fmt.Errorf("%q is a reserved name; use --name", n)
	}
	if hostNameTaken(cfg, n) {
		return fmt.Errorf("a host named %q already exists (use --name)", n)
	}
	if d, err := absDir(a.Dir); err == nil {
		a.Dir = d // same spelling as hosts added with `ttm add`
	} else {
		return fmt.Errorf("pid %d runs in %s, which is not accessible: %v", pid, a.Dir, err)
	}
	for _, x := range cfg.Hosts {
		if a.Kind == "server" && x.Mode == "server" && samePath(x.Dir, a.Dir) {
			return fmt.Errorf("%s is already hosted by TTM as %q; stop pid %d instead of adopting it", a.Dir, x.Name, pid)
		}
	}
	if a.Kind == "terminal" {
		if a.Session == "" {
			return fmt.Errorf("pid %d has no conversation id yet; send it a message first", pid)
		}
		for _, x := range cfg.Hosts {
			if x.Session == a.Session {
				return fmt.Errorf("its conversation is already pinned by TTM as %q", x.Name)
			}
		}
	}
	if trustedBy(a.Dir) == "" {
		return fmt.Errorf("%s is not trusted (unexpected for a folder Claude runs in): `ttm trust %s` first", a.Dir, a.Dir)
	}

	if a.Kind == "terminal" && !yes {
		if os.Getenv("TTM_REMOTE_FROM") != "" || !isTTY() {
			return fmt.Errorf("pid %d is Claude running in someone's terminal; adopting closes it there. Re-run with --yes to confirm", pid)
		}
		fmt.Printf("Claude (pid %d) in %s will exit in its terminal and continue under TTM as %q. Continue? [y/N] ", pid, a.Dir, n)
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ans)), "y") {
			return errors.New("cancelled")
		}
	}

	// the user may have taken a while to confirm: make sure it's still the same process
	if !procAlive(pid) || !procLooksLikeClaude(pid) {
		return fmt.Errorf("pid %d is no longer the Claude process that was listed; nothing done", pid)
	}
	h := &Host{Name: n, Dir: a.Dir}
	if a.Kind == "terminal" {
		h.Mode, h.Session = "session", a.Session
		fmt.Printf("… asking pid %d to exit\n", pid)
		procTerminate(pid, stopGrace)
	} else {
		h.Mode = "server"
		f := strings.Fields(a.Args)
		h.Spawn = flagValue(f, "--spawn")
		h.PermissionMode = flagValue(f, "--permission-mode")
		h.Capacity, _ = strconv.Atoi(flagValue(f, "--capacity"))
		fmt.Printf("… stopping server pid %d gracefully (its sessions are preserved)\n", pid)
		procStop(pid, stopGrace)
	}
	for i := 0; i < 20 && procAlive(pid); i++ {
		time.Sleep(100 * time.Millisecond) // a force-killed process can take a moment to go
	}
	if procAlive(pid) {
		return fmt.Errorf("pid %d did not exit; nothing adopted", pid)
	}
	cfg, err = updateConfig(func(c *Config) error {
		if hostNameTaken(c, h.Name) {
			return fmt.Errorf("a host named %q appeared meanwhile; process %d was stopped but not adopted: `ttm add`/`ttm resume` it under another name", h.Name, pid)
		}
		c.Hosts = append(c.Hosts, h)
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Printf("✓ adopted as %q (%s) → appears in the app as %s\n", n, map[string]string{"session": "pinned, attachable", "server": "server"}[h.Mode], cfg.displayName(h))
	if h.Mode == "session" {
		fmt.Printf("  look into it: ttm attach %s\n", n)
	}
	warnNoDaemon()
	return nil
}

type procEntry struct {
	PID  int
	PPID int
	Args string
}

func isTTY() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
