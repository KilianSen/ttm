package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	pty "github.com/aymanbagabas/go-pty"
)

const (
	tick          = 2 * time.Second
	stableAfter   = 2 * time.Minute // a run this long resets the backoff
	maxBackoff    = 5 * time.Minute
	stopGrace     = 15 * time.Second
	untrustedWait = 30 * time.Second
	maxLogBytes   = 5 << 20
)

type runner struct {
	host    Host
	spec    string
	pid     int
	started time.Time
	done    chan struct{}
	exitMsg string
	closer  io.Closer // pty, closed after exit
	stopped bool      // we asked it to stop; don't count as a failure
}

type daemon struct {
	lock     *fileLock
	sock     net.Listener // local attach socket
	cfg      *Config
	cfgSum   [32]byte
	runners  map[string]*runner
	state    *State
	failures map[string]int
	self     string // path of our binary (an update replaces the file there)
	net      *netServer
	netRetry time.Time
	lastTrim time.Time
}

// ensureNet starts/stops the peer listener to match the config.
func (d *daemon) ensureNet() {
	c := d.cfg
	want := c != nil && c.Net.Enabled
	if d.net != nil && (!want || d.net.port != c.port() || d.net.bind != c.Net.Bind) {
		log.Printf("net: stopping listener")
		d.net.Close()
		d.net = nil
	}
	if want && d.net == nil && time.Now().After(d.netRetry) {
		ns, err := startNet(c)
		if err != nil {
			log.Printf("net: cannot listen on port %d: %v (retrying in 1m)", c.port(), err)
			d.netRetry = time.Now().Add(time.Minute)
			return
		}
		d.net = ns
	}
}

func runDaemon() error {
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		return err
	}
	os.MkdirAll(logDir(), 0o700)
	os.MkdirAll(requestDir(), 0o700)
	// Singleton: an OS lock held for the daemon's lifetime (released by the OS on
	// crash, so no stale-pidfile or recycled-pid problems).
	os.Chmod(stateDir(), 0o700) // older installs: keep sockets and state private
	// A previous daemon may still be shutting down (service restart, launchd
	// bootout/bootstrap): wait for it rather than exit and get throttled.
	lock, err := waitLock(daemonLockPath(), 40*time.Second)
	if errors.Is(err, errLocked) {
		return fmt.Errorf("daemon already running (pid %d)", daemonPIDFile())
	} else if err != nil {
		return fmt.Errorf("daemon lock: %w", err)
	}
	d := &daemon{runners: map[string]*runner{}, failures: map[string]int{}, state: loadState(), self: selfPath(), lock: lock}
	defer d.lock.Unlock()
	// requests addressed to the previous daemon (e.g. the stop that `uninstall`
	// sent while it was already shutting down) must not stop this one
	os.Remove(filepath.Join(requestDir(), "_daemon.stop"))
	os.Remove(filepath.Join(requestDir(), "_daemon.reexec"))
	os.WriteFile(pidPath(), []byte(strconv.Itoa(os.Getpid())), 0o600)
	defer removePidIfOurs()

	lf, _ := openCappedLog(daemonLog())
	if lf != nil {
		log.SetOutput(io.MultiWriter(os.Stderr, lf))
		defer lf.Close()
	}
	if runtime.GOOS == "windows" {
		os.Remove(selfPath() + ".old") // left over from a previous update
	}
	log.Printf("ttm %s daemon starting, pid %d, config %s", version, os.Getpid(), configPath())
	d.reloadConfig()
	d.adoptOrStop()
	d.state.DaemonPID = os.Getpid()
	nextCheck := time.Now().Add(firstCheckIn)
	d.sock = serveAttachSocket()
	defer func() {
		if d.sock != nil { // nil after a handover: the socket file is the new daemon's
			d.sock.Close()
			os.Remove(attachSockPath())
		}
	}()
	updated := make(chan string, 1) // auto-update runs in the background, never blocking the loop

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	t := time.NewTicker(tick)
	defer t.Stop()
	shutdown := func(why string) error {
		log.Printf("%s, stopping all sessions gracefully", why)
		if d.net != nil {
			d.net.Close()
		}
		d.stopAll()
		d.writeState()
		return nil
	}
	for {
		switch d.reconcile() {
		case "stop":
			return shutdown("shutdown requested")
		case "reexec":
			return d.reexec()
		}
		if time.Now().After(nextCheck) {
			nextCheck = time.Now().Add(updateEvery)
			if d.cfg != nil && !d.cfg.NoAutoUpdate && semver(version) != nil {
				cfg := d.cfg
				go func() {
					nv, err := selfUpdate(cfg, false)
					if err != nil {
						log.Printf("update check failed: %v", err)
					} else if nv != "" {
						updated <- nv
					}
				}()
			}
		}
		select {
		case nv := <-updated:
			log.Printf("updated %s → %s", version, nv)
			return d.reexec()
		case s := <-sig:
			return shutdown(fmt.Sprintf("got %v", s))
		case <-t.C:
		}
	}
}

func removePidIfOurs() {
	if daemonPIDFile() == os.Getpid() {
		os.Remove(pidPath())
	}
}

// adoptOrStop looks at claude processes a previous daemon left running (after an
// update, a crash or `ttm install`). Server-mode ones whose config is unchanged are
// adopted, so updates don't interrupt sessions; anything else is stopped, so we
// never run two servers in the same directory.
func (d *daemon) adoptOrStop() {
	var wg sync.WaitGroup
	defer wg.Wait() // leftovers are stopped in parallel
	for name, hs := range d.state.Hosts {
		pid := hs.PID
		hs.PID, hs.Status = 0, "stopped"
		if pid <= 0 || !procAlive(pid) || !procLooksLikeClaude(pid) {
			continue
		}
		var h *Host
		if d.cfg != nil {
			h = d.cfg.host(name)
		}
		if h != nil && !h.Disabled && h.Mode != "session" && hs.Spec != "" && hostSpec(d.cfg, h) == hs.Spec {
			r := &runner{host: *h, spec: hs.Spec, pid: pid, started: hs.Started, done: make(chan struct{}), exitMsg: "exited (adopted process)"}
			go func() {
				for procAlive(pid) {
					time.Sleep(time.Second)
				}
				close(r.done)
			}()
			d.runners[name] = r
			hs.PID, hs.Status = pid, "running"
			log.Printf("[%s] adopted running process %d", name, pid)
			continue
		}
		log.Printf("[%s] stopping leftover process %d from previous daemon", name, pid)
		session := h != nil && h.Mode == "session"
		if h == nil { // removed from config meanwhile: the recorded spec knows its mode
			var sp struct{ H Host }
			session = json.Unmarshal([]byte(hs.Spec), &sp) == nil && sp.H.Mode == "session"
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if session {
				procTerminate(pid, stopGrace) // interactive claude ignores SIGINT
			} else {
				procStop(pid, stopGrace)
			}
		}()
	}
}

// reexec hands over to the (updated) binary: session-mode hosts are stopped
// gracefully (their hidden terminal belongs to us), server-mode processes keep
// running and the new daemon adopts them.
func (d *daemon) reexec() error {
	var sessions []*runner
	for name, r := range d.runners {
		if r.closer != nil {
			log.Printf("[%s] stopping for handover (will resume)", name)
			sessions = append(sessions, r)
		}
	}
	d.stopRunners(sessions)
	for _, r := range sessions {
		delete(d.runners, r.host.Name)
		d.hs(r.host.Name).Status, d.hs(r.host.Name).PID = "stopped", 0
	}
	d.writeState()
	if d.net != nil {
		d.net.Close()
	}
	// the new daemon binds its own socket: remove ours before handing over
	if d.sock != nil {
		d.sock.Close()
		os.Remove(attachSockPath())
		d.sock = nil
	}
	if underServiceManager() {
		log.Printf("handing over: exiting so the service manager starts the new version")
		return nil
	}
	// release the singleton lock and pidfile first, so the new daemon can take them
	removePidIfOurs()
	d.lock.Unlock()
	log.Printf("handing over: starting new daemon from %s", d.self)
	return detachDaemon(d.self)
}

func (d *daemon) reconcile() (action string) {
	d.reloadConfig()
	d.ensureNet()
	if a := d.handleRequests(); a != "" {
		return a
	}
	cfg := d.cfg
	if cfg == nil {
		return
	}
	if time.Since(d.lastTrim) > time.Minute {
		d.lastTrim = time.Now()
		for name, r := range d.runners {
			if r.closer == nil { // server mode: writes its log file directly
				trimServerLog(hostLog(name))
			}
		}
	}
	want := map[string]*Host{}
	for _, h := range cfg.Hosts {
		want[h.Name] = h
	}
	// stop removed / disabled / changed hosts (in parallel; each is dropped from
	// runners afterwards even if its pipes linger, so we never stop it twice)
	var toStop []*runner
	for name, r := range d.runners {
		h := want[name]
		if h == nil || h.Disabled || hostSpec(cfg, h) != r.spec {
			reason := "removed"
			if h != nil && h.Disabled {
				reason = "disabled"
			} else if h != nil {
				reason = "config changed"
			}
			log.Printf("[%s] stopping (%s)", name, reason)
			toStop = append(toStop, r)
		}
	}
	d.stopRunners(toStop)
	for _, r := range toStop {
		delete(d.runners, r.host.Name)
		hs := d.hs(r.host.Name)
		hs.Status, hs.PID = "stopped", 0
		d.failures[r.host.Name] = 0
	}
	// reap exited runners
	for name, r := range d.runners {
		select {
		case <-r.done:
			delete(d.runners, name)
			hs := d.hs(name)
			hs.PID = 0
			hs.LastExit = r.exitMsg
			ran := time.Since(r.started)
			if r.stopped {
				hs.Status = "stopped"
				d.failures[name] = 0
				continue
			}
			if ran > stableAfter {
				d.failures[name] = 0
			} else {
				d.failures[name]++
			}
			delay := backoff(d.failures[name])
			hs.Status, hs.NextTry, hs.Restarts = "backoff", time.Now().Add(delay), hs.Restarts+1
			log.Printf("[%s] exited after %s (%s); restarting in %s", name, ran.Round(time.Second), r.exitMsg, delay)
		default:
		}
	}
	// start what should be running
	for name, h := range want {
		hs := d.hs(name)
		if h.Disabled {
			hs.Status = "disabled"
			continue
		}
		if d.runners[name] != nil || time.Now().Before(hs.NextTry) {
			continue
		}
		if _, err := os.Stat(h.Dir); err != nil {
			hs.Status, hs.LastError, hs.NextTry = "error", "directory missing: "+h.Dir, time.Now().Add(untrustedWait)
			continue
		}
		if trustedBy(h.Dir) == "" {
			hs.Status, hs.LastError, hs.NextTry = "untrusted", "folder not trusted: run `ttm trust "+h.Dir+"`", time.Now().Add(untrustedWait)
			continue
		}
		r, err := d.start(cfg, h)
		if err != nil {
			d.failures[name]++
			delay := backoff(d.failures[name])
			hs.Status, hs.LastError, hs.NextTry = "error", err.Error(), time.Now().Add(delay)
			log.Printf("[%s] start failed: %v (retry in %s)", name, err, delay)
			continue
		}
		d.runners[name] = r
		hs.Status, hs.PID, hs.Started, hs.LastError, hs.NextTry, hs.Spec = "running", r.pid, r.started, "", time.Time{}, r.spec
		log.Printf("[%s] started pid %d in %s (%s mode)", name, r.pid, h.Dir, h.Mode)
	}
	for name := range d.state.Hosts {
		if want[name] == nil {
			delete(d.state.Hosts, name)
		}
	}
	d.writeState()
	return ""
}

func backoff(fails int) time.Duration {
	if fails <= 0 {
		return 3 * time.Second
	}
	b := 5 * time.Second << min(fails-1, 10)
	return min(b, maxBackoff)
}

func (d *daemon) hs(name string) *HostState {
	if d.state.Hosts[name] == nil {
		d.state.Hosts[name] = &HostState{Status: "stopped"}
	}
	return d.state.Hosts[name]
}

func (d *daemon) reloadConfig() {
	b, err := os.ReadFile(configPath())
	if err != nil {
		return
	}
	sum := sha256.Sum256(b)
	if sum == d.cfgSum {
		return
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		log.Printf("config parse error, keeping previous: %v", err)
		d.cfgSum = sum
		return
	}
	if d.cfg != nil {
		log.Printf("config reloaded")
	}
	d.cfg, d.cfgSum = &c, sum
	d.netRetry = time.Time{} // e.g. a port change: try the network again right away
	if d.net != nil {
		d.net.pruneUnpaired(&c)
	}
}

// handleRequests: the CLI drops files like "<name>.restart" into the requests dir.
func (d *daemon) handleRequests() (action string) {
	ents, _ := os.ReadDir(requestDir())
	var restart []string
	for _, e := range ents {
		os.Remove(filepath.Join(requestDir(), e.Name()))
		switch e.Name() {
		case "_daemon.stop":
			action = "stop"
			continue
		case "_daemon.reexec":
			if action == "" {
				action = "reexec"
			}
			continue
		}
		name, ok := strings.CutSuffix(e.Name(), ".restart")
		if !ok || name == "" || d.cfg == nil || d.cfg.host(name) == nil {
			continue // unknown host: no phantom state entry
		}
		restart = append(restart, name)
	}
	// stop all requested hosts in parallel ("restart all" shouldn't take n×grace)
	var rs []*runner
	for _, name := range restart {
		if r := d.runners[name]; r != nil {
			log.Printf("[%s] restart requested", name)
			rs = append(rs, r)
		}
	}
	d.stopRunners(rs)
	for _, name := range restart {
		if d.runners[name] != nil {
			delete(d.runners, name)
			d.hs(name).Status, d.hs(name).PID = "stopped", 0
		}
		d.hs(name).NextTry = time.Time{}
		d.failures[name] = 0
	}
	return action
}

func hostSpec(c *Config, h *Host) string {
	b, _ := json.Marshal(struct {
		H      Host
		Claude string
		Prefix string
		Env    map[string]string
	}{*h, c.Claude, c.Prefix, c.Env})
	return string(b)
}

func claudeArgs(c *Config, h *Host) []string {
	name := c.displayName(h)
	var a []string
	if h.Mode == "session" {
		if h.Session != "" {
			a = append(a, "--resume", h.Session)
		} else if hasTranscripts(h.Dir) {
			a = append(a, "--continue") // terminal host: carry on with its conversation
		}
		a = append(a, "--remote-control", name)
	} else {
		a = append(a, "remote-control", "--name", name)
		if h.Spawn != "" {
			a = append(a, "--spawn", h.Spawn)
		}
		if h.Capacity > 0 {
			a = append(a, "--capacity", strconv.Itoa(h.Capacity))
		}
	}
	if h.PermissionMode != "" {
		a = append(a, "--permission-mode", h.PermissionMode)
	}
	return a
}

func childEnv(c *Config) []string {
	env := os.Environ()
	for k, v := range c.Env {
		env = append(env, k+"="+v)
	}
	return env
}

func (d *daemon) start(c *Config, h *Host) (*runner, error) {
	claude := c.Claude
	if claude == "" {
		claude = "claude"
	}
	args := claudeArgs(c, h)
	logw, err := openCappedLog(hostLog(h.Name))
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(logw, "\n===== %s ttm: starting %s %s (in %s)\n", time.Now().Format(time.RFC3339), claude, strings.Join(args, " "), h.Dir)
	r := &runner{host: *h, spec: hostSpec(c, h), started: time.Now(), done: make(chan struct{})}

	if h.Mode == "session" {
		// Interactive Claude needs a terminal: give it a pseudo-terminal nobody looks at.
		p, err := pty.New()
		if err != nil {
			logw.Close()
			return nil, fmt.Errorf("pty: %w", err)
		}
		p.Resize(120, 40)
		cmd := p.Command(claude, args...)
		cmd.Dir = h.Dir
		cmd.Env = append(childEnv(c), "TERM=xterm-256color")
		if err := cmd.Start(); err != nil {
			p.Close()
			logw.Close()
			return nil, err
		}
		tap := newTap(p, logw)                 // drains output to the log and to attached clients
		r.pid, r.closer = cmd.Process.Pid, tap // closing goes through the tap's lock
		taps.Store(h.Name, tap)
		go func() {
			err := cmd.Wait()
			r.exitMsg = exitString(err)
			taps.CompareAndDelete(h.Name, tap)
			tap.Close()
			select { // let the tap finish draining before the log closes
			case <-tap.done:
			case <-time.After(5 * time.Second):
			}
			logw.Close()
			close(r.done)
		}()
		return r, nil
	}

	// Server mode: the process outlives a daemon update (it gets adopted), so its
	// output goes straight to a file, never through a pipe the daemon reads: that
	// pipe would break (SIGPIPE/EPIPE) when the daemon exits. Size is capped by
	// trimServerLogs from the daemon loop.
	logw.Close()
	lf, err := os.OpenFile(hostLog(h.Name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(claude, args...)
	cmd.Dir = h.Dir
	cmd.Env = childEnv(c)
	cmd.Stdout, cmd.Stderr = lf, lf // *os.File: inherited directly, no copying goroutine
	cmd.SysProcAttr = childSysProcAttr()
	err = cmd.Start()
	lf.Close() // the child has its own handle
	if err != nil {
		return nil, err
	}
	r.pid = cmd.Process.Pid
	go func() {
		err := cmd.Wait()
		r.exitMsg = exitString(err)
		close(r.done)
	}()
	return r, nil
}

func exitString(err error) string {
	if err == nil {
		return "exit 0"
	}
	return err.Error()
}

// stop asks Claude to shut down gracefully (SIGINT → "Environment preserved",
// so the sessions reconnect on the next start), then kills after a grace period.
func (d *daemon) stop(r *runner) {
	r.stopped = true
	if r.host.Mode == "session" {
		procTerminate(r.pid, stopGrace) // interactive claude treats SIGINT as "clear input"
	} else {
		procStop(r.pid, stopGrace)
	}
	select {
	case <-r.done:
	case <-time.After(7 * time.Second): // killed already (and past WaitDelay); only pipes/pty may linger
		if r.closer != nil {
			r.closer.Close()
		}
	}
}

// stopRunners stops several runners in parallel.
func (d *daemon) stopRunners(rs []*runner) {
	var wg sync.WaitGroup
	for _, r := range rs {
		wg.Add(1)
		go func(r *runner) { defer wg.Done(); d.stop(r) }(r)
	}
	wg.Wait()
}

func (d *daemon) stopAll() {
	var rs []*runner
	for _, r := range d.runners {
		rs = append(rs, r)
	}
	d.stopRunners(rs)
	for name := range d.runners {
		d.hs(name).Status, d.hs(name).PID = "stopped", 0
	}
}

func (d *daemon) writeState() {
	d.state.Updated = time.Now()
	b, _ := json.MarshalIndent(d.state, "", "  ")
	writeFileAtomic(statePath(), b, 0o600)
}

// daemonPID returns the pid of the running daemon, or 0 if none holds the lock.
func daemonPID() int {
	l, err := tryLock(daemonLockPath())
	if err == nil {
		l.Unlock()
		return 0
	}
	if !errors.Is(err, errLocked) {
		return 0 // can't tell (e.g. permissions): don't claim a daemon is running
	}
	if pid := daemonPIDFile(); pid > 0 {
		return pid
	}
	return -1 // running, pid unknown (starting up)
}

func daemonPIDFile() int {
	b, err := os.ReadFile(pidPath())
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid
}

// ---- log file that rotates once it gets big ----

type cappedLog struct {
	mu     sync.Mutex
	f      *os.File
	path   string
	n      int64
	closed bool
}

// trimServerLog caps a log that a server-mode process writes to directly
// (O_APPEND): the content moves to .1 and the file is truncated in place, so the
// writer simply continues at the start.
func trimServerLog(path string) {
	st, err := os.Stat(path)
	if err != nil || st.Size() <= maxLogBytes {
		return
	}
	in, err := os.Open(path)
	if err != nil {
		return
	}
	defer in.Close()
	out, err := os.OpenFile(path+".1", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil && cerr == nil {
		os.Truncate(path, 0)
	}
}

func openCappedLog(path string) (*cappedLog, error) {
	os.MkdirAll(filepath.Dir(path), 0o700)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	var n int64
	if st, err := f.Stat(); err == nil {
		n = st.Size()
	}
	return &cappedLog{f: f, path: path, n: n}, nil
}

func (l *cappedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return 0, os.ErrClosed
	}
	if l.f == nil { // an earlier rotation failed to reopen: try again
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return 0, err
		}
		l.f, l.n = f, 0
		if st, err := f.Stat(); err == nil {
			l.n = st.Size() // the file may still be there (its rename failed)
		}
	}
	if l.n+int64(len(p)) > maxLogBytes {
		l.f.Close()
		os.Rename(l.path, l.path+".1")
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			l.f = nil
			return 0, err
		}
		l.f, l.n = f, 0
	}
	n, err := l.f.Write(p)
	l.n += int64(n)
	return n, err
}

func (l *cappedLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.f == nil {
		l.closed = true
		return nil
	}
	l.closed = true
	return l.f.Close()
}

// tailFile returns roughly the last n lines of a file, with terminal escape codes removed.
func tailFile(path string, n int) string {
	if n <= 0 {
		n = 40
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(b) > 256<<10 {
		b = b[len(b)-256<<10:]
	}
	s := stripANSI(string(b))
	lines := strings.Split(s, "\n")
	var keep []string
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			keep = append(keep, strings.TrimRight(l, " \t"))
		}
	}
	if len(keep) > n {
		keep = keep[len(keep)-n:]
	}
	return strings.Join(keep, "\n")
}

func stripANSI(s string) string {
	var out bytes.Buffer
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0x1b && i+1 < len(s) {
			switch s[i+1] {
			case '[':
				j := i + 2
				for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
					j++
				}
				i = j
				continue
			case ']':
				j := i + 2
				for j < len(s) && s[j] != 0x07 && !(s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\') {
					j++
				}
				if j < len(s) && s[j] == 0x1b {
					j++
				}
				i = j
				continue
			default:
				i++
				continue
			}
		}
		if c == '\r' {
			continue
		}
		out.WriteByte(c)
	}
	return out.String()
}
