package main

// Attaching to the hidden terminal of session-mode hosts.
//
// The daemon owns each session-mode host's pseudo-terminal. A ptyTap copies its
// output to the log and to every attached client, and feeds keystrokes from
// interactive clients back in. Clients connect over a local socket (same user
// only) or, from paired computers, over the authenticated post-quantum TLS
// connection. Wire format after the handshake: frames of [type][len uint32][data].

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	pty "github.com/aymanbagabas/go-pty"
	"golang.org/x/term"
)

const (
	frameData   = 'd'
	frameResize = 'r'
	frameExit   = 'x'
	detachKey   = 0x1d // Ctrl+]
)

func attachSockPath() string { return filepath.Join(stateDir(), "attach.sock") }

// ---- frames ----

func writeFrame(w io.Writer, typ byte, data []byte) error {
	hdr := make([]byte, 5)
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(data)))
	if _, err := w.Write(append(hdr, data...)); err != nil {
		return err
	}
	return nil
}

func readFrame(r io.Reader) (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > 1<<20 {
		return 0, nil, errors.New("frame too large")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return hdr[0], b, err
}

func resizePayload(cols, rows int) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint16(b, uint16(cols))
	binary.BigEndian.PutUint16(b[2:], uint16(rows))
	return b
}

// ---- the tap on a session's pseudo-terminal ----

type ptyTap struct {
	p       pty.Pty
	mu      sync.Mutex
	resizeM sync.Mutex // serializes pty resizes
	clients map[chan []byte]bool
	closed  bool          // the session's output ended; new clients get an immediate exit
	pClosed bool          // the pty itself is closed (guarded by resizeM)
	done    chan struct{} // closed when the reader goroutine has finished
	cols    int
	rows    int
}

func newTap(p pty.Pty, logw io.Writer) *ptyTap {
	t := &ptyTap{p: p, clients: map[chan []byte]bool{}, done: make(chan struct{}), cols: 120, rows: 40}
	go func() {
		defer close(t.done)
		buf := make([]byte, 32<<10)
		for {
			n, err := p.Read(buf)
			if n > 0 {
				chunk := append([]byte(nil), buf[:n]...)
				logw.Write(chunk)
				t.mu.Lock()
				for c := range t.clients {
					select {
					case c <- chunk:
					default: // slow client: drop output rather than stall the session
					}
				}
				t.mu.Unlock()
			}
			if err != nil {
				t.mu.Lock()
				t.closed = true
				for c := range t.clients {
					close(c)
				}
				t.clients = map[chan []byte]bool{}
				t.mu.Unlock()
				return
			}
		}
	}()
	return t
}

// Close marks the session ended and closes its pty exactly once, never in the
// middle of a resize or write. Safe to call from several goroutines.
func (t *ptyTap) Close() error {
	t.resizeM.Lock()
	defer t.resizeM.Unlock()
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	if t.p == nil || t.pClosed {
		return nil
	}
	t.pClosed = true
	return t.p.Close()
}

func (t *ptyTap) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

func (t *ptyTap) write(b []byte) {
	t.resizeM.Lock()
	defer t.resizeM.Unlock()
	if !t.isClosed() {
		t.p.Write(b)
	}
}

func (t *ptyTap) resize(cols, rows int) {
	if cols < 20 || rows < 5 || cols > 1000 || rows > 500 {
		return
	}
	t.resizeM.Lock()
	defer t.resizeM.Unlock()
	t.mu.Lock()
	t.cols, t.rows = cols, rows
	closed := t.closed
	t.mu.Unlock()
	if !closed {
		t.p.Resize(cols, rows)
	}
}

// redraw nudges the TUI to repaint everything (a size change makes it redraw).
func (t *ptyTap) redraw() {
	t.resizeM.Lock()
	defer t.resizeM.Unlock()
	t.mu.Lock()
	c, r, closed := t.cols, t.rows, t.closed
	t.mu.Unlock()
	if closed {
		return
	}
	t.p.Resize(c-1, r)
	time.Sleep(80 * time.Millisecond)
	t.p.Resize(c, r)
}

// serve runs one attached client over conn until it detaches or the session ends.
func (t *ptyTap) serve(conn io.ReadWriter, interactive bool, cols, rows int) {
	ch := make(chan []byte, 256)
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		writeFrame(conn, frameExit, []byte("session ended"))
		return
	}
	t.clients[ch] = true
	first := len(t.clients) == 1
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		if t.clients[ch] {
			delete(t.clients, ch)
			close(ch)
		}
		t.mu.Unlock()
	}()
	if interactive {
		t.resize(cols, rows)
		go t.redraw()
	} else if first {
		go t.redraw() // first viewer: get a full screen; don't flicker others' sessions
	}

	done := make(chan struct{})
	go func() { // client → session
		defer close(done)
		for {
			typ, data, err := readFrame(conn)
			if err != nil {
				return
			}
			switch typ {
			case frameData:
				if interactive {
					t.write(data)
				}
			case frameResize:
				if interactive && len(data) == 4 {
					t.resize(int(binary.BigEndian.Uint16(data)), int(binary.BigEndian.Uint16(data[2:])))
				}
			case frameExit:
				return
			}
		}
	}()
	for { // session → client
		select {
		case chunk, ok := <-ch:
			if !ok {
				writeFrame(conn, frameExit, []byte("session ended"))
				return
			}
			if err := writeFrame(conn, frameData, chunk); err != nil {
				return
			}
		case <-done:
			return
		}
	}
}

// deadlineWriter: a viewer that stops reading (a phone that went away) must not
// hold its slot forever, so every write has a deadline. Dead peers are also
// found by TCP keepalive.
type deadlineWriter struct {
	io.ReadWriter
	dc interface{ SetWriteDeadline(time.Time) error }
	d  time.Duration
}

func (w deadlineWriter) Write(b []byte) (int, error) {
	w.dc.SetWriteDeadline(time.Now().Add(w.d))
	return w.ReadWriter.Write(b)
}

// ---- daemon side: registry + local socket + remote endpoint ----

var taps sync.Map // host name → *ptyTap

type attachReq struct {
	Name        string `json:"name"`
	Interactive bool   `json:"interactive"`
	Cols        int    `json:"cols"`
	Rows        int    `json:"rows"`
}

func lookupTap(name string) (*ptyTap, error) {
	if v, ok := taps.Load(name); ok {
		return v.(*ptyTap), nil
	}
	cfg, _ := loadConfig()
	if cfg != nil {
		if h := cfg.host(name); h == nil {
			return nil, fmt.Errorf("no host %q", name)
		} else if h.Mode != "session" {
			return nil, fmt.Errorf("%q is a server host: its sessions run headless with no terminal to attach to. "+
				"Open them in the app, or pin one with `ttm resume %s` and attach to that", name, name)
		}
	}
	return nil, fmt.Errorf("%q is not running right now (see `ttm ls`)", name)
}

func serveAttachSocket() net.Listener {
	p := attachSockPath()
	os.Remove(p)
	ln, err := net.Listen("unix", p)
	if err != nil {
		log.Printf("attach: cannot listen on %s: %v", p, err)
		return nil
	}
	os.Chmod(p, 0o600)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleAttachConn(c)
		}
	}()
	return ln
}

func handleAttachConn(c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(io.LimitReader(c, 1<<16))
	line, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	c.SetReadDeadline(time.Time{})
	br = bufio.NewReader(io.MultiReader(br, c)) // past the handshake: no size limit
	var req attachReq
	if err := json.Unmarshal(line, &req); err != nil {
		fmt.Fprint(c, "ERR bad request\n")
		return
	}
	t, err := lookupTap(req.Name)
	if err != nil {
		fmt.Fprintf(c, "ERR %s\n", err)
		return
	}
	fmt.Fprint(c, "OK\n")
	log.Printf("attach: local client on %s (interactive=%v)", req.Name, req.Interactive)
	t.serve(deadlineWriter{struct {
		io.Reader
		io.Writer
	}{br, c}, c, 30 * time.Second}, req.Interactive, req.Cols, req.Rows)
}

// handleAttach: remote attach over the authenticated connection (mounted in startNet).
func (ns *netServer) handleAttach(w http.ResponseWriter, r *http.Request) {
	_, p, err := authPeer(r)
	if p == nil {
		ns.reject(w, r, err)
		return
	}
	if !ns.sign(w, r) {
		return
	}
	var req attachReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	t, err := lookupTap(req.Name)
	if err != nil {
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		writeJSON(w, 500, map[string]string{"error": "cannot stream"})
		return
	}
	if !ns.hasRoom(p.PubKey) {
		writeJSON(w, 503, map[string]string{"error": "too many attached sessions on this computer, try again later"})
		return
	}
	sig := w.Header().Get(sigHeader)
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if !ns.trackHijack(conn, p.PubKey) {
		fmt.Fprintf(brw, "HTTP/1.1 503 Service Unavailable\r\n%s: %s\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"error\":\"too many attached sessions on this computer, try again later\"}\n", sigHeader, sig)
		brw.Flush()
		return
	}
	defer ns.untrackHijack(conn)
	// unpaired between authPeer and trackHijack? (pruneUnpaired may have run in
	// between). Read the config fresh: the cache lags right after pairing.
	if c, err := loadConfig(); err != nil || c.peerByKey(peerClassical(*r.TLS)) == nil {
		return
	}
	conn.SetDeadline(time.Time{})
	fmt.Fprintf(brw, "HTTP/1.1 200 OK\r\n%s: %s\r\nContent-Type: application/x-ttm-stream\r\n\r\n", sigHeader, sig)
	brw.Flush()
	log.Printf("net: %s attached to %s (interactive=%v)", p.Name, req.Name, req.Interactive)
	t.serve(deadlineWriter{struct {
		io.Reader
		io.Writer
	}{brw.Reader, conn}, conn, 30 * time.Second}, req.Interactive, req.Cols, req.Rows)
	log.Printf("net: %s detached from %s", p.Name, req.Name)
}

// ---- client side ----

// cmdAttachList: the hosts `ttm attach` can open (terminal/pinned hosts).
func cmdAttachList(asJSON bool) error {
	cfg := mustConfig()
	st := loadState()
	type entry struct {
		Name       string `json:"name"`
		AppName    string `json:"app_name"`
		Dir        string `json:"dir"`
		Status     string `json:"status"`
		PID        int    `json:"pid,omitempty"`
		Session    string `json:"session,omitempty"` // pinned conversation id
		Attachable bool   `json:"attachable"`
	}
	out := []entry{}
	for _, h := range cfg.Hosts {
		if h.Mode != "session" {
			continue
		}
		e := entry{Name: h.Name, AppName: cfg.displayName(h), Dir: h.Dir, Status: "stopped", Session: h.Session}
		if hs := st.Hosts[h.Name]; hs != nil {
			e.Status, e.PID = hs.Status, hs.PID
		}
		e.Attachable = e.Status == "running" && daemonPID() != 0
		out = append(out, e)
	}
	if asJSON {
		return printJSON(out)
	}
	if len(out) == 0 {
		fmt.Println("no attachable hosts (only terminal hosts can be attached: `ttm add DIR --terminal`, `ttm resume`, `ttm adopt`)")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATUS\tSESSION\tDIR")
	for _, e := range out {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Name, e.Status, e.Session[:min(8, len(e.Session))], e.Dir)
	}
	return tw.Flush()
}

func cmdAttach(args []string, peer string) error {
	args, list := cutFlag(args, "--list")
	args, asJSON := cutFlag(args, "--json")
	if list {
		if len(args) > 0 {
			return errors.New("usage: ttm [@PC] attach --list [--json]")
		}
		return cmdAttachList(asJSON) // remote --list goes through /v1/exec (see cmdRemote)
	}
	if asJSON {
		return errors.New("--json goes with --list")
	}
	view := false
	var name string
	for _, a := range args {
		switch {
		case a == "--view" || a == "-v":
			view = true
		case !strings.HasPrefix(a, "-") && name == "":
			name = a
		default:
			return errors.New("usage: ttm [@PC] attach NAME [--view]   |   ttm [@PC] attach --list [--json]")
		}
	}
	if name == "" {
		return errors.New("usage: ttm [@PC] attach NAME [--view]   |   ttm [@PC] attach --list [--json]")
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("attach needs an interactive terminal")
	}
	cols, rows, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil {
		cols, rows = 120, 40
	}
	req := attachReq{Name: name, Interactive: !view, Cols: cols, Rows: rows}

	var stream io.ReadWriter
	var closer io.Closer
	if peer == "" {
		c, err := net.DialTimeout("unix", attachSockPath(), 5*time.Second)
		if err != nil {
			return fmt.Errorf("cannot reach the ttm daemon: %w", err)
		}
		c.SetDeadline(time.Now().Add(10 * time.Second)) // handshake only; a hung daemon can't hang us
		b, _ := json.Marshal(req)
		c.Write(append(b, '\n'))
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil {
			c.Close()
			return fmt.Errorf("the ttm daemon did not answer: %w", err)
		}
		c.SetDeadline(time.Time{})
		if strings.HasPrefix(line, "ERR ") {
			c.Close()
			return errors.New(strings.TrimSpace(line[4:]))
		}
		stream, closer = struct {
			io.Reader
			io.Writer
		}{br, c}, c
	} else {
		cfg := mustConfig()
		p := cfg.peerByName(peer)
		if p == nil {
			return fmt.Errorf("not paired with %q", peer)
		}
		conn, br, err := streamPeer(cfg, p, discover(1500*time.Millisecond), "/v1/attach", req)
		if err != nil {
			return err
		}
		stream, closer = struct {
			io.Reader
			io.Writer
		}{br, conn}, conn
	}
	defer closer.Close()

	where := name
	if peer != "" {
		where = peer + "/" + name
	}
	mode := "interactive"
	if view {
		mode = "view only"
	}
	fmt.Printf("\r\n[ttm] attached to %s (%s). Detach: Ctrl+]\r\n", where, mode)
	old, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	restoreVT := enableVTOutput()
	var once sync.Once
	restore := func() {
		once.Do(func() {
			// undo modes the session's TUI may have switched on: mouse reporting,
			// bracketed paste, hidden cursor, alternate screen, colors
			os.Stdout.WriteString("\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?1004l\x1b[?1049l\x1b[?25h\x1b[0m")
			term.Restore(fd, old)
			restoreVT()
		})
	}
	defer restore()

	var wmu sync.Mutex
	send := func(typ byte, b []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return writeFrame(stream, typ, b)
	}
	quit := make(chan string, 4)
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, sigHUP)
	defer signal.Stop(sigs)
	go func() {
		if s, ok := <-sigs; ok {
			quit <- "got " + s.String()
		}
	}()
	stopPoll := make(chan struct{})
	defer close(stopPoll)
	go func() { // keyboard
		buf := make([]byte, 4096)
		for {
			n, err := os.Stdin.Read(buf)
			if err != nil {
				quit <- "input closed"
				return
			}
			data := buf[:n]
			if i := bytes.IndexByte(data, detachKey); i >= 0 {
				if i > 0 && !view {
					send(frameData, data[:i])
				}
				send(frameExit, nil)
				quit <- "detached"
				return
			}
			if !view {
				if send(frameData, data) != nil {
					return
				}
			}
		}
	}()
	go func() { // window size (polled: works the same on every OS)
		lc, lr := cols, rows
		for {
			select {
			case <-stopPoll:
				return
			case <-time.After(500 * time.Millisecond):
			}
			c, r, err := term.GetSize(int(os.Stdout.Fd()))
			if err == nil && (c != lc || r != lr) {
				lc, lr = c, r
				if send(frameResize, resizePayload(c, r)) != nil {
					return
				}
			}
		}
	}()
	outDone := make(chan struct{})
	go func() { // output
		defer close(outDone)
		for {
			typ, data, err := readFrame(stream)
			if err != nil {
				quit <- "connection closed"
				return
			}
			switch typ {
			case frameData:
				os.Stdout.Write(data)
			case frameExit:
				quit <- string(data)
				return
			}
		}
	}()
	why := <-quit
	closer.Close() // stop the stream, then let the output goroutine finish writing
	select {
	case <-outDone:
	case <-time.After(time.Second):
	}
	restore()
	fmt.Printf("\r\n[ttm] %s: %s\r\n", where, why)
	return nil
}

// streamPeer opens an authenticated long-lived stream to a paired peer.
func streamPeer(cfg *Config, p *Peer, found []discovered, path string, in any) (net.Conn, *bufio.Reader, error) {
	id, err := loadIdentity()
	if err != nil {
		return nil, nil, err
	}
	ed, ml, err := p.keys()
	if err != nil {
		return nil, nil, err
	}
	var lastErr error
	for _, a := range peerAddrs(p, found) {
		conn, br, err := peerCall{id: id, name: cfg.Prefix, addr: a, wantCl: ed, serverML: ml}.stream(path, in)
		if err == nil {
			rememberAddr(p.PubKey, a)
		}
		if err != nil {
			lastErr = err
			if isAnswer(err) {
				return nil, nil, fmt.Errorf("%s: %w", p.Name, err) // a real answer: other addresses won't differ
			}
			continue
		}
		return conn, br, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no known address")
	}
	return nil, nil, fmt.Errorf("%s: %v", p.Name, lastErr)
}
