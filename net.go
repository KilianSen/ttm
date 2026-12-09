package main

// Peer-to-peer remote management, hybrid post-quantum.
//
// Confidentiality: TLS 1.3 restricted to hybrid post-quantum key exchange
// (X25519MLKEM768 / SecP384r1MLKEM1024). Classic-only handshakes are refused.
//
// Authentication (hybrid, both must pass):
//   - classical: each side's TLS certificate is self-signed with its ed25519
//     identity key, pinned to the key recorded at pairing (no CA);
//   - post-quantum: each side signs this connection's TLS exporter value with its
//     ML-DSA-65 identity key (FIPS 204), verified against the pinned ML-DSA key.
//     The signature is bound to the TLS session, so it can't be replayed elsewhere.
//
// Pairing: a one-time code (60 bits, single use, 10 minutes). Both sides prove
// knowledge of it with an HMAC-SHA256 over ALL FOUR public keys (both ed25519, both
// ML-DSA) as actually seen on the connection, so a machine in the middle can't pair
// itself in. HMAC with a secret code is not affected by quantum computers.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/zeroconf/v2"
)

const (
	defaultPort   = 47821
	mdnsService   = "_ttm._tcp"
	pairTTL       = 10 * time.Minute
	remoteTimeout = 3 * time.Minute
	sigHeader     = "X-Ttm-Mldsa-Sig"
	ekmLabel      = "EXPORTER-ttm-auth-v2"
)

// Only hybrid post-quantum key exchanges are allowed.
var pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}

func isPQ(c tls.CurveID) bool {
	for _, g := range pqGroups {
		if g == c {
			return true
		}
	}
	return false
}

// Commands a paired peer may run here (the user chose: everything that manages sessions).
var remoteAllowed = map[string]bool{
	"ls": true, "list": true, "status": true, "add": true, "rm": true, "remove": true,
	"start": true, "stop": true, "restart": true, "logs": true, "log": true, "trust": true,
	"sessions": true, "resume": true, "doctor": true, "update": true, "autoupdate": true,
	"version": true, "adopt": true,
}

type Peer struct {
	Name     string   `json:"name"`
	PubKey   string   `json:"pubkey"`       // base64 ed25519 public key
	MLDSAKey string   `json:"mldsa_pubkey"` // base64 ML-DSA-65 public key
	Addrs    []string `json:"addrs"`        // last known host:port, newest first
	Paired   string   `json:"paired"`       // RFC3339
}

type NetConfig struct {
	Enabled bool `json:"enabled"`
	Port    int  `json:"port,omitempty"`
}

func (c *Config) port() int {
	if c.Net.Port > 0 {
		return c.Net.Port
	}
	return defaultPort
}

func (c *Config) peerByKey(edPub []byte) *Peer {
	k := base64.StdEncoding.EncodeToString(edPub)
	for _, p := range c.Peers {
		if p.PubKey == k {
			return p
		}
	}
	return nil
}

func (c *Config) peerByName(n string) *Peer {
	for _, p := range c.Peers {
		if strings.EqualFold(p.Name, n) {
			return p
		}
	}
	return nil
}

func (p *Peer) keys() (ed []byte, ml *mldsa.PublicKey, err error) {
	ed, err = base64.StdEncoding.DecodeString(p.PubKey)
	if err != nil || len(ed) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("%s: bad ed25519 key", p.Name)
	}
	mlb, err := base64.StdEncoding.DecodeString(p.MLDSAKey)
	if err != nil || len(mlb) == 0 {
		return nil, nil, fmt.Errorf("%s was paired before post-quantum keys existed: re-pair it (`ttm unpair %s`, then `ttm pair`)", p.Name, p.Name)
	}
	ml, err = mldsa.NewPublicKey(mldsa.MLDSA65(), mlb)
	return ed, ml, err
}

// ---- identity: ed25519 + ML-DSA-65 ----

type identity struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

func (id *identity) edPub() []byte { return id.ed.Public().(ed25519.PublicKey) }
func (id *identity) mlPub() []byte { return id.ml.PublicKey().Bytes() }
func (id *identity) fingerprint() string {
	return fingerprint(id.edPub(), id.mlPub())
}

func identityPath() string { return filepath.Join(configDir(), "identity.pem") }

const mlSeedBlock = "TTM MLDSA65 SEED"

func loadIdentity() (*identity, error) {
	id := &identity{}
	b, err := os.ReadFile(identityPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for rest := b; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", identityPath(), err)
			}
			if ed, ok := k.(ed25519.PrivateKey); ok {
				id.ed = ed
			}
		case mlSeedBlock:
			if id.ml, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), blk.Bytes); err != nil {
				return nil, fmt.Errorf("%s: %w", identityPath(), err)
			}
		}
	}
	if id.ed != nil && id.ml != nil {
		return id, nil
	}
	// create whatever is missing (v0.2.0 identities only had ed25519)
	if id.ed == nil {
		if _, id.ed, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, err
		}
	}
	seed := make([]byte, mldsa.PrivateKeySize)
	if id.ml == nil {
		rand.Read(seed)
		if id.ml, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), seed); err != nil {
			return nil, err
		}
	} else {
		seed = id.ml.Bytes()
	}
	der, _ := x509.MarshalPKCS8PrivateKey(id.ed)
	out := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: mlSeedBlock, Bytes: seed})...)
	if err := writeFileAtomic(identityPath(), out, 0o600); err != nil {
		return nil, err
	}
	return id, nil
}

// fingerprint covers both public keys.
func fingerprint(edPub, mlPub []byte) string {
	h := sha256.New()
	h.Write(edPub)
	h.Write(mlPub)
	f := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h.Sum(nil))[:16]
	return f[:4] + "-" + f[4:8] + "-" + f[8:12] + "-" + f[12:]
}

func selfCert(id *identity, name string) (tls.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "ttm:" + name},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(20 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, id.ed.Public(), id.ed)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: id.ed}, nil
}

func peerEd(cs tls.ConnectionState) []byte {
	if len(cs.PeerCertificates) == 0 {
		return nil
	}
	pub, _ := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return pub
}

// ---- connection binding: ML-DSA signature over the TLS exporter ----

func connEKM(cs tls.ConnectionState) ([]byte, error) {
	return cs.ExportKeyingMaterial(ekmLabel, nil, 32)
}

func (id *identity) signConn(role string, cs tls.ConnectionState) (string, error) {
	ekm, err := connEKM(cs)
	if err != nil {
		return "", err
	}
	sig, err := id.ml.Sign(nil, ekm, &mldsa.Options{Context: "ttm-" + role})
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

func verifyConn(pk *mldsa.PublicKey, role string, cs tls.ConnectionState, sigB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) == 0 {
		return errors.New("missing post-quantum (ML-DSA) signature")
	}
	ekm, err := connEKM(cs)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(pk, ekm, sig, &mldsa.Options{Context: "ttm-" + role}); err != nil {
		return errors.New("post-quantum (ML-DSA) signature invalid")
	}
	return nil
}

// ---- pairing code ----

func pairStatePath() string { return filepath.Join(stateDir(), "pairing.json") }

type pairState struct {
	Code    string    `json:"code"`
	Expires time.Time `json:"expires"`
}

func newPairCode() string {
	b := make([]byte, 8)
	rand.Read(b)
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)[:12] // 60 bits
	return s[:4] + "-" + s[4:8] + "-" + s[8:]
}

func normCode(c string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(c))
}

// pairMAC binds the code to the keys of both sides. Keys are length-prefixed.
func pairMAC(code, role string, keys ...[]byte) []byte {
	k := sha256.Sum256([]byte("ttm-pair-v2:" + normCode(code)))
	m := hmac.New(sha256.New, k[:])
	m.Write([]byte(role))
	for _, key := range keys {
		m.Write([]byte(strconv.Itoa(len(key)) + ":"))
		m.Write(key)
	}
	return m.Sum(nil)
}

// ---- server (runs inside the daemon) ----

type netServer struct {
	port int
	id   *identity
	srv  *http.Server
	mdns *zeroconf.Server
	mu   sync.Mutex // serializes pairing
}

func serverTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: pqGroups,
		// Any client cert passes the TLS layer; handlers check it's a paired peer
		// (classical) AND verify its ML-DSA connection signature (post-quantum).
		ClientAuth: tls.RequireAnyClientCert,
	}
}

func startNet(cfg *Config) (*netServer, error) {
	id, err := loadIdentity()
	if err != nil {
		return nil, err
	}
	cert, err := selfCert(id, cfg.Prefix)
	if err != nil {
		return nil, err
	}
	ns := &netServer{port: cfg.port(), id: id}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/exec", ns.signed(ns.handleExec))
	mux.HandleFunc("/v1/pair", ns.signed(ns.handlePair))
	mux.HandleFunc("/v1/hello", ns.signed(ns.handleHello))
	mux.HandleFunc("/v1/attach", ns.signed(ns.handleAttach))
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(ns.port))
	if err != nil {
		return nil, err
	}
	ns.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, TLSConfig: serverTLS(cert)}
	go func() {
		if err := ns.srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("net: %v", err)
		}
	}()
	ns.mdns, err = zeroconf.Register(cfg.Prefix, mdnsService, "local.", ns.port,
		[]string{"id=" + base64.StdEncoding.EncodeToString(id.edPub()), "v=" + version}, nil)
	if err != nil {
		log.Printf("net: mDNS announce failed (peers can still use addresses): %v", err)
	}
	log.Printf("net: listening on :%d as %s (%s), hybrid post-quantum TLS", ns.port, cfg.Prefix, id.fingerprint())
	return ns, nil
}

func (ns *netServer) Close() {
	if ns.mdns != nil {
		ns.mdns.Shutdown()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ns.srv.Shutdown(ctx)
}

// signed: every response carries our ML-DSA signature over this connection, and
// the handshake must have used a post-quantum key exchange.
func (ns *netServer) signed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !isPQ(r.TLS.CurveID) {
			http.Error(w, "post-quantum key exchange required", 426)
			return
		}
		sig, err := ns.id.signConn("server", *r.TLS)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set(sigHeader, sig)
		h(w, r)
	}
}

// authPeer: classical (pinned ed25519 TLS key) AND post-quantum (ML-DSA signature).
func authPeer(r *http.Request) (*Config, *Peer, error) {
	cfg, err := loadConfig() // read fresh: pairing/unpairing apply immediately
	if err != nil {
		return nil, nil, err
	}
	p := cfg.peerByKey(peerEd(*r.TLS))
	if p == nil {
		return cfg, nil, errors.New("not paired with this computer")
	}
	_, ml, err := p.keys()
	if err != nil {
		return cfg, nil, err
	}
	if err := verifyConn(ml, "client", *r.TLS, r.Header.Get(sigHeader)); err != nil {
		return cfg, nil, err
	}
	return cfg, p, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

type helloResp struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Error   string `json:"error,omitempty"`
}

func (ns *netServer) handleHello(w http.ResponseWriter, r *http.Request) {
	cfg, p, err := authPeer(r)
	if p == nil {
		writeJSON(w, 403, helloResp{Error: err.Error()})
		return
	}
	writeJSON(w, 200, helloResp{Name: cfg.Prefix, Version: version})
}

type execReq struct {
	Args []string `json:"args"`
}
type execResp struct {
	Output string `json:"output"`
	Code   int    `json:"code"`
	Error  string `json:"error,omitempty"`
}

func (ns *netServer) handleExec(w http.ResponseWriter, r *http.Request) {
	_, p, err := authPeer(r)
	if p == nil {
		log.Printf("net: refused exec from %s: %v", r.RemoteAddr, err)
		writeJSON(w, 403, execResp{Error: err.Error(), Code: 1})
		return
	}
	var req execReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || len(req.Args) == 0 {
		writeJSON(w, 400, execResp{Error: "bad request", Code: 2})
		return
	}
	if !remoteAllowed[req.Args[0]] {
		writeJSON(w, 403, execResp{Error: fmt.Sprintf("%q can't be run remotely", req.Args[0]), Code: 2})
		return
	}
	log.Printf("net: %s runs: ttm %s", p.Name, strings.Join(req.Args, " "))
	ctx, cancel := context.WithTimeout(r.Context(), remoteTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, selfPath(), req.Args...)
	cmd.Env = append(os.Environ(), "TTM_REMOTE_FROM="+p.Name)
	if h, err := os.UserHomeDir(); err == nil {
		cmd.Dir = h // relative paths and ~ resolve against the target's home
	}
	quiet(cmd)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		code = 1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
	}
	writeJSON(w, 200, execResp{Output: string(out), Code: code})
}

type pairReq struct {
	Name     string `json:"name"`
	Port     int    `json:"port"`
	MLDSAKey []byte `json:"mldsa_pubkey"`
	MAC      []byte `json:"mac"`
}
type pairResp struct {
	Name     string `json:"name"`
	MLDSAKey []byte `json:"mldsa_pubkey"`
	MAC      []byte `json:"mac"`
	Error    string `json:"error,omitempty"`
}

func (ns *netServer) handlePair(w http.ResponseWriter, r *http.Request) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	var ps pairState
	if b, err := os.ReadFile(pairStatePath()); err == nil {
		json.Unmarshal(b, &ps)
	}
	if ps.Code == "" || time.Now().After(ps.Expires) {
		writeJSON(w, 403, pairResp{Error: "this computer is not accepting pairing; run `ttm pair --accept` on it"})
		return
	}
	os.Remove(pairStatePath()) // single use, success or not
	var req pairReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, 400, pairResp{Error: "bad request"})
		return
	}
	serverEd, serverML := ns.id.edPub(), ns.id.mlPub()
	clientEd := peerEd(*r.TLS)
	clientML, err := mldsa.NewPublicKey(mldsa.MLDSA65(), req.MLDSAKey)
	if clientEd == nil || err != nil ||
		!hmac.Equal(req.MAC, pairMAC(ps.Code, "client", serverEd, clientEd, req.MLDSAKey)) {
		log.Printf("net: pairing attempt from %s with wrong code; code invalidated", r.RemoteAddr)
		writeJSON(w, 403, pairResp{Error: "wrong pairing code (the code is now used up; create a new one)"})
		return
	}
	// proof the client holds the ML-DSA key it sent, bound to this connection
	if err := verifyConn(clientML, "client", *r.TLS, r.Header.Get(sigHeader)); err != nil {
		writeJSON(w, 403, pairResp{Error: err.Error()})
		return
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	port := req.Port
	if port == 0 {
		port = defaultPort
	}
	cfg, err := loadConfig()
	if err != nil {
		writeJSON(w, 500, pairResp{Error: err.Error()})
		return
	}
	name := sanitizeName(req.Name)
	addPeer(cfg, name, clientEd, req.MLDSAKey, net.JoinHostPort(host, strconv.Itoa(port)))
	if err := saveConfig(cfg); err != nil {
		writeJSON(w, 500, pairResp{Error: err.Error()})
		return
	}
	log.Printf("net: paired with %s (%s)", name, fingerprint(clientEd, req.MLDSAKey))
	writeJSON(w, 200, pairResp{Name: cfg.Prefix, MLDSAKey: serverML,
		MAC: pairMAC(ps.Code, "server", serverEd, clientEd, req.MLDSAKey, serverML)})
}

func addPeer(cfg *Config, name string, edPub, mlPub []byte, addr string) {
	k := base64.StdEncoding.EncodeToString(edPub)
	var keep []*Peer
	for _, p := range cfg.Peers {
		if p.PubKey != k && !strings.EqualFold(p.Name, name) {
			keep = append(keep, p)
		}
	}
	cfg.Peers = append(keep, &Peer{Name: name, PubKey: k, MLDSAKey: base64.StdEncoding.EncodeToString(mlPub),
		Addrs: []string{addr}, Paired: time.Now().Format(time.RFC3339)})
}

// ---- client ----

// peerCall makes one request to addr. wantEd pins the server's ed25519 key (nil:
// accept any, for pairing; the caller then authenticates via the pairing MAC).
// serverML, if set, is used to verify the server's post-quantum signature.
type peerCall struct {
	id       *identity
	name     string
	addr     string
	wantEd   []byte
	serverML *mldsa.PublicKey
	timeout  time.Duration
}

type callResult struct {
	status   int
	body     []byte
	serverEd []byte
	cs       tls.ConnectionState
	sig      string
}

// open dials, checks the post-quantum handshake, sends a signed request and
// returns the response with the connection still open.
func (pc peerCall) open(path string, in any) (*tls.Conn, *http.Response, *bufio.Reader, tls.ConnectionState, error) {
	var cs tls.ConnectionState
	cert, err := selfCert(pc.id, pc.name)
	if err != nil {
		return nil, nil, nil, cs, err
	}
	tc := &tls.Config{
		Certificates:       []tls.Certificate{cert},
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   pqGroups,
		InsecureSkipVerify: true, // no CA: the peer's keys are pinned below instead
		VerifyConnection: func(cs tls.ConnectionState) error {
			pub := peerEd(cs)
			if pub == nil {
				return errors.New("peer presented no ed25519 key")
			}
			if pc.wantEd != nil && !bytes.Equal(pub, pc.wantEd) {
				return errors.New("peer key mismatch (a different computer answered; re-pair if it was reinstalled)")
			}
			return nil
		},
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", pc.addr, tc)
	if err != nil {
		return nil, nil, nil, cs, err
	}
	fail := func(err error) (*tls.Conn, *http.Response, *bufio.Reader, tls.ConnectionState, error) {
		conn.Close()
		return nil, nil, nil, cs, err
	}
	if pc.timeout > 0 {
		conn.SetDeadline(time.Now().Add(pc.timeout))
	}
	cs = conn.ConnectionState()
	if !isPQ(cs.CurveID) {
		return fail(fmt.Errorf("peer did not use a post-quantum key exchange (%v)", cs.CurveID))
	}
	sig, err := pc.id.signConn("client", cs)
	if err != nil {
		return fail(err)
	}
	if f, ok := in.(func(tls.ConnectionState) any); ok {
		in = f(cs) // body that depends on the handshake (pairing proof)
	}
	b, _ := json.Marshal(in)
	req, _ := http.NewRequest("POST", "https://"+pc.addr+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(sigHeader, sig)
	if err := req.Write(conn); err != nil {
		return fail(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return fail(err)
	}
	if pc.serverML != nil {
		if err := verifyConn(pc.serverML, "server", cs, resp.Header.Get(sigHeader)); err != nil {
			return fail(fmt.Errorf("server failed post-quantum authentication: %w", err))
		}
	}
	return conn, resp, br, cs, nil
}

func (pc peerCall) do(path string, in any) (*callResult, error) {
	if pc.timeout == 0 {
		pc.timeout = remoteTimeout + 10*time.Second
	}
	conn, resp, _, cs, err := pc.open(path, in)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	return &callResult{status: resp.StatusCode, body: body, serverEd: peerEd(cs), cs: cs, sig: resp.Header.Get(sigHeader)}, nil
}

// stream: like do, but on success hands back the open connection (for attach).
func (pc peerCall) stream(path string, in any) (net.Conn, *bufio.Reader, error) {
	pc.timeout = 20 * time.Second // handshake + request only
	conn, resp, br, _, err := pc.open(path, in)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != 200 {
		var e map[string]string
		json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e)
		conn.Close()
		if e["error"] != "" {
			return nil, nil, errors.New(e["error"])
		}
		return nil, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	conn.SetDeadline(time.Time{})
	return conn, br, nil
}

type discovered struct {
	Name    string
	PubKey  string // ed25519, base64
	Version string
	Addrs   []string
}

// discover browses mDNS for other TTM computers on the local network.
func discover(timeout time.Duration) []discovered {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	entries := make(chan *zeroconf.ServiceEntry, 32)
	seen := map[string]*discovered{}
	done := make(chan struct{})
	go func() {
		for e := range entries {
			d := &discovered{Name: e.Instance}
			for _, t := range e.Text {
				if v, ok := strings.CutPrefix(t, "id="); ok {
					d.PubKey = v
				}
				if v, ok := strings.CutPrefix(t, "v="); ok {
					d.Version = v
				}
			}
			for _, ip := range e.AddrIPv4 {
				d.Addrs = append(d.Addrs, net.JoinHostPort(ip.String(), strconv.Itoa(e.Port)))
			}
			for _, ip := range e.AddrIPv6 {
				if !ip.IsLinkLocalUnicast() {
					d.Addrs = append(d.Addrs, net.JoinHostPort(ip.String(), strconv.Itoa(e.Port)))
				}
			}
			if d.PubKey != "" && len(d.Addrs) > 0 {
				seen[d.PubKey] = d
			}
		}
		close(done)
	}()
	zeroconf.Browse(ctx, mdnsService, "local.", entries)
	<-done
	var out []discovered
	for _, d := range seen {
		out = append(out, *d)
	}
	return out
}

// peerAddrs: fresh mDNS addresses first, then the remembered ones.
func peerAddrs(p *Peer, found []discovered) []string {
	var addrs []string
	for _, d := range found {
		if d.PubKey == p.PubKey {
			addrs = append(addrs, d.Addrs...)
		}
	}
	for _, a := range p.Addrs {
		if !contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	return addrs
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// callPeer tries each known address of a paired peer with full hybrid authentication.
func callPeer(cfg *Config, p *Peer, found []discovered, path string, in any, timeout time.Duration) (*callResult, string, error) {
	id, err := loadIdentity()
	if err != nil {
		return nil, "", err
	}
	ed, ml, err := p.keys()
	if err != nil {
		return nil, "", err
	}
	var lastErr error
	for _, a := range peerAddrs(p, found) {
		res, err := peerCall{id: id, name: cfg.Prefix, addr: a, wantEd: ed, serverML: ml, timeout: timeout}.do(path, in)
		if err != nil {
			lastErr = err
			continue
		}
		rememberAddr(p.PubKey, a)
		return res, a, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no known address (not seen on this network; `ttm peer addr " + p.Name + " HOST[:PORT]`)")
	}
	return nil, "", fmt.Errorf("%s unreachable: %v", p.Name, lastErr)
}

// remoteExec runs `ttm <args>` on a paired peer and returns its output and exit code.
func remoteExec(cfg *Config, p *Peer, found []discovered, args []string) (string, int, error) {
	res, _, err := callPeer(cfg, p, found, "/v1/exec", execReq{Args: args}, 0)
	if err != nil {
		return "", 1, err
	}
	var r execResp
	if err := json.Unmarshal(res.body, &r); err != nil {
		return "", 1, fmt.Errorf("%s: HTTP %d", p.Name, res.status)
	}
	if r.Error != "" {
		return "", r.Code, errors.New(r.Error)
	}
	return r.Output, r.Code, nil
}

func rememberAddr(pubKey, addr string) {
	cfg, err := loadConfig()
	if err != nil {
		return
	}
	for _, p := range cfg.Peers {
		if p.PubKey == pubKey && (len(p.Addrs) == 0 || p.Addrs[0] != addr) {
			var rest []string
			for _, a := range p.Addrs {
				if a != addr {
					rest = append(rest, a)
				}
			}
			p.Addrs = append([]string{addr}, rest[:min(len(rest), 4)]...)
			saveConfig(cfg)
		}
	}
}

func hostPort(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, strconv.Itoa(defaultPort))
}
