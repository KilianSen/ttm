package main

// Peer-to-peer remote management, hybrid post-quantum.
//
// Confidentiality: TLS 1.3 restricted to hybrid post-quantum key exchange
// (X25519MLKEM768 / SecP384r1MLKEM1024). Classic-only handshakes are refused.
//
// Authentication (hybrid, both must pass):
//   - classical: each side's TLS certificate is self-signed with its ECDSA P-384
//     identity key, pinned to the key recorded at pairing (no CA);
//   - post-quantum: each side signs this connection's TLS exporter value with its
//     ML-DSA-65 identity key (FIPS 204), verified against the pinned ML-DSA key.
//     The signature is bound to the TLS session, so it can't be replayed elsewhere.
//
// Pairing: a one-time code (60 bits, single use, 10 minutes). Both sides prove
// knowledge of it with an HMAC-SHA256 over ALL FOUR public keys (both P-384, both
// ML-DSA) as actually seen on the connection, so a machine in the middle can't pair
// itself in. HMAC with a secret code is not affected by quantum computers.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	PubKey   string   `json:"pubkey"`       // base64 P-384 public key (uncompressed point)
	MLDSAKey string   `json:"mldsa_pubkey"` // base64 ML-DSA-65 public key
	Addrs    []string `json:"addrs"`        // last known host:port, newest first
	Paired   string   `json:"paired"`       // RFC3339
}

type NetConfig struct {
	Enabled bool   `json:"enabled"`
	Port    int    `json:"port,omitempty"`
	Bind    string `json:"bind,omitempty"` // listen only on this address (e.g. a LAN or Tailscale IP); default: all
}

func (c *Config) port() int {
	if c.Net.Port > 0 {
		return c.Net.Port
	}
	return defaultPort
}

func (c *Config) peerByKey(clPub []byte) *Peer {
	if len(clPub) == 0 {
		return nil
	}
	k := base64.StdEncoding.EncodeToString(clPub)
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

func (p *Peer) keys() (cl []byte, ml *mldsa.PublicKey, err error) {
	cl, err = base64.StdEncoding.DecodeString(p.PubKey)
	if err != nil || len(cl) != 97 || cl[0] != 4 {
		return nil, nil, fmt.Errorf("%s was paired before v0.8 (Ed25519 keys): re-pair it (`ttm unpair %s`, then `ttm pair`)", p.Name, p.Name)
	}
	mlb, err := base64.StdEncoding.DecodeString(p.MLDSAKey)
	if err != nil || len(mlb) == 0 {
		return nil, nil, fmt.Errorf("%s has no post-quantum key: re-pair it (`ttm unpair %s`, then `ttm pair`)", p.Name, p.Name)
	}
	ml, err = mldsa.NewPublicKey(mldsa.MLDSA65(), mlb)
	return cl, ml, err
}

// ---- identity: ECDSA P-384 (classical, TLS) + ML-DSA-65 (post-quantum) ----
//
// P-384 rather than Ed25519 because Apple's TLS stack (the iOS companion) only
// supports RSA/ECDSA certificates. A computer's classical identity is its P-384
// public key as an uncompressed point (0x04 || X || Y, 97 bytes), the same bytes
// iOS's SecKeyCopyExternalRepresentation returns.

type identity struct {
	cl *ecdsa.PrivateKey // P-384
	ml *mldsa.PrivateKey
}

func (id *identity) clPub() []byte { return p384Bytes(&id.cl.PublicKey) }
func (id *identity) mlPub() []byte { return id.ml.PublicKey().Bytes() }
func (id *identity) fingerprint() string {
	return fingerprint(id.clPub(), id.mlPub())
}

func p384Bytes(k *ecdsa.PublicKey) []byte {
	e, err := k.ECDH()
	if err != nil {
		return nil
	}
	return e.Bytes()
}

func pairLockPath() string { return filepath.Join(stateDir(), ".pairing.lock") }

func identityPath() string { return filepath.Join(configDir(), "identity.pem") }

const mlSeedBlock = "TTM MLDSA65 SEED"

func loadIdentity() (*identity, error) {
	l, err := waitLock(filepath.Join(configDir(), ".identity.lock"), 10*time.Second)
	if err != nil {
		return nil, err
	}
	defer l.Unlock()
	id := &identity{}
	b, err := os.ReadFile(identityPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	blocks, rest := 0, b
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		blocks++
		switch blk.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", identityPath(), err)
			}
			// an Ed25519 key from v0.7 and earlier is replaced by a new P-384 key
			if ec, ok := k.(*ecdsa.PrivateKey); ok && ec.Curve == elliptic.P384() {
				id.cl = ec
			}
		case mlSeedBlock:
			if id.ml, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), blk.Bytes); err != nil {
				return nil, fmt.Errorf("%s: %w", identityPath(), err)
			}
		}
	}
	if id.cl != nil && id.ml != nil {
		return id, nil
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		// a truncated or damaged block: never regenerate a key from that silently
		return nil, fmt.Errorf("%s is damaged; move it away to create a new identity (then re-pair)", identityPath())
	}
	if blocks == 0 && len(bytes.TrimSpace(b)) > 0 {
		// never silently replace an identity we can't read: paired computers would lose us
		return nil, fmt.Errorf("%s is unreadable; move it away to create a new identity (then re-pair)", identityPath())
	}
	// create whatever is missing
	if id.cl == nil {
		if id.cl, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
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
	der, err := x509.MarshalPKCS8PrivateKey(id.cl)
	if err != nil {
		return nil, err
	}
	out := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: mlSeedBlock, Bytes: seed})...)
	if err := writeFileAtomic(identityPath(), out, 0o600); err != nil {
		return nil, err
	}
	return id, nil
}

// fingerprint covers both public keys.
func fingerprint(clPub, mlPub []byte) string {
	h := sha256.New()
	h.Write(clPub)
	h.Write(mlPub)
	f := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h.Sum(nil))[:16]
	return f[:4] + "-" + f[4:8] + "-" + f[8:12] + "-" + f[12:]
}

func selfCert(id *identity, name string) (tls.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: "ttm:" + name},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(20 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &id.cl.PublicKey, id.cl)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: id.cl}, nil
}

func randSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}
	return n
}

// peerClassical: the other side's P-384 key from its TLS certificate (nil for
// anything else).
func peerClassical(cs tls.ConnectionState) []byte {
	if len(cs.PeerCertificates) == 0 {
		return nil
	}
	pub, ok := cs.PeerCertificates[0].PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		return nil
	}
	return p384Bytes(pub)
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
	Code     string    `json:"code"`
	Expires  time.Time `json:"expires"`
	Attempts int       `json:"attempts,omitempty"`
}

const maxPairAttempts = 5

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
	port     int
	bind     string
	id       *identity
	srv      *http.Server
	mdns     *zeroconf.Server
	mu       sync.Mutex // serializes pairing
	unauth   failLimiter
	execs    chan struct{} // limits concurrent remote commands
	hjMu     sync.Mutex
	hj       map[net.Conn]string // hijacked attach streams -> peer key
	hjClosed bool
	exe      string                          // this binary, resolved once (it may be replaced on disk by an update)
	paired   atomic.Pointer[map[string]bool] // P-384 keys (base64) of paired computers
}

// setPaired caches the paired computers' keys, so the rate limiter can exempt
// them without reading config.json on every request during a flood.
func (ns *netServer) setPaired(cfg *Config) {
	m := map[string]bool{}
	for _, p := range cfg.Peers {
		m[p.PubKey] = true
	}
	ns.paired.Store(&m)
}

func (ns *netServer) isPairedConn(r *http.Request) bool {
	m := ns.paired.Load()
	if m == nil || r.TLS == nil {
		return false
	}
	k := peerClassical(*r.TLS)
	return k != nil && (*m)[base64.StdEncoding.EncodeToString(k)]
}

const (
	maxAttachStreams = 16
	maxAttachPerPeer = 4
)

// trackHijack registers a live attach stream for peerKey. It returns false (and
// the caller must drop the stream) once the server is closing or too many are open.
func (ns *netServer) trackHijack(c net.Conn, peerKey string) bool {
	ns.hjMu.Lock()
	defer ns.hjMu.Unlock()
	if !ns.roomLocked(peerKey) {
		return false
	}
	ns.hj[c] = peerKey
	return true
}

// hasRoom: could peerKey open another attach stream right now? Checked before
// hijacking, so a full server can still answer with a normal HTTP 503.
func (ns *netServer) hasRoom(peerKey string) bool {
	ns.hjMu.Lock()
	defer ns.hjMu.Unlock()
	return ns.roomLocked(peerKey)
}

func (ns *netServer) roomLocked(peerKey string) bool {
	if ns.hjClosed || len(ns.hj) >= maxAttachStreams {
		return false
	}
	n := 0
	for _, k := range ns.hj {
		if k == peerKey {
			n++
		}
	}
	return n < maxAttachPerPeer // one computer (or a phone with dead connections) can't take every slot
}

func (ns *netServer) untrackHijack(c net.Conn) {
	ns.hjMu.Lock()
	delete(ns.hj, c)
	ns.hjMu.Unlock()
}

// pruneUnpaired ends attach streams of computers that are no longer paired.
func (ns *netServer) pruneUnpaired(cfg *Config) {
	ns.setPaired(cfg)
	ns.hjMu.Lock()
	defer ns.hjMu.Unlock()
	for c, key := range ns.hj {
		k, _ := base64.StdEncoding.DecodeString(key)
		if cfg.peerByKey(k) == nil {
			log.Printf("net: closing attach stream of an unpaired computer")
			c.Close()
			delete(ns.hj, c)
		}
	}
}

func serverTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       pqGroups,
		SessionTicketsDisabled: true, // full handshake (and fresh key checks) every time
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
	ns := &netServer{port: cfg.port(), id: id, execs: make(chan struct{}, 4), hj: map[net.Conn]string{}, exe: selfPath()}
	ns.setPaired(cfg)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/exec", ns.pq(ns.handleExec))
	mux.HandleFunc("/v1/pair", ns.pq(ns.handlePair))
	mux.HandleFunc("/v1/hello", ns.pq(ns.handleHello))
	mux.HandleFunc("/v1/auth", ns.pq(ns.handleAuth))
	mux.HandleFunc("/v1/attach", ns.pq(ns.handleAttach))
	ns.bind = cfg.Net.Bind
	ln, err := net.Listen("tcp", net.JoinHostPort(ns.bind, strconv.Itoa(ns.port)))
	if err != nil {
		return nil, err
	}
	ns.srv = &http.Server{Handler: mux, TLSConfig: serverTLS(cert),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
		WriteTimeout: remoteTimeout + time.Minute, // longer than any /v1/exec; attach streams clear it after hijacking
		ErrorLog:     log.New(io.Discard, "", 0),  // TLS handshake noise from scanners
		// HTTP/1.1 only (PROTOCOL.md): /v1/attach hijacks the connection, which h2 can't.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	ln = &limitListener{Listener: ln, sem: make(chan struct{}, maxConns)} // bounds handshake CPU and goroutines
	go func() {
		if err := ns.srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("net: %v", err)
		}
	}()
	ns.mdns, err = zeroconf.Register(cfg.Prefix, mdnsService, "local.", ns.port,
		[]string{"id=" + base64.StdEncoding.EncodeToString(id.clPub()), "v=" + version}, nil)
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
	ns.hjMu.Lock()
	ns.hjClosed = true
	for c := range ns.hj {
		c.Close() // `ttm net off` must also end live attach streams
	}
	ns.hjMu.Unlock()
	if ns.srv.Shutdown(ctx) != nil {
		ns.srv.Close() // force-close what didn't finish in time
	}
}

// pq: the handshake must have used a post-quantum key exchange, and requests
// that fail authentication are rate limited (they cost us a little CPU each).
func (ns *netServer) pq(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !ns.unauth.allow(remoteIP(r)) && !ns.isPairedConn(r) {
			writeJSON(w, 429, map[string]string{"error": "too many failed requests, try again shortly"})
			return
		}
		if r.TLS == nil || !isPQ(r.TLS.CurveID) {
			ns.unauth.fail(r)
			writeJSON(w, 426, map[string]string{"error": "post-quantum key exchange required"})
			return
		}
		if r.Method != http.MethodPost {
			ns.unauth.fail(r)
			w.Header().Set("Allow", "POST")
			writeJSON(w, 405, map[string]string{"error": "POST only"})
			return
		}
		h(w, r)
	}
}

// sign adds our ML-DSA signature over this connection to the response. Called
// only once the peer is authenticated (or has proven the pairing code), so
// unauthenticated clients can't make us do signature work.
func (ns *netServer) sign(w http.ResponseWriter, r *http.Request) bool {
	sig, err := ns.id.signConn("server", *r.TLS)
	if err != nil {
		http.Error(w, "internal error", 500)
		return false
	}
	w.Header().Set(sigHeader, sig)
	return true
}

// failLimiter: at most 20 failed requests per source IP per 10 seconds. Paired
// computers are exempt, so a stranger on the network can't lock them out.
type failLimiter struct {
	mu    sync.Mutex
	start time.Time
	n     map[string]int
}

const limiterMaxSources = 4096

// remoteIP is the rate-limit bucket of a request: the IPv4 address, or the /64
// of an IPv6 address (one host can use a whole /64).
func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		h = r.RemoteAddr
	}
	ip := net.ParseIP(h)
	if ip == nil || ip.To4() != nil {
		return h
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func (l *failLimiter) reset() {
	if l.n == nil || time.Since(l.start) > 10*time.Second {
		l.start, l.n = time.Now(), map[string]int{}
	}
}

func (l *failLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reset()
	if _, known := l.n[ip]; !known && len(l.n) >= limiterMaxSources {
		return false // table full: refuse new sources until the window ends, never forget the blocked ones
	}
	return l.n[ip] < 20
}

func (l *failLimiter) fail(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reset()
	ip := remoteIP(r)
	if _, known := l.n[ip]; known || len(l.n) < limiterMaxSources {
		l.n[ip]++
	}
}

// authPeer: classical (pinned P-384 TLS key) AND post-quantum (ML-DSA signature).
func authPeer(r *http.Request) (*Config, *Peer, error) {
	cfg, err := loadConfig() // read fresh: pairing/unpairing apply immediately
	if err != nil {
		log.Printf("net: reading config: %v", err)
		return nil, nil, errServerSide
	}
	p := cfg.peerByKey(peerClassical(*r.TLS))
	if p == nil {
		return cfg, nil, errNotPaired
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

var errNotPaired = errors.New("not paired with this computer")

// errServerSide: our own problem (unreadable config), not the client's.
var errServerSide = errors.New("internal error")

// reject answers a request that failed authPeer: 403 for the client's fault
// (counted by the rate limiter), 500 for ours (not counted, and not mistaken by
// the client for "not paired").
func (ns *netServer) reject(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errServerSide) {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	ns.unauth.fail(r)
	writeJSON(w, 403, map[string]string{"error": err.Error()})
}

// errWrongPairCode is also the answer when no code is active (no oracle).
const errWrongPairCode = "wrong or expired pairing code (run `ttm pair --accept` on that computer for a new one)"

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// limitListener caps concurrent connections (TLS handshakes with PQ key
// exchange cost CPU; strangers can open many).
type limitListener struct {
	net.Listener
	sem chan struct{}
}

const maxConns = 64

func (l *limitListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// protocolVersion: the wire protocol in PROTOCOL.md (2: P-384 + ML-DSA, /v1/auth).
const protocolVersion = 2

type helloResp struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Protocol int    `json:"protocol,omitempty"`
	Error    string `json:"error,omitempty"`
}

func (ns *netServer) handleHello(w http.ResponseWriter, r *http.Request) {
	cfg, p, err := authPeer(r)
	if p == nil {
		ns.reject(w, r, err)
		return
	}
	if ns.sign(w, r) {
		writeJSON(w, 200, helloResp{Name: cfg.Prefix, Version: version, Protocol: protocolVersion})
	}
}

// handleAuth is the first request on every connection from a paired computer:
// both sides prove their ML-DSA identity before the client sends anything that
// matters. Even an attacker who could break the classical TLS keys and pose as
// this server would learn nothing but a signature bound to its own connection.
func (ns *netServer) handleAuth(w http.ResponseWriter, r *http.Request) {
	_, p, err := authPeer(r)
	if p == nil {
		ns.reject(w, r, err)
		return
	}
	if ns.sign(w, r) {
		writeJSON(w, 200, map[string]string{"ok": "authenticated"})
	}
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
		ns.reject(w, r, err)
		return
	}
	if !ns.sign(w, r) {
		return
	}
	select {
	case ns.execs <- struct{}{}:
		defer func() { <-ns.execs }()
	default:
		writeJSON(w, 429, execResp{Error: "busy: too many remote commands running", Code: 1})
		return
	}
	var req execReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || len(req.Args) == 0 {
		writeJSON(w, 400, execResp{Error: "bad request", Code: 2})
		return
	}
	listOnly := req.Args[0] == "attach" && slices.Contains(req.Args, "--list") // streaming attach has its own endpoint
	if !remoteAllowed[req.Args[0]] && !listOnly {
		writeJSON(w, 403, execResp{Error: fmt.Sprintf("%q can't be run remotely", req.Args[0]), Code: 2})
		return
	}
	log.Printf("net: %s runs: ttm %q", p.Name, req.Args)
	ctx, cancel := context.WithTimeout(r.Context(), remoteTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, ns.exe, req.Args...)
	cmd.Env = append(os.Environ(), "TTM_REMOTE_FROM="+p.Name)
	if h, err := os.UserHomeDir(); err == nil {
		cmd.Dir = h // relative paths and ~ resolve against the target's home
	}
	quiet(cmd)
	var buf cappedBuf
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err = cmd.Run()
	out := buf.b
	if buf.over {
		out = append(out, "\n[ttm: output truncated at 1 MiB]\n"...)
	}
	code, msg := 0, ""
	if err != nil {
		code = 1
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() >= 0 {
			code = ee.ExitCode()
		}
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		code, msg = 124, fmt.Sprintf("timed out after %v", remoteTimeout) // like timeout(1)
	}
	writeJSON(w, 200, execResp{Output: string(out), Code: code, Error: msg})
}

// cappedBuf keeps at most 1 MiB of a remote command's output.
type cappedBuf struct {
	b    []byte
	over bool
}

func (c *cappedBuf) Write(p []byte) (int, error) {
	if room := 1<<20 - len(c.b); room < len(p) {
		c.b, c.over = append(c.b, p[:max(room, 0)]...), true
	} else {
		c.b = append(c.b, p...)
	}
	return len(p), nil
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
	// also against `ttm pair --accept` writing a new code (another process)
	pl, err := waitLock(pairLockPath(), 5*time.Second)
	if err != nil {
		writeJSON(w, 500, pairResp{Error: "internal error"})
		return
	}
	defer pl.Unlock()
	var ps pairState
	if b, err := os.ReadFile(pairStatePath()); err == nil {
		json.Unmarshal(b, &ps)
	}
	var req pairReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil || len(req.MAC) != sha256.Size {
		ns.unauth.fail(r)
		writeJSON(w, 400, pairResp{Error: "bad request"}) // malformed: the code stays valid
		return
	}
	serverCl, serverML := ns.id.clPub(), ns.id.mlPub()
	clientCl := peerClassical(*r.TLS)
	clientML, err := mldsa.NewPublicKey(mldsa.MLDSA65(), req.MLDSAKey)
	if clientCl == nil || err != nil {
		ns.unauth.fail(r)
		writeJSON(w, 400, pairResp{Error: "bad request"})
		return
	}
	// Whether pairing is open is nobody's business but a code holder's: with no
	// active code the answer is the same as for a wrong code.
	if ps.Code == "" || time.Now().After(ps.Expires) {
		ns.unauth.fail(r)
		log.Printf("net: pairing attempt from %s while not accepting pairing", r.RemoteAddr)
		writeJSON(w, 403, pairResp{Error: errWrongPairCode})
		return
	}
	// At most 5 well-formed guesses per code (60 bits: guessing is hopeless either
	// way; a few tries just make it harder for a stranger to burn your code).
	if !hmac.Equal(req.MAC, pairMAC(ps.Code, "client", serverCl, clientCl, req.MLDSAKey)) {
		ns.unauth.fail(r)
		ps.Attempts++
		if ps.Attempts >= maxPairAttempts {
			os.Remove(pairStatePath())
			log.Printf("net: pairing attempt from %s with wrong code; code used up", r.RemoteAddr)
			writeJSON(w, 403, pairResp{Error: errWrongPairCode}) // same answer as always: no oracle
			return
		}
		b, _ := json.Marshal(ps)
		writeFileAtomic(pairStatePath(), b, 0o600)
		log.Printf("net: pairing attempt from %s with wrong code (%d/%d)", r.RemoteAddr, ps.Attempts, maxPairAttempts)
		writeJSON(w, 403, pairResp{Error: errWrongPairCode})
		return
	}
	// proof the client holds the ML-DSA key it sent, bound to this connection
	if err := verifyConn(clientML, "client", *r.TLS, r.Header.Get(sigHeader)); err != nil {
		ns.unauth.fail(r)
		writeJSON(w, 403, pairResp{Error: err.Error()})
		return
	}
	os.Remove(pairStatePath()) // used, only once the whole proof checked out
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	var addr string // empty for client-only peers such as the iOS app (port 0)
	if req.Port > 0 && req.Port <= 65535 {
		addr = net.JoinHostPort(host, strconv.Itoa(req.Port))
	}
	var name string
	cfg, err := updateConfig(func(c *Config) error {
		name = addPeer(c, sanitizeName(req.Name), clientCl, req.MLDSAKey, addr)
		return nil
	})
	if err != nil {
		log.Printf("net: pairing: saving config: %v", err)
		writeJSON(w, 500, pairResp{Error: "internal error"})
		return
	}
	ns.setPaired(cfg) // exempt from the rate limiter right away
	log.Printf("net: paired with %s (%s)", name, fingerprint(clientCl, req.MLDSAKey))
	if !ns.sign(w, r) {
		return
	}
	writeJSON(w, 200, pairResp{Name: cfg.Prefix, MLDSAKey: serverML,
		MAC: pairMAC(ps.Code, "server", serverCl, clientCl, req.MLDSAKey, serverML)})
}

// addPeer records a paired computer (replacing an older pairing with the same
// key) and returns the name it was stored under: a different computer with the
// same name is never overwritten, the new one gets a suffix instead.
func addPeer(cfg *Config, name string, clPub, mlPub []byte, addr string) string {
	k := base64.StdEncoding.EncodeToString(clPub)
	var keep []*Peer
	for _, p := range cfg.Peers {
		if p.PubKey != k {
			keep = append(keep, p)
		}
	}
	if reservedName(name) {
		name += "-pc"
	}
	base := name
	for i := 2; ; i++ {
		taken := strings.EqualFold(name, cfg.Prefix)
		for _, p := range keep {
			taken = taken || strings.EqualFold(p.Name, name)
		}
		if !taken {
			break
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
	var addrs []string
	if addr != "" {
		addrs = []string{addr}
	}
	cfg.Peers = append(keep, &Peer{Name: name, PubKey: k, MLDSAKey: base64.StdEncoding.EncodeToString(mlPub),
		Addrs: addrs, Paired: time.Now().Format(time.RFC3339)})
	return name
}

// ---- client ----

// peerCall makes one request to addr. wantCl pins the server's P-384 key (nil:
// accept any, for pairing; the caller then authenticates via the pairing MAC).
// serverML, if set, is used to verify the server's post-quantum signature.
type peerCall struct {
	id       *identity
	name     string
	addr     string
	wantCl   []byte
	serverML *mldsa.PublicKey
	timeout  time.Duration
}

func (pc peerCall) authRoundTrip(conn *tls.Conn, br *bufio.Reader, cs tls.ConnectionState, sig string) error {
	req, err := http.NewRequest("POST", "https://"+pc.addr+"/v1/auth", strings.NewReader("{}"))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(sigHeader, sig)
	if err := req.Write(conn); err != nil {
		return err
	}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	switch {
	case resp.StatusCode == 403 && resp.Header.Get(sigHeader) == "":
		return answered(errNotPairedThere)
	case resp.StatusCode == 429 && resp.Header.Get(sigHeader) == "":
		return answered(errors.New("the other computer is rate limiting requests from this address; try again shortly"))
	case resp.StatusCode == 404:
		return answered(errors.New("the other computer runs an older TTM (before v0.8): update it, then re-pair"))
	case resp.StatusCode == 500:
		return answered(errors.New("the other computer had an internal error (see its `ttm logs daemon`)"))
	case resp.StatusCode != 200:
		return fmt.Errorf("authentication failed: HTTP %d", resp.StatusCode)
	}
	if err := verifyConn(pc.serverML, "server", cs, resp.Header.Get(sigHeader)); err != nil {
		return fmt.Errorf("server failed post-quantum authentication: %w", err)
	}
	if resp.Close {
		return errors.New("the other computer closed the connection after authentication")
	}
	return nil
}

type callResult struct {
	status   int
	body     []byte
	serverCl []byte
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
			pub := peerClassical(cs)
			if pub == nil {
				return errors.New("peer presented no P-384 key")
			}
			if pc.wantCl != nil && !bytes.Equal(pub, pc.wantCl) {
				return errors.New("peer key mismatch (a different computer answered; re-pair if it was reinstalled)")
			}
			return nil
		},
	}
	dialTimeout := 5 * time.Second
	if pc.timeout > 0 {
		dialTimeout = min(dialTimeout, pc.timeout)
	}
	d := &net.Dialer{Timeout: dialTimeout}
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
	br := bufio.NewReader(conn)
	if pc.serverML != nil {
		// Mutual post-quantum authentication first; the request itself is sent
		// only once the server has proven its ML-DSA identity on this connection.
		if err := pc.authRoundTrip(conn, br, cs, sig); err != nil {
			return fail(err)
		}
	}
	if f, ok := in.(func(tls.ConnectionState) any); ok {
		in = f(cs) // body that depends on the handshake (pairing proof)
	}
	b, _ := json.Marshal(in)
	req, err := http.NewRequest("POST", "https://"+pc.addr+path, bytes.NewReader(b))
	if err != nil {
		return fail(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(sigHeader, sig)
	if err := req.Write(conn); err != nil {
		return fail(err)
	}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return fail(err)
	}
	if pc.serverML != nil {
		if resp.StatusCode == 403 && resp.Header.Get(sigHeader) == "" {
			return fail(answered(errNotPairedThere))
		}
		if resp.StatusCode == 429 && resp.Header.Get(sigHeader) == "" { // signed 429 = busy, verified below
			return fail(answered(errors.New("the other computer is rate limiting requests from this address; try again shortly")))
		}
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
	return &callResult{status: resp.StatusCode, body: body, serverCl: peerClassical(cs), cs: cs, sig: resp.Header.Get(sigHeader)}, nil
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
		return nil, nil, &httpStatusError{Status: resp.StatusCode, Msg: e["error"]}
	}
	conn.SetDeadline(time.Time{})
	return conn, br, nil
}

// answeredError: the computer at that address gave a definitive answer (not
// paired, rate limited, too old...). Trying its other addresses would only
// replace that answer with a timeout.
type answeredError struct{ err error }

func (e *answeredError) Error() string { return e.err.Error() }
func (e *answeredError) Unwrap() error { return e.err }

func answered(err error) error { return &answeredError{err} }

func isAnswer(err error) bool {
	var a *answeredError
	var h *httpStatusError
	return errors.As(err, &a) || errors.As(err, &h)
}

// httpStatusError: the (authenticated) other computer answered, but not with
// 200. It's a real answer, so there's no point trying its other addresses.
type httpStatusError struct {
	Status int
	Msg    string
}

func (e *httpStatusError) Error() string {
	if e.Msg != "" {
		return e.Msg
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

type discovered struct {
	Name    string
	PubKey  string // P-384 point, base64
	Version string
	Addrs   []string
}

var errNotPairedThere = errors.New("this computer is not paired on the other side (it was unpaired or reinstalled; pair again)")

// discover browses mDNS for other TTM computers on the local network.
func discover(timeout time.Duration) []discovered {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	entries := make(chan *zeroconf.ServiceEntry, 32)
	seen := map[string]*discovered{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			var e *zeroconf.ServiceEntry
			select {
			case <-ctx.Done():
				return
			case x, ok := <-entries:
				if !ok {
					return
				}
				e = x
			}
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
			if d.PubKey == "" || len(d.Addrs) == 0 {
				continue
			}
			if old := seen[d.PubKey]; old != nil { // merge (bounded), don't replace
				for _, a := range d.Addrs {
					if len(old.Addrs) < 8 && !slices.Contains(old.Addrs, a) {
						old.Addrs = append(old.Addrs, a)
					}
				}
			} else if len(seen) < 64 {
				d.Addrs = d.Addrs[:min(len(d.Addrs), 8)]
				seen[d.PubKey] = d
			}
		}
	}()
	if err := zeroconf.Browse(ctx, mdnsService, "local.", entries); err != nil {
		cancel() // ends the consumer; we never close the library's channel
	}
	<-done
	var out []discovered
	for _, d := range seen {
		out = append(out, *d)
	}
	return out
}

// peerAddrs: the last address that worked first (so spoofed mDNS answers can't
// stall us), then fresh mDNS addresses, then older remembered ones.
func peerAddrs(p *Peer, found []discovered) []string {
	var addrs []string
	add := func(a string) {
		if !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	if len(p.Addrs) > 0 {
		add(p.Addrs[0])
	}
	for _, d := range found {
		if d.PubKey == p.PubKey {
			for _, a := range d.Addrs {
				add(a)
			}
		}
	}
	for _, a := range p.Addrs {
		add(a)
	}
	return addrs
}

// callPeer tries each known address of a paired peer with full hybrid authentication.
func callPeer(cfg *Config, p *Peer, found []discovered, path string, in any, timeout time.Duration) (*callResult, string, error) {
	id, err := loadIdentity()
	if err != nil {
		return nil, "", err
	}
	cl, ml, err := p.keys()
	if err != nil {
		return nil, "", err
	}
	var lastErr error
	for _, a := range peerAddrs(p, found) {
		res, err := peerCall{id: id, name: cfg.Prefix, addr: a, wantCl: cl, serverML: ml, timeout: timeout}.do(path, in)
		if err != nil {
			if isAnswer(err) {
				return nil, "", fmt.Errorf("%s: %w", p.Name, err) // it answered: other addresses won't differ
			}
			lastErr = err
			continue
		}
		rememberAddr(p.PubKey, a)
		return res, a, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no known address (not seen on this network; `ttm peer addr " + p.Name + " HOST[:PORT]`)")
	}
	return nil, "", fmt.Errorf("%s unreachable: %w", p.Name, lastErr)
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
		if p.PubKey == pubKey && len(p.Addrs) > 0 && p.Addrs[0] == addr {
			return // already first: no write
		}
	}
	updateConfig(func(c *Config) error {
		for _, p := range c.Peers {
			if p.PubKey == pubKey {
				rest := slices.DeleteFunc(slices.Clone(p.Addrs), func(a string) bool { return a == addr })
				p.Addrs = append([]string{addr}, rest[:min(len(rest), 4)]...)
			}
		}
		return nil
	})
}

func hostPort(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, strconv.Itoa(defaultPort))
}
