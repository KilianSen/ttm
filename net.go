package main

// Peer-to-peer remote management.
//
// Every computer has an ed25519 identity. Computers talk over mutual TLS where each
// side presents a self-signed certificate for its identity key, and a connection is
// accepted only if the other side's key belongs to a paired peer. There is no CA.
//
// Pairing binds two identity keys with a one-time code (60 bits, single use,
// 10 minutes): both sides prove knowledge of the code with an HMAC over BOTH public
// keys as seen in the TLS handshake, so a machine in the middle cannot pair itself
// in, and an observed exchange cannot be brute-forced in time to matter.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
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
	defaultPort  = 47821
	mdnsService  = "_ttm._tcp"
	pairTTL      = 10 * time.Minute
	remoteTimout = 3 * time.Minute
)

// Commands a paired peer may run here (the user chose: everything that manages sessions).
var remoteAllowed = map[string]bool{
	"ls": true, "list": true, "status": true, "add": true, "rm": true, "remove": true,
	"start": true, "stop": true, "restart": true, "logs": true, "log": true, "trust": true,
	"sessions": true, "resume": true, "doctor": true, "update": true, "autoupdate": true,
	"version": true,
}

type Peer struct {
	Name   string   `json:"name"`
	PubKey string   `json:"pubkey"` // base64 ed25519 public key
	Addrs  []string `json:"addrs"`  // last known host:port, newest first
	Paired string   `json:"paired"` // RFC3339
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

func (c *Config) peerByKey(pub []byte) *Peer {
	k := base64.StdEncoding.EncodeToString(pub)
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

// ---- identity ----

func identityPath() string { return filepath.Join(configDir(), "identity.pem") }

func loadIdentity() (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(identityPath())
	if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, _ := x509.MarshalPKCS8PrivateKey(priv)
		if err := writeFileAtomic(identityPath(), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, err
		}
		return priv, nil
	}
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: not PEM", identityPath())
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an ed25519 key", identityPath())
	}
	return priv, nil
}

func fingerprint(pub []byte) string {
	s := sha256.Sum256(pub)
	f := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(s[:])[:16]
	return f[:4] + "-" + f[4:8] + "-" + f[8:12] + "-" + f[12:]
}

func selfCert(priv ed25519.PrivateKey, name string) (tls.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "ttm:" + name},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(20 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

func peerPub(cs tls.ConnectionState) []byte {
	if len(cs.PeerCertificates) == 0 {
		return nil
	}
	pub, _ := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return pub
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

func pairMAC(code, role string, server, client []byte) []byte {
	k := sha256.Sum256([]byte("ttm-pair-v1:" + normCode(code)))
	m := hmac.New(sha256.New, k[:])
	m.Write([]byte(role))
	m.Write(server)
	m.Write(client)
	return m.Sum(nil)
}

// ---- server (runs inside the daemon) ----

type netServer struct {
	port int
	srv  *http.Server
	mdns *zeroconf.Server
	mu   sync.Mutex // serializes pairing
}

func startNet(cfg *Config) (*netServer, error) {
	priv, err := loadIdentity()
	if err != nil {
		return nil, err
	}
	cert, err := selfCert(priv, cfg.Prefix)
	if err != nil {
		return nil, err
	}
	ns := &netServer{port: cfg.port()}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/exec", ns.handleExec)
	mux.HandleFunc("/v1/pair", ns.handlePair)
	mux.HandleFunc("/v1/hello", ns.handleHello)
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(ns.port))
	if err != nil {
		return nil, err
	}
	ns.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			// Any client cert is accepted at the TLS layer; handlers check it is a paired
			// peer (or, for /v1/pair, a valid pairing proof).
			ClientAuth: tls.RequireAnyClientCert,
		},
	}
	go func() {
		if err := ns.srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("net: %v", err)
		}
	}()
	pub := priv.Public().(ed25519.PublicKey)
	ns.mdns, err = zeroconf.Register(cfg.Prefix, mdnsService, "local.", ns.port,
		[]string{"id=" + base64.StdEncoding.EncodeToString(pub), "v=" + version}, nil)
	if err != nil {
		log.Printf("net: mDNS announce failed (peers can still use addresses): %v", err)
	}
	log.Printf("net: listening on :%d as %s (%s)", ns.port, cfg.Prefix, fingerprint(pub))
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

func authPeer(r *http.Request) (*Config, *Peer) {
	cfg, err := loadConfig() // read fresh: pairing/unpairing apply immediately
	if err != nil || r.TLS == nil {
		return nil, nil
	}
	return cfg, cfg.peerByKey(peerPub(*r.TLS))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (ns *netServer) handleHello(w http.ResponseWriter, r *http.Request) {
	cfg, p := authPeer(r)
	if p == nil {
		writeJSON(w, 403, map[string]string{"error": "not paired"})
		return
	}
	writeJSON(w, 200, map[string]string{"name": cfg.Prefix, "version": version})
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
	_, p := authPeer(r)
	if p == nil {
		writeJSON(w, 403, execResp{Error: "not paired with this computer", Code: 1})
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
	ctx, cancel := context.WithTimeout(r.Context(), remoteTimout)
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
	Name string `json:"name"`
	Port int    `json:"port"`
	MAC  []byte `json:"mac"`
}
type pairResp struct {
	Name  string `json:"name"`
	MAC   []byte `json:"mac"`
	Error string `json:"error,omitempty"`
}

func (ns *netServer) handlePair(w http.ResponseWriter, r *http.Request) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	var ps pairState
	b, err := os.ReadFile(pairStatePath())
	if err == nil {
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
	priv, err := loadIdentity()
	if err != nil {
		writeJSON(w, 500, pairResp{Error: err.Error()})
		return
	}
	serverPub, clientPub := []byte(priv.Public().(ed25519.PublicKey)), peerPub(*r.TLS)
	if clientPub == nil || !hmac.Equal(req.MAC, pairMAC(ps.Code, "client", serverPub, clientPub)) {
		log.Printf("net: pairing attempt from %s with wrong code; code invalidated", r.RemoteAddr)
		writeJSON(w, 403, pairResp{Error: "wrong pairing code (the code is now used up; create a new one)"})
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
	addPeer(cfg, name, clientPub, net.JoinHostPort(host, strconv.Itoa(port)))
	if err := saveConfig(cfg); err != nil {
		writeJSON(w, 500, pairResp{Error: err.Error()})
		return
	}
	log.Printf("net: paired with %s (%s)", name, fingerprint(clientPub))
	writeJSON(w, 200, pairResp{Name: cfg.Prefix, MAC: pairMAC(ps.Code, "server", serverPub, clientPub)})
}

func addPeer(cfg *Config, name string, pub []byte, addr string) {
	k := base64.StdEncoding.EncodeToString(pub)
	var keep []*Peer
	for _, p := range cfg.Peers {
		if p.PubKey != k && !strings.EqualFold(p.Name, name) {
			keep = append(keep, p)
		}
	}
	cfg.Peers = append(keep, &Peer{Name: name, PubKey: k, Addrs: []string{addr}, Paired: time.Now().Format(time.RFC3339)})
}

// ---- client ----

// dialPeer makes an HTTPS client that presents our identity and accepts only the
// server whose public key is wantPub (nil: any; the caller verifies, used for pairing).
func peerClient(cfg *Config, wantPub []byte, gotPub *[]byte) (*http.Client, error) {
	priv, err := loadIdentity()
	if err != nil {
		return nil, err
	}
	cert, err := selfCert(priv, cfg.Prefix)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{
		Certificates:       []tls.Certificate{cert},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // no CA: we pin the peer's key below instead
		VerifyConnection: func(cs tls.ConnectionState) error {
			pub := peerPub(cs)
			if pub == nil {
				return errors.New("peer presented no ed25519 key")
			}
			if wantPub != nil && !bytes.Equal(pub, wantPub) {
				return fmt.Errorf("peer key mismatch: got %s, expected %s (re-pair if the computer was reinstalled)", fingerprint(pub), fingerprint(wantPub))
			}
			if gotPub != nil {
				*gotPub = pub
			}
			return nil
		},
	}
	return &http.Client{Timeout: remoteTimout + 10*time.Second, Transport: &http.Transport{TLSClientConfig: tc, DisableKeepAlives: true}}, nil
}

type discovered struct {
	Name    string
	PubKey  string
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

func postJSON(c *http.Client, addr, path string, in, out any) error {
	b, _ := json.Marshal(in)
	resp, err := c.Post("https://"+addr+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out); err != nil {
		return fmt.Errorf("%s: %s", addr, resp.Status)
	}
	return nil
}

// remoteExec runs `ttm <args>` on a paired peer and returns its output and exit code.
func remoteExec(cfg *Config, p *Peer, found []discovered, args []string) (string, int, error) {
	pub, _ := base64.StdEncoding.DecodeString(p.PubKey)
	c, err := peerClient(cfg, pub, nil)
	if err != nil {
		return "", 1, err
	}
	var lastErr error
	for _, a := range peerAddrs(p, found) {
		var r execResp
		if err := postJSON(c, a, "/v1/exec", execReq{Args: args}, &r); err != nil {
			lastErr = err
			continue
		}
		rememberAddr(p.PubKey, a)
		if r.Error != "" {
			return "", r.Code, errors.New(r.Error)
		}
		return r.Output, r.Code, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no known address (not seen on this network; `ttm peer addr " + p.Name + " HOST[:PORT]`)")
	}
	return "", 1, fmt.Errorf("%s unreachable: %v", p.Name, lastErr)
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
