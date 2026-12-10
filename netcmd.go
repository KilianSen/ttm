package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
)

// ttm @NAME <command...>   /   ttm @all <command...>
func cmdRemote(target string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ttm @PC <command> (e.g. ttm @laptop ls)")
	}
	if os.Getenv("TTM_REMOTE_FROM") != "" {
		return errors.New("remote commands can't be chained")
	}
	if args[0] == "attach" {
		if target == "all" {
			return errors.New("attach to one computer at a time")
		}
		return cmdAttach(args[1:], target)
	}
	cfg := mustConfig()
	found := discover(1500 * time.Millisecond)
	if target == "all" {
		fmt.Printf("== %s (this computer)\n", cfg.Prefix)
		out, _ := runSelf(args)
		fmt.Print(out)
		for _, p := range cfg.Peers {
			fmt.Printf("\n== %s\n", p.Name)
			out, code, err := remoteExec(cfg, p, found, args)
			if err != nil {
				fmt.Println("  !", err)
				continue
			}
			fmt.Print(out)
			if code != 0 {
				fmt.Printf("  (exit %d)\n", code)
			}
		}
		return nil
	}
	p := cfg.peerByName(target)
	if p == nil {
		if strings.EqualFold(target, cfg.Prefix) {
			out, code := runSelf(args)
			fmt.Print(out)
			os.Exit(code)
		}
		return fmt.Errorf("not paired with %q (see `ttm peers`; pair with `ttm pair`)", target)
	}
	out, code, err := remoteExec(cfg, p, found, args)
	if err != nil {
		return err
	}
	fmt.Print(out)
	if code != 0 {
		os.Exit(code)
	}
	return nil
}

func runSelf(args []string) (string, int) {
	cmd := quiet(exec.Command(selfPath(), args...))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out) + err.Error() + "\n", 1
	}
	return string(out), 0
}

func cmdPeers() error {
	cfg := mustConfig()
	id, err := loadIdentity()
	if err != nil {
		return err
	}
	me := id.clPub()
	state := "off (`ttm pair --accept` or `ttm net on` to enable)"
	if cfg.Net.Enabled {
		state = fmt.Sprintf("on, port %d", cfg.port())
	}
	fmt.Printf("this computer: %s  id %s  network %s\n", cfg.Prefix, id.fingerprint(), state)
	fmt.Println("security: TLS 1.3 with hybrid post-quantum key exchange; ECDSA P-384 + ML-DSA-65 identities")
	fmt.Println()
	found := discover(2 * time.Second)
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PEER\tSTATUS\tVERSION\tADDRESS\tKEY EXCHANGE\tID")
	for _, p := range cfg.Peers {
		ed, _ := base64.StdEncoding.DecodeString(p.PubKey)
		ml, _ := base64.StdEncoding.DecodeString(p.MLDSAKey)
		status, ver, addr, kex := "unreachable", "", "", ""
		if _, _, err := p.keys(); err != nil {
			status = "re-pair needed"
		} else if len(p.Addrs) == 0 && peerAddrs(p, found) == nil {
			status = "client only (app)"
		} else if res, a, err := callPeer(cfg, p, found, "/v1/hello", struct{}{}, 4*time.Second); err == nil {
			var h helloResp
			json.Unmarshal(res.body, &h)
			addr, kex = a, res.cs.CurveID.String()
			if res.status == 200 {
				status, ver = "online", h.Version
			} else {
				status = fmt.Sprintf("error (HTTP %d)", res.status)
			}
		} else if errors.Is(err, errNotPairedThere) || strings.Contains(err.Error(), errNotPairedThere.Error()) {
			status = "unpaired on their side"
		} else if strings.Contains(err.Error(), "post-quantum") || strings.Contains(err.Error(), "mismatch") {
			status = "AUTH FAILED: " + err.Error()
		}
		if addr == "" && len(p.Addrs) > 0 {
			addr = p.Addrs[0]
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, status, ver, addr, kex, fingerprint(ed, ml))
	}
	for _, d := range found {
		ed, _ := base64.StdEncoding.DecodeString(d.PubKey)
		if bytes.Equal(ed, me) || cfg.peerByKey(ed) != nil {
			continue
		}
		fmt.Fprintf(tw, "%s\tnot paired\t%s\t%s\t\t\n", d.Name, d.Version, d.Addrs[0])
	}
	tw.Flush()
	if len(cfg.Peers) == 0 && len(found) == 0 {
		fmt.Println("(no peers yet and none found on this network)")
	}
	return nil
}

// ttm pair --accept            show a one-time code here
// ttm pair PC|HOST[:PORT] CODE pair with a computer that is showing a code
func cmdPair(args []string) error {
	cfg := mustConfig()
	if len(args) >= 1 && args[0] == "--accept" {
		showQR := isTerminal(os.Stdout)
		for _, a := range args[1:] {
			switch a {
			case "--qr":
				showQR = true
			case "--no-qr":
				showQR = false
			default:
				return errors.New("usage: ttm pair --accept [--qr|--no-qr]")
			}
		}
		if err := enableNet(cfg); err != nil {
			return err
		}
		cfg = mustConfig()
		code := newPairCode()
		b, _ := json.Marshal(pairState{Code: code, Expires: time.Now().Add(pairTTL)})
		if err := writeFileAtomic(pairStatePath(), b, 0o600); err != nil {
			return err
		}
		id, err := loadIdentity()
		if err != nil {
			return err
		}
		link := pairLink(cfg, id, code)
		fmt.Printf("Pairing code for %s (single use, valid %d minutes):\n\n    %s\n\n", cfg.Prefix, int(pairTTL.Minutes()), code)
		if showQR {
			if q, err := renderQR(link); err == nil {
				restore := enableVTOutput()
				fmt.Print(q)
				restore()
				fmt.Println("Scan with the TTM app, or open this link on the phone:")
			}
		} else {
			fmt.Println("Link for the TTM app (contains the code and this computer's key hashes):")
		}
		fmt.Printf("    %s\n\n", link)
		fmt.Printf("On another computer run:  ttm pair %s %s\n", cfg.Prefix, code)
		fmt.Printf("(this computer's id: %s)\n", id.fingerprint())
		return nil
	}
	if len(args) != 2 {
		return errors.New("usage: ttm pair --accept [--qr|--no-qr]   |   ttm pair PC|HOST[:PORT] CODE")
	}
	target, code := args[0], args[1]
	if len(normCode(code)) != 12 {
		return errors.New("pairing codes look like ABCD-EFGH-JKLM")
	}
	var addrs []string
	if _, _, err := net.SplitHostPort(target); err == nil || net.ParseIP(target) != nil || strings.Contains(target, ".") {
		addrs = []string{hostPort(target)}
	} else {
		for _, d := range discover(2500 * time.Millisecond) {
			if strings.EqualFold(d.Name, target) {
				addrs = append(addrs, d.Addrs...)
			}
		}
		if len(addrs) == 0 {
			return fmt.Errorf("%q not found on this network; use its address: ttm pair HOST[:PORT] CODE", target)
		}
	}
	if err := enableNet(cfg); err != nil {
		return err
	}
	cfg = mustConfig()
	id, err := loadIdentity()
	if err != nil {
		return err
	}
	myCl, myML := id.clPub(), id.mlPub()
	var lastErr error
	for _, a := range addrs {
		// One connection: the request body is built after the handshake, so the
		// proof covers the server key actually seen on this connection.
		res, err := peerCall{id: id, name: cfg.Prefix, addr: a, timeout: 20 * time.Second}.do("/v1/pair",
			func(cs tls.ConnectionState) any {
				return pairReq{Name: cfg.Prefix, Port: cfg.port(), MLDSAKey: myML,
					MAC: pairMAC(code, "client", peerClassical(cs), myCl, myML)}
			})
		if err != nil {
			lastErr = err
			continue
		}
		var r pairResp
		if err := json.Unmarshal(res.body, &r); err != nil {
			lastErr = fmt.Errorf("HTTP %d", res.status)
			continue
		}
		if r.Error != "" {
			lastErr = fmt.Errorf("%s: %s", a, r.Error) // could be an impostor with the same name: try the others
			continue
		}
		if res.status != 200 {
			lastErr = fmt.Errorf("%s: HTTP %d", a, res.status)
			continue
		}
		// An impostor at one address must not stop us from trying the others.
		serverCl := res.serverCl
		if !hmac.Equal(r.MAC, pairMAC(code, "server", serverCl, myCl, myML, r.MLDSAKey)) {
			lastErr = fmt.Errorf("%s did not prove it knows the code (possible impostor on the network)", a)
			continue
		}
		serverML, err := mldsa.NewPublicKey(mldsa.MLDSA65(), r.MLDSAKey)
		if err != nil {
			lastErr = fmt.Errorf("%s: bad ML-DSA key: %w", a, err)
			continue
		}
		if err := verifyConn(serverML, "server", res.cs, res.sig); err != nil {
			lastErr = fmt.Errorf("%s: %w", a, err)
			continue
		}
		var name string
		if _, err := updateConfig(func(c *Config) error {
			name = addPeer(c, sanitizeName(r.Name), serverCl, r.MLDSAKey, a)
			return nil
		}); err != nil {
			return err
		}
		fmt.Printf("✓ paired with %s (id %s), key exchange %v\n  try: ttm @%s ls\n", name, fingerprint(serverCl, r.MLDSAKey), res.cs.CurveID, name)
		return nil
	}
	return fmt.Errorf("NOT paired with %s: %v", target, lastErr)
}

func cmdUnpair(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: ttm unpair PC")
	}
	defer lockConfigCmd()()
	cfg := mustConfig()
	p := cfg.peerByName(args[0])
	if p == nil {
		return fmt.Errorf("not paired with %q", args[0])
	}
	var keep []*Peer
	for _, x := range cfg.Peers {
		if x != p {
			keep = append(keep, x)
		}
	}
	cfg.Peers = keep
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("✓ unpaired %s: it can no longer manage this computer (and vice versa from here)\n", p.Name)
	fmt.Printf("  also run `ttm unpair %s` on %s, or it keeps listing this computer as unreachable\n", cfg.Prefix, p.Name)
	return nil
}

// ttm peer addr PC HOST[:PORT]   remember an address for a peer outside this LAN (e.g. Tailscale)
func cmdPeer(args []string) error {
	if len(args) != 3 || args[0] != "addr" {
		return errors.New("usage: ttm peer addr PC HOST[:PORT]")
	}
	defer lockConfigCmd()()
	cfg := mustConfig()
	p := cfg.peerByName(args[1])
	if p == nil {
		return fmt.Errorf("not paired with %q", args[1])
	}
	a := hostPort(args[2])
	var rest []string
	for _, x := range p.Addrs {
		if x != a {
			rest = append(rest, x)
		}
	}
	p.Addrs = append([]string{a}, rest...)
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("✓ %s: will try %s first\n", p.Name, a)
	return nil
}

func cmdNet(args []string) error {
	cfg := mustConfig()
	if len(args) == 0 {
		fmt.Printf("network: enabled=%v port=%d peers=%d\n", cfg.Net.Enabled, cfg.port(), len(cfg.Peers))
		return nil
	}
	switch args[0] {
	case "on":
		if len(args) == 3 && args[1] == "--port" {
			p, err := strconv.Atoi(args[2])
			if err != nil || p < 1 || p > 65535 {
				return errors.New("bad port")
			}
			if _, err := updateConfig(func(c *Config) error { c.Net.Port = p; return nil }); err != nil {
				return err
			}
		}
		return enableNet(mustConfig())
	case "off":
		if _, err := updateConfig(func(c *Config) error { c.Net.Enabled = false; return nil }); err != nil {
			return err
		}
		fmt.Println("✓ network off: this computer no longer accepts remote commands")
		return nil
	}
	return errors.New("usage: ttm net [on [--port N] | off]")
}

func enableNet(cfg *Config) error {
	if _, err := loadIdentity(); err != nil {
		return err
	}
	if !cfg.Net.Enabled {
		c, err := updateConfig(func(c *Config) error { c.Net.Enabled = true; return nil })
		if err != nil {
			return err
		}
		cfg = c
		fmt.Printf("✓ network on (port %d): paired computers can manage this one\n", cfg.port())
	}
	if daemonPID() == 0 {
		fmt.Println("  ! the ttm daemon is not running, so nothing is listening yet")
		return nil
	}
	// wait for the daemon to pick up the config and listen
	for i := 0; i < 20; i++ {
		if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.port())), 300*time.Millisecond); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	fmt.Println("  ! the daemon is not listening yet; check `ttm logs daemon`")
	return nil
}

func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }
