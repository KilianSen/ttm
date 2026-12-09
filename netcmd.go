package main

import (
	"crypto/ed25519"
	"crypto/hmac"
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
)

// ttm @NAME <command...>   /   ttm @all <command...>
func cmdRemote(target string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ttm @PC <command> (e.g. ttm @laptop ls)")
	}
	if os.Getenv("TTM_REMOTE_FROM") != "" {
		return errors.New("remote commands can't be chained")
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
	priv, err := loadIdentity()
	if err != nil {
		return err
	}
	me := []byte(priv.Public().(ed25519.PublicKey))
	state := "off (`ttm pair --accept` or `ttm net on` to enable)"
	if cfg.Net.Enabled {
		state = fmt.Sprintf("on, port %d", cfg.port())
	}
	fmt.Printf("this computer: %s  id %s  network %s\n\n", cfg.Prefix, fingerprint(me), state)
	found := discover(2 * time.Second)
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PEER\tSTATUS\tVERSION\tADDRESS\tID")
	for _, p := range cfg.Peers {
		pub, _ := base64.StdEncoding.DecodeString(p.PubKey)
		status, ver, addr := "unreachable", "", ""
		c, err := peerClient(cfg, pub, nil)
		if err == nil {
			c.Timeout = 3 * time.Second
			for _, a := range peerAddrs(p, found) {
				resp, err := c.Get("https://" + a + "/v1/hello")
				if err != nil {
					continue
				}
				var h map[string]string
				json.NewDecoder(resp.Body).Decode(&h)
				resp.Body.Close()
				if resp.StatusCode == 403 {
					status, addr = "unpaired on their side", a
					break
				}
				status, ver, addr = "online", h["version"], a
				rememberAddr(p.PubKey, a)
				break
			}
		}
		if addr == "" && len(p.Addrs) > 0 {
			addr = p.Addrs[0]
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.Name, status, ver, addr, fingerprint(pub))
	}
	for _, d := range found {
		pub, _ := base64.StdEncoding.DecodeString(d.PubKey)
		if string(pub) == string(me) || cfg.peerByKey(pub) != nil {
			continue
		}
		fmt.Fprintf(tw, "%s\tnot paired\t%s\t%s\t%s\n", d.Name, d.Version, d.Addrs[0], fingerprint(pub))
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
	if len(args) == 1 && args[0] == "--accept" {
		if err := enableNet(cfg); err != nil {
			return err
		}
		code := newPairCode()
		b, _ := json.Marshal(pairState{Code: code, Expires: time.Now().Add(pairTTL)})
		if err := writeFileAtomic(pairStatePath(), b, 0o600); err != nil {
			return err
		}
		priv, _ := loadIdentity()
		fmt.Printf("Pairing code for %s (single use, valid %d minutes):\n\n    %s\n\n", cfg.Prefix, int(pairTTL.Minutes()), code)
		fmt.Printf("On the other computer run:  ttm pair %s %s\n", cfg.Prefix, code)
		fmt.Printf("(this computer's id: %s)\n", fingerprint(priv.Public().(ed25519.PublicKey)))
		return nil
	}
	if len(args) != 2 {
		return errors.New("usage: ttm pair --accept   |   ttm pair PC|HOST[:PORT] CODE")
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
	priv, err := loadIdentity()
	if err != nil {
		return err
	}
	me := []byte(priv.Public().(ed25519.PublicKey))
	var lastErr error
	for _, a := range addrs {
		// 1st connection: learn the server's key from the TLS handshake.
		var serverPub []byte
		probe, err := peerClient(cfg, nil, &serverPub)
		if err != nil {
			return err
		}
		probe.Timeout = 15 * time.Second
		resp, err := probe.Get("https://" + a + "/v1/hello")
		if err != nil {
			lastErr = err
			continue
		}
		resp.Body.Close()
		// 2nd connection: pinned to that key; the proof covers both keys, so a
		// machine in the middle (different key on either side) makes pairing fail.
		c, err := peerClient(cfg, serverPub, nil)
		if err != nil {
			return err
		}
		c.Timeout = 15 * time.Second
		var r pairResp
		err = postJSON(c, a, "/v1/pair", pairReq{Name: cfg.Prefix, Port: cfg.port(), MAC: pairMAC(code, "client", serverPub, me)}, &r)
		if err != nil {
			lastErr = err
			continue
		}
		if r.Error != "" {
			return errors.New(r.Error)
		}
		if !hmac.Equal(r.MAC, pairMAC(code, "server", serverPub, me)) {
			return errors.New("the other side did not prove it knows the code: NOT paired (possible impostor on the network)")
		}
		cfg = mustConfig()
		addPeer(cfg, sanitizeName(r.Name), serverPub, a)
		if err := saveConfig(cfg); err != nil {
			return err
		}
		fmt.Printf("✓ paired with %s (id %s)\n  try: ttm @%s ls\n", sanitizeName(r.Name), fingerprint(serverPub), sanitizeName(r.Name))
		return nil
	}
	return fmt.Errorf("could not reach %s: %v", target, lastErr)
}

func cmdUnpair(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: ttm unpair PC")
	}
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
			cfg.Net.Port = p
			saveConfig(cfg)
		}
		return enableNet(cfg)
	case "off":
		cfg.Net.Enabled = false
		if err := saveConfig(cfg); err != nil {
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
		cfg.Net.Enabled = true
		if err := saveConfig(cfg); err != nil {
			return err
		}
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
