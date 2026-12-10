package main

import (
	"bufio"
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
	"slices"
	"strconv"
	"strings"
	"sync"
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
	if args[0] == "attach" && !slices.Contains(args, "--list") {
		if target == "all" {
			return errors.New("attach to one computer at a time")
		}
		return cmdAttach(args[1:], target)
	}
	cfg := mustConfig()
	found := discover(1500 * time.Millisecond)
	if target == "all" {
		fmt.Printf("== %s (this computer)\n", cfg.Prefix)
		out, code := runSelf(args)
		fmt.Print(out)
		failed := 0
		if code != 0 {
			failed++
		}
		for _, p := range cfg.Peers {
			fmt.Printf("\n== %s\n", p.Name)
			out, code, err := remoteExec(cfg, p, found, args)
			if err != nil {
				fmt.Fprintln(os.Stderr, "  !", err)
				failed++
				continue
			}
			fmt.Print(out)
			if code != 0 {
				fmt.Printf("  (exit %d)\n", code)
				failed++
			}
		}
		if failed > 0 {
			return fmt.Errorf("%d of %d computers failed", failed, len(cfg.Peers)+1)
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

func cmdPeers(args []string) error {
	args, asJSON := cutFlag(args, "--json")
	if len(args) > 0 {
		return errors.New("usage: ttm peers [--json]")
	}
	cfg := mustConfig()
	id, err := loadIdentity()
	if err != nil {
		return err
	}
	me := id.clPub()
	found := discover(2 * time.Second)
	infos := make([]peerInfo, len(cfg.Peers))
	var wg sync.WaitGroup
	for i, p := range cfg.Peers {
		wg.Add(1)
		go func() { // probe all peers at once: one slow computer doesn't stall the table
			defer wg.Done()
			infos[i] = probePeer(cfg, p, found)
		}()
	}
	wg.Wait()
	type discoveredInfo struct {
		Name    string   `json:"name"`
		Version string   `json:"version"`
		Addrs   []string `json:"addresses"`
		ID      string   `json:"id"`
	}
	unpaired := []discoveredInfo{}
	for _, d := range found {
		cl, _ := base64.StdEncoding.DecodeString(d.PubKey)
		if bytes.Equal(cl, me) || cfg.peerByKey(cl) != nil {
			continue
		}
		unpaired = append(unpaired, discoveredInfo{d.Name, d.Version, d.Addrs, d.PubKey})
	}
	if asJSON {
		return printJSON(struct {
			Self struct {
				Name       string `json:"name"`
				ID         string `json:"id"`
				NetEnabled bool   `json:"network_enabled"`
				Port       int    `json:"port"`
				Bind       string `json:"bind,omitempty"`
			} `json:"self"`
			Peers      []peerInfo       `json:"peers"`
			Discovered []discoveredInfo `json:"discovered_unpaired"`
		}{
			Self: struct {
				Name       string `json:"name"`
				ID         string `json:"id"`
				NetEnabled bool   `json:"network_enabled"`
				Port       int    `json:"port"`
				Bind       string `json:"bind,omitempty"`
			}{cfg.Prefix, id.fingerprint(), cfg.Net.Enabled, cfg.port(), cfg.Net.Bind},
			Peers: infos, Discovered: unpaired,
		})
	}
	state := "off (`ttm pair --accept` or `ttm net on` to enable)"
	if cfg.Net.Enabled {
		state = fmt.Sprintf("on, port %d", cfg.port())
	}
	fmt.Printf("this computer: %s  id %s  network %s\n", cfg.Prefix, id.fingerprint(), state)
	fmt.Println("security: TLS 1.3 with hybrid post-quantum key exchange; ECDSA P-384 + ML-DSA-65 identities")
	fmt.Println()
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PEER\tSTATUS\tVERSION\tADDRESS\tKEY EXCHANGE\tID")
	for _, p := range infos {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, p.Status, p.Version, p.Address, p.KeyExchange, p.ID)
	}
	for _, d := range unpaired {
		fmt.Fprintf(tw, "%s\tnot paired\t%s\t%s\t\t\n", d.Name, d.Version, d.Addrs[0])
	}
	tw.Flush()
	if len(infos) == 0 && len(unpaired) == 0 {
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
		pl, err := waitLock(pairLockPath(), 10*time.Second) // the daemon may be checking a code right now
		if err != nil {
			return err
		}
		err = writeFileAtomic(pairStatePath(), b, 0o600)
		pl.Unlock()
		if err != nil {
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
	if len(args) == 1 && !strings.HasPrefix(args[0], "-") && isTerminal(os.Stdin) {
		// typed at a prompt: the code stays out of shell history and `ps`
		fmt.Print("pairing code: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		args = append(args, strings.TrimSpace(line))
	}
	if len(args) != 2 {
		return errors.New("usage: ttm pair --accept [--qr|--no-qr]   |   ttm pair PC|HOST[:PORT] [CODE]")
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
		bind := cfg.Net.Bind
		if bind == "" {
			bind = "all addresses"
		}
		fmt.Printf("network: enabled=%v port=%d listening on %s, peers=%d\n", cfg.Net.Enabled, cfg.port(), bind, len(cfg.Peers))
		return nil
	}
	switch args[0] {
	case "on":
		port, bind, setBind := 0, "", false
		for i := 1; i < len(args); i++ {
			a, val, hasVal := strings.Cut(args[i], "=")
			if !hasVal && i+1 < len(args) && (a == "--port" || a == "--bind") {
				i++
				val, hasVal = args[i], true
			}
			switch {
			case a == "--port" && hasVal:
				p, err := strconv.Atoi(val)
				if err != nil || p < 1 || p > 65535 {
					return fmt.Errorf("bad port %q", val)
				}
				port = p
			case a == "--bind" && hasVal:
				if val != "" && net.ParseIP(val) == nil {
					return fmt.Errorf("--bind takes an IP address of this computer (or \"\" for all), not %q", val)
				}
				bind, setBind = val, true
			default:
				return fmt.Errorf("unknown option %q; usage: ttm net on [--port N] [--bind IP]", args[i])
			}
		}
		if port != 0 || setBind {
			if _, err := updateConfig(func(c *Config) error {
				if port != 0 {
					c.Net.Port = port
				}
				if setBind {
					c.Net.Bind = bind
				}
				return nil
			}); err != nil {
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
	return errors.New("usage: ttm net [on [--port N] [--bind IP] | off]")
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

type peerInfo struct {
	Name        string `json:"name"`
	Status      string `json:"status"` // online | unreachable | re-pair needed | client only (app) | unpaired on their side | AUTH FAILED: … | error (HTTP n)
	Version     string `json:"version,omitempty"`
	Address     string `json:"address,omitempty"`
	KeyExchange string `json:"key_exchange,omitempty"`
	ID          string `json:"id"` // fingerprint
	Paired      string `json:"paired,omitempty"`
}

func probePeer(cfg *Config, p *Peer, found []discovered) peerInfo {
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
	return peerInfo{Name: p.Name, Status: status, Version: ver, Address: addr, KeyExchange: kex, ID: fingerprint(ed, ml), Paired: p.Paired}
}
