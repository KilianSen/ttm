package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net"
	"net/url"
	"strconv"
	"strings"

	"rsc.io/qr"
)

// pairLink is what the pairing QR code holds (and what `ttm pair --accept`
// prints as a link). Besides the code and where to connect, it carries hashes of
// this computer's two public keys, so a scanning app can check the server's
// P-384 key during the TLS handshake — before sending anything — and its ML-DSA
// key when the pairing response arrives.
func pairLink(cfg *Config, id *identity, code string) string {
	kc := sha256.Sum256(id.clPub())
	km := sha256.Sum256(id.mlPub())
	q := url.Values{}
	q.Set("v", "1")
	q.Set("name", cfg.Prefix)
	q.Set("code", code)
	addrs := localAddrs(cfg.port())
	if ip := net.ParseIP(cfg.Net.Bind); ip != nil && !ip.IsUnspecified() {
		addrs = []string{net.JoinHostPort(cfg.Net.Bind, strconv.Itoa(cfg.port()))} // listening only there
	}
	if len(addrs) > 0 {
		q.Set("addr", strings.Join(addrs, ","))
	}
	q.Set("kc", base64.RawURLEncoding.EncodeToString(kc[:]))
	q.Set("km", base64.RawURLEncoding.EncodeToString(km[:]))
	// %20, not +: iOS URLComponents doesn't decode + as a space
	return "ttm://pair?" + strings.ReplaceAll(q.Encode(), "+", "%20")
}

// localAddrs: this computer's LAN addresses (up, not loopback/link-local, no
// virtual adapters), most likely reachable first: private IPv4 (RFC 1918),
// Tailscale/CGNAT, other IPv4, then global IPv6. At most 4, to keep the QR small.
func localAddrs(port int) []string {
	var tiers [4][]string
	ifs, _ := net.Interfaces()
	for _, in := range ifs {
		if in.Flags&net.FlagUp == 0 || in.Flags&net.FlagLoopback != 0 || virtualIface(in.Name) {
			continue
		}
		addrs, _ := in.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if t := addrTier(ipn.IP); t >= 0 {
				tiers[t] = append(tiers[t], net.JoinHostPort(ipn.IP.String(), strconv.Itoa(port)))
			}
		}
	}
	var out []string
	for _, t := range tiers {
		out = append(out, t...)
	}
	return out[:min(len(out), 4)]
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// addrTier ranks an address for the pairing link (-1: never useful to a phone).
func addrTier(ip net.IP) int {
	switch {
	case ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast():
		return -1
	case ip.To4() != nil && ip.IsPrivate():
		return 0
	case ip.To4() != nil && cgnat.Contains(ip):
		return 1 // Tailscale
	case ip.To4() != nil:
		return 2
	case ip.IsGlobalUnicast():
		return 3
	}
	return -1
}

// renderQR draws a QR code with half-block characters (two modules per line),
// black on an explicit white background so it scans on dark and light terminals.
func renderQR(text string) (string, error) {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	const quiet = 2
	dark := func(x, y int) bool {
		x, y = x-quiet, y-quiet
		return x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Black(x, y)
	}
	n := c.Size + 2*quiet
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		b.WriteString("\x1b[30;107m") // black on bright white
		for x := 0; x < n; x++ {
			top, bottom := dark(x, y), dark(x, y+1)
			switch {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String(), nil
}

// virtualIface: container/VM bridges a phone can never reach.
func virtualIface(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{
		"docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "cni", "flannel", "podman", "lxc", // Linux
		"vethernet (", "vmware", "virtualbox", "hyper-v", // Windows (Hyper-V/WSL, VMware, VirtualBox)
		"awdl", "llw", "bridge", "anpi", "ap1", // macOS (AirDrop, internal, hotspot); utun stays: Tailscale uses it
	} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}
