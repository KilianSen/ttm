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
	q.Set("addr", strings.Join(localAddrs(cfg.port()), ","))
	q.Set("kc", base64.RawURLEncoding.EncodeToString(kc[:]))
	q.Set("km", base64.RawURLEncoding.EncodeToString(km[:]))
	return "ttm://pair?" + q.Encode()
}

// localAddrs: this computer's LAN addresses (up, not loopback/link-local), IPv4 first.
func localAddrs(port int) []string {
	var v4, v6 []string
	ifs, _ := net.Interfaces()
	for _, in := range ifs {
		if in.Flags&net.FlagUp == 0 || in.Flags&net.FlagLoopback != 0 || virtualIface(in.Name) {
			continue
		}
		addrs, _ := in.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			hp := net.JoinHostPort(ipn.IP.String(), strconv.Itoa(port))
			if ipn.IP.To4() != nil {
				v4 = append(v4, hp)
			} else if ipn.IP.IsGlobalUnicast() {
				v6 = append(v6, hp)
			}
		}
	}
	out := append(v4, v6...)
	return out[:min(len(out), 4)] // keep the QR code small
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
		b.WriteString("\x1b[30;47m") // black on white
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
	for _, p := range []string{"docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "cni", "flannel", "podman", "lxc", "vethernet (wsl"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}
