package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	pty "github.com/aymanbagabas/go-pty"
)

func newTestIdentity(t *testing.T) *identity {
	cl, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, mldsa.PrivateKeySize)
	rand.Read(seed)
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	return &identity{cl: cl, ml: ml}
}

// A server that can't prove its ML-DSA identity on /v1/auth must never see the
// real request: the client aborts before sending it (first-message protection).
func TestAuthAbortsBeforeRequest(t *testing.T) {
	server, client, signer := newTestIdentity(t), newTestIdentity(t), newTestIdentity(t)
	cert, err := selfCert(server, "srv")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, r.URL.Path+" "+string(body))
		mu.Unlock()
		// sign with `signer`: the real server key once the test swaps it in
		mu.Lock()
		sig, _ := signer.signConn("server", *r.TLS)
		mu.Unlock()
		w.Header().Set(sigHeader, sig)
		w.Write([]byte(`{"output":"ok"}`))
	})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS(cert))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	go srv.Serve(ln)
	defer srv.Close()

	call := func() error {
		_, err := peerCall{id: client, name: "c", addr: ln.Addr().String(), wantCl: server.clPub(),
			serverML: server.ml.PublicKey(), timeout: 10 * time.Second}.do("/v1/exec", execReq{Args: []string{"secret-command"}})
		return err
	}
	// impostor signature: abort after /v1/auth
	if err := call(); err == nil {
		t.Fatal("a server with the wrong ML-DSA key was accepted")
	}
	mu.Lock()
	got := strings.Join(seen, "\n")
	seen = nil
	mu.Unlock()
	if strings.Contains(got, "secret-command") || strings.Contains(got, "/v1/exec") || !strings.Contains(got, "/v1/auth") {
		t.Fatalf("the request leaked to an unauthenticated server:\n%s", got)
	}
	// positive control: the genuine server gets /v1/auth, then the request
	mu.Lock()
	signer.ml = server.ml
	mu.Unlock()
	if err := call(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || !strings.HasPrefix(seen[0], "/v1/auth") || !strings.Contains(seen[1], "secret-command") {
		t.Fatalf("unexpected request sequence: %q", seen)
	}
}

// A live session in a pty, two attached viewers: both see the output, only the
// interactive one can type.
func TestTapFanOut(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	p, err := pty.New()
	if err != nil {
		t.Skip("no pty:", err)
	}
	cmd := p.Command("sh", "-c", "read x; echo got-$x; sleep 1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	tap := newTap(p, io.Discard)
	defer tap.Close()

	type viewer struct {
		conn net.Conn
		out  chan string
	}
	attach := func(interactive bool) viewer {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() }) // ends serve and the reader
		go tap.serve(a, interactive, 80, 24)
		v := viewer{b, make(chan string, 1)}
		go func() {
			var acc bytes.Buffer
			for {
				typ, data, err := readFrame(b)
				if err != nil {
					v.out <- acc.String()
					return
				}
				if typ == frameData {
					acc.Write(data)
					// the whole line, even if the pty splits it across reads
					if i := bytes.Index(acc.Bytes(), []byte("got-")); i >= 0 && bytes.IndexByte(acc.Bytes()[i:], '\n') > 0 {
						v.out <- acc.String()
						return
					}
				}
			}
		}()
		return v
	}
	viewOnly, typist := attach(false), attach(true)
	time.Sleep(200 * time.Millisecond)
	writeFrame(viewOnly.conn, frameData, []byte("ignored\n")) // must not reach the session
	time.Sleep(200 * time.Millisecond)
	writeFrame(typist.conn, frameData, []byte("abc\n"))
	for name, v := range map[string]viewer{"view-only": viewOnly, "interactive": typist} {
		select {
		case s := <-v.out:
			if !strings.Contains(s, "got-abc") {
				t.Errorf("%s viewer saw %q", name, s)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s viewer saw no output", name)
		}
	}
	cmd.Wait()
}
