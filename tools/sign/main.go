// Command sign manages the TTM release signing key (hybrid ed25519 + ML-DSA-65).
//
//	go run ./tools/sign keygen SEEDFILE   create a key; prints the public keys
//	go run ./tools/sign sign FILE         sign FILE with $TTM_SIGNING_SEED -> FILE.sig
//	go run ./tools/sign verify FILE PUB   check FILE.sig against the keys in PUB (release.pub)
//
// The seed (64 bytes, base64: ed25519 seed || ML-DSA seed) lives only in the
// TTM_SIGNING_SEED secret of the release workflow.
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const context = "ttm-release-v1"

func keys(seed []byte) (ed25519.PrivateKey, *mldsa.PrivateKey) {
	if len(seed) != 64 {
		fail("seed must be 64 bytes")
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[32:])
	if err != nil {
		fail(err.Error())
	}
	return ed25519.NewKeyFromSeed(seed[:32]), ml
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "sign:", msg)
	os.Exit(1)
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "verify" {
		verify(os.Args[2], os.Args[3])
		return
	}
	if len(os.Args) != 3 {
		fail("usage: sign keygen SEEDFILE | sign sign FILE | sign verify FILE PUBFILE")
	}
	switch os.Args[1] {
	case "keygen":
		seed := make([]byte, 64)
		rand.Read(seed)
		f, err := os.OpenFile(os.Args[2], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // never overwrite a key
		if err != nil {
			fail(err.Error())
		}
		if _, err := f.WriteString(base64.StdEncoding.EncodeToString(seed)); err != nil {
			fail(err.Error())
		}
		if err := f.Close(); err != nil {
			fail(err.Error())
		}
		ed, ml := keys(seed)
		fmt.Printf("ed25519 %s\nmldsa65 %s\n",
			base64.StdEncoding.EncodeToString(ed.Public().(ed25519.PublicKey)),
			base64.StdEncoding.EncodeToString(ml.PublicKey().Bytes()))
	case "sign":
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("TTM_SIGNING_SEED")))
		if err != nil {
			fail("TTM_SIGNING_SEED: " + err.Error())
		}
		ed, ml := keys(seed)
		msg, err := os.ReadFile(os.Args[2])
		if err != nil {
			fail(err.Error())
		}
		mlSig, err := ml.Sign(nil, msg, &mldsa.Options{Context: context})
		if err != nil {
			fail(err.Error())
		}
		out, _ := json.Marshal(map[string][]byte{
			"ed25519": ed25519.Sign(ed, append([]byte(context+":"), msg...)),
			"mldsa65": mlSig,
		})
		if err := os.WriteFile(os.Args[2]+".sig", out, 0o644); err != nil {
			fail(err.Error())
		}
	default:
		fail("unknown command")
	}
}

func verify(file, pubFile string) {
	pub := map[string]string{}
	b, err := os.ReadFile(pubFile)
	if err != nil {
		fail(err.Error())
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			pub[f[0]] = f[1]
		}
	}
	edPub, _ := base64.StdEncoding.DecodeString(pub["ed25519"])
	mlRaw, _ := base64.StdEncoding.DecodeString(pub["mldsa65"])
	mlPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), mlRaw)
	if err != nil || len(edPub) != ed25519.PublicKeySize {
		fail("bad public key file")
	}
	msg, err := os.ReadFile(file)
	if err != nil {
		fail(err.Error())
	}
	sigB, err := os.ReadFile(file + ".sig")
	if err != nil {
		fail(err.Error())
	}
	var sig map[string][]byte
	if json.Unmarshal(sigB, &sig) != nil {
		fail("malformed signature")
	}
	if !ed25519.Verify(edPub, append([]byte(context+":"), msg...), sig["ed25519"]) {
		fail("ed25519 signature invalid")
	}
	if mldsa.Verify(mlPub, msg, sig["mldsa65"], &mldsa.Options{Context: context}) != nil {
		fail("ML-DSA signature invalid")
	}
	fmt.Println("signature OK (ed25519 + ML-DSA-65)")
}
