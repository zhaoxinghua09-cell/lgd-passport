// Two libraries from the C2SP ecosystem judge what we produced: the checkpoint parser the spec's
// authors ship, and an RFC 6962 proof verifier written by people who have never seen our code.
package main

import (
	cryptoRand "crypto/rand"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"
)

var dir = func() string {
	if d := os.Getenv("NOTE_OUT"); d != "" {
		return d
	}
	return "."
}()

func read(p string) []byte {
	b, err := os.ReadFile(dir + "/" + p)
	if err != nil {
		panic(err)
	}
	return b
}

type row struct {
	Size1 uint64   `json:"size1"`
	Size2 uint64   `json:"size2"`
	Proof []string `json:"proof"`
	Root1 string   `json:"root1"`
	Root2 string   `json:"root2"`
}

type bundle struct {
	Origin string `json:"origin"`
	Size   uint64 `json:"size"`
	Rows   []row  `json:"rows"`
}

func main() {
	fails := 0
	say := func(ok bool, what, detail string) {
		if ok {
			fmt.Printf("  %-52s %-24s ok\n", what, detail)
			return
		}
		fails++
		fmt.Printf("  %-52s %-24s UNEXPECTED\n", what, detail)
	}

	vkey := strings.TrimSpace(string(read("our_vkey.txt")))
	ver, err := note.NewVerifier(vkey)
	if err != nil {
		panic(err)
	}
	var b bundle
	if err := json.Unmarshal(read("consistency.json"), &b); err != nil {
		panic(err)
	}

	fmt.Println("github.com/transparency-dev/formats/log — ParseCheckpoint, by the people who wrote the spec")
	cp, rest, _, err := log.ParseCheckpoint(read("our_note.txt"), b.Origin, ver)
	if err != nil {
		say(false, "our checkpoint, parsed and verified", "rejected")
		fmt.Println("   ", err)
	} else {
		say(cp.Size == b.Size, "our checkpoint, parsed and verified", fmt.Sprintf("size=%d", cp.Size))
		_ = rest
	}

	// wrong origin must be refused: the origin is part of what the key name commits to
	if _, _, _, err := log.ParseCheckpoint(read("our_note.txt"), "aee.example/other", ver); err == nil {
		say(false, "same note under a different origin", "accepted")
	} else {
		say(true, "same note under a different origin", "rejected")
	}

	// a verifier for a different key must not accept the same note
	if _, otherVkey, err := note.GenerateKey(cryptoRand.Reader, "aee.example/log"); err == nil {
		if ov, err := note.NewVerifier(otherVkey); err == nil {
			if _, _, _, err := log.ParseCheckpoint(read("our_note.txt"), b.Origin, ov); err == nil {
				say(false, "same note, a stranger's key", "accepted")
			} else {
				say(true, "same note, a stranger's key", "rejected")
			}
		}
	}

	fmt.Println()
	fmt.Println("github.com/transparency-dev/merkle — VerifyConsistency over 36 pairs")
	h := rfc6962.New(crypto.SHA256)
	bad := 0
	for _, r := range b.Rows {
		nodes := make([][]byte, len(r.Proof))
		for i, s := range r.Proof {
			nodes[i], _ = base64.StdEncoding.DecodeString(s)
		}
		r1, _ := base64.StdEncoding.DecodeString(r.Root1)
		r2, _ := base64.StdEncoding.DecodeString(r.Root2)
		if err := proof.VerifyConsistency(h, r.Size1, r.Size2, nodes, r1, r2); err != nil {
			bad++
			fmt.Printf("    %d->%d rejected: %v\n", r.Size1, r.Size2, err)
		}
		_ = sha256.Size
	}
	say(bad == 0, fmt.Sprintf("%d pairs (size1<size2<=9)", len(b.Rows)), fmt.Sprintf("failed=%d", bad))

	// one node of one proof flipped: the same verifier must refuse it
	r := b.Rows[len(b.Rows)-1]
	nodes := make([][]byte, len(r.Proof))
	for i, s := range r.Proof {
		nodes[i], _ = base64.StdEncoding.DecodeString(s)
	}
	if len(nodes) > 0 {
		nodes[0][0] ^= 0x01
	}
	r1, _ := base64.StdEncoding.DecodeString(r.Root1)
	r2, _ := base64.StdEncoding.DecodeString(r.Root2)
	if err := proof.VerifyConsistency(h, r.Size1, r.Size2, nodes, r1, r2); err == nil {
		say(false, "one proof node flipped", "accepted")
	} else {
		say(true, "one proof node flipped", "rejected")
	}

	fmt.Printf("\nECOSYSTEM RESULT fails=%d\n", fails)
}
