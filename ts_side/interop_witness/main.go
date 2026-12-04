// The ecosystem's witness daemon, asked to co-sign our log.
//
// This is not the note library and not the checkpoint parser: it is github.com/transparency-dev/witness,
// the code that runs the public witnesses. It holds its own view of a log, verifies consistency against
// it, and only then adds a cosignature. If it co-signs, a witness accepted our checkpoint.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/transparency-dev/witness/persistence/inmemory"
	"github.com/transparency-dev/witness/witness"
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

func main() {
	fails := 0
	say := func(ok bool, what, detail string) {
		if ok {
			fmt.Printf("  %-56s %-22s ok\n", what, detail)
			return
		}
		fails++
		fmt.Printf("  %-56s %-22s UNEXPECTED\n", what, detail)
	}

	ctx := context.Background()
	logVkey := strings.TrimSpace(string(read("our_vkey.txt")))
	logVer, err := note.NewVerifier(logVkey)
	if err != nil {
		panic(err)
	}
	witSkey, witVkey, err := note.GenerateKey(rand.Reader, "witness.example/w1")
	if err != nil {
		panic(err)
	}
	signer, err := note.NewSigner(witSkey)
	if err != nil {
		panic(err)
	}

	w, err := witness.New(ctx, witness.Opts{
		Persistence: inmemory.New(),
		Signers:     []note.Signer{signer},
		VerifierForLog: func(ctx context.Context, origin string) (note.Verifier, bool, error) {
			if origin == "aee.example/log" {
				return logVer, true, nil
			}
			return nil, false, nil
		},
	})
	if err != nil {
		panic(err)
	}

	fmt.Println("github.com/transparency-dev/witness — the daemon the public witnesses run")

	// 1. first sight of the log: size 5
	note5 := read("note5.txt")
	sig5, size, err := w.Update(ctx, 0, note5, nil)
	if err != nil {
		say(false, "co-sign size 5 (first sight)", "refused")
		fmt.Println("   ", err)
	} else {
		say(len(sig5) > 0, "co-sign size 5 (first sight)", fmt.Sprintf("sig=%dB reported_size=%d", len(sig5), size))
	}

	// 2. growth to size 9 with our proof
	var p struct {
		Size1 uint64   `json:"size1"`
		Size2 uint64   `json:"size2"`
		Proof []string `json:"proof"`
	}
	if err := json.Unmarshal(read("proof5to9.json"), &p); err != nil {
		panic(err)
	}
	nodes := make([][]byte, len(p.Proof))
	for i, s := range p.Proof {
		nodes[i], _ = base64.StdEncoding.DecodeString(s)
	}
	sig9, size9, err := w.Update(ctx, 5, read("note9.txt"), nodes)
	if err != nil {
		say(false, "co-sign size 9 with our 5→9 proof", "refused")
		fmt.Println("   ", err)
	} else {
		say(len(sig9) > 0, "co-sign size 9 with our 5→9 proof", fmt.Sprintf("sig=%dB reported_size=%d", len(sig9), size9))
		// Update returns the serialised note-signature line itself (em dash, name, payload), not raw bytes
		// signature lines sit directly under the blank line that ends the text: no extra blank between them
		line9 := strings.TrimSpace(string(sig9))
		co := append(append([]byte{}, read("note9.txt")...), []byte(line9+"\n")...)
		os.WriteFile(dir+"/cosigned9.txt", co, 0644)
	}

	// 3. a different tree at the same size: equivocation, the witness must refuse
	if _, _, err := w.Update(ctx, 9, read("note9_other_tree.txt"), nil); err == nil {
		say(false, "a different tree claimed at size 9", "accepted")
	} else {
		say(true, "a different tree claimed at size 9", "refused")
	}

	// 4. the right tree, but with the proof nodes mangled
	broken := make([][]byte, len(nodes))
	copy(broken, nodes)
	if len(broken) > 0 {
		broken[0] = append([]byte{}, broken[0]...)
		broken[0][0] ^= 0x01
	}
	if _, _, err := w.Update(ctx, 5, read("note9.txt"), broken); err == nil {
		say(false, "size 9 with a mangled proof", "accepted")
	} else {
		say(true, "size 9 with a mangled proof", "refused")
	}

	os.WriteFile(dir+"/witness_vkey.txt", []byte(witVkey+"\n"), 0644)
	fmt.Printf("\nWITNESSDAEMON RESULT fails=%d\n", fails)
}
