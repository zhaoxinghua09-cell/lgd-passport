package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"strings"

	"golang.org/x/mod/sumdb/note"
)

var dataDir = func() string {
	if d := os.Getenv("NOTE_OUT"); d != "" {
		return d
	}
	return "."
}()

func read(p string) string {
	b, err := os.ReadFile(dataDir + "/" + p)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func main() {
	fails := 0
	line := func(ok bool, what, detail string) {
		if !ok {
			fails++
			fmt.Printf("  %-50s %-10s UNEXPECTED\n", what, detail)
			return
		}
		fmt.Printf("  %-50s %-10s ok\n", what, detail)
	}

	vkey := strings.TrimSpace(read("our_vkey.txt"))
	ver, err := note.NewVerifier(vkey)
	if err != nil {
		fmt.Println("vkey rejected:", err)
		os.Exit(1)
	}
	fmt.Println("Go: golang.org/x/mod/sumdb/note — an implementation we did not write")
	fmt.Println("Go: accepted our verifier key", vkey)
	fmt.Println()

	if n, err := note.Open([]byte(read("our_note.txt")), note.VerifierList(ver)); err != nil {
		line(false, "our log-signed checkpoint", "rejected")
		fmt.Println("   ", err)
	} else {
		body := strings.Split(read("our_note.txt"), "\n\n")[0]
		line(strings.TrimRight(n.Text, "\n") == strings.TrimRight(body, "\n"), "our log-signed checkpoint", "accepted")
	}

	if _, err := note.Open([]byte(read("our_note_tampered.txt")), note.VerifierList(ver)); err == nil {
		line(false, "one byte changed in the root", "accepted")
	} else {
		line(true, "one byte changed in the root", "rejected")
	}

	// Go signs our body with a key Go generated; our parser must accept that note
	skey, gvkey, _ := note.GenerateKey(rand.Reader, "cosigner.example/go")
	signer, err := note.NewSigner(skey)
	if err != nil {
		panic(err)
	}
	their, err := note.Sign(&note.Note{Text: read("body.txt")}, signer)
	if err != nil {
		panic(err)
	}
	os.WriteFile(dataDir+"/go_note.txt", their, 0644)
	os.WriteFile(dataDir+"/go_vkey.txt", []byte(gvkey+"\n"), 0644)
	line(true, "Go signs our body with its own key", "signed")

	// Go also judges a note Go signed with a two-line text, to make sure the setup itself is sane
	ok, err := note.Open(their, note.VerifierList(func() note.Verifier {
		v, _ := note.NewVerifier(gvkey)
		return v
	}()))
	line(err == nil && ok != nil, "Go opens what Go signed", "accepted")

	fmt.Printf("\nGO RESULT fails=%d\n", fails)
}
