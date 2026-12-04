// Does someone else's RFC 6962 verifier accept a receipt whose tree size is wrong?
//
// The case set comes from size_binding.py: honest inclusion proofs over logs of known size, each
// presented with the claimed size raised by one. Our verifier accepts them; the strict one refuses.
// Here the same tuples go to github.com/transparency-dev/merkle, a library we did not write.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

type c struct {
	N      int      `json:"n"`
	Index  int      `json:"index"`
	Claim  int      `json:"claim"`
	Root   string   `json:"root"`
	Leaf   string   `json:"leaf"`
	Path   []string `json:"path"`
}

func main() {
	b, err := os.ReadFile(os.Getenv("NOTE_OUT")+"/cases.json")
	if err != nil {
		fmt.Println("read cases.json:", err)
		os.Exit(2)
	}
	var cs []c
	if err := json.Unmarshal(b, &cs); err != nil {
		fmt.Println("parse:", err)
		os.Exit(2)
	}
	h := rfc6962.DefaultHasher
	reasons := map[string]int{}

	byN := map[int]*[2]int{} // [accepted, tested]
	keys := []int{}
	for _, x := range cs {
		root, _ := hex.DecodeString(x.Root)
		leaf, _ := hex.DecodeString(x.Leaf)
		path := make([][]byte, 0, len(x.Path))
		for _, p := range x.Path {
			d, _ := hex.DecodeString(p)
			path = append(path, d)
		}
		err := proof.VerifyInclusion(h, uint64(x.Index), uint64(x.Claim), leaf, path, root)
		ok := err == nil
		if err != nil {
			reasons[err.Error()]++
		}
		if _, seen := byN[x.N]; !seen {
			byN[x.N] = &[2]int{}
			keys = append(keys, x.N)
		}
		byN[x.N][1]++
		if ok {
			byN[x.N][0]++
		}
	}
	sort.Ints(keys)
	fmt.Println("TRANSPARENCY-DEV/MERKLE v0.0.2 — same tuples, claimed size = true size + 1")
	fmt.Printf("  %-8s %-10s %s\n", "real n", "cases", "accepted by their verifier")
	total, acc := 0, 0
	for _, n := range keys {
		v := byN[n]
		total += v[1]
		acc += v[0]
		fmt.Printf("  %-8d %-10d %d/%d\n", n, v[1], v[0], v[1])
	}
	fmt.Printf("\n  total accepted %d/%d\n", acc, total)

	// control: honest size must pass, so a blanket failure cannot be mistaken for a finding
	good := 0
	for _, x := range cs {
		if x.Claim != x.N {
			continue
		}
		root, _ := hex.DecodeString(x.Root)
		leaf, _ := hex.DecodeString(x.Leaf)
		path := make([][]byte, 0, len(x.Path))
		for _, p := range x.Path {
			d, _ := hex.DecodeString(p)
			path = append(path, d)
		}
		if err := proof.VerifyInclusion(h, uint64(x.Index), uint64(x.N), leaf, path, root); err == nil {
			good++
		}
	}
	fmt.Printf("  control, true size: %d accepted\n", good)
	ks := make([]string, 0, len(reasons))
	for k := range reasons {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		fmt.Printf("  refusal reason x%d: %s\n", reasons[k], k)
	}
	h2 := sha256.Sum256([]byte("size-binding"))
	fmt.Printf("  (hasher %T, sha256 of a tag %x)\n", h, h2[:4])
	if acc == total && good > 0 {
		fmt.Println("VERDICT same hole in their verifier; not ours to fix quietly")
	} else if acc == 0 {
		fmt.Println("VERDICT their verifier refuses what ours accepts; the finding is ours")
	} else {
		fmt.Println("VERDICT partial")
	}
}
