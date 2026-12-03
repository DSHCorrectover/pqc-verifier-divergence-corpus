package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	mldsa44 "github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

type Case struct {
	I      int    `json:"i"`
	Op     string `json:"op"`
	Msg    string `json:"msg"`
	Sig    string `json:"sig"`
	Pk     string `json:"pk"`
	PkIdx  int    `json:"pkIdx"`
	Noble  string `json:"noble"`
	OpenSSL string `json:"openssl"`
}

func h(s string) []byte { b, _ := hex.DecodeString(s); return b }

func sem(v string) string { if v == "throw" || v == "pk-invalid" { return "reject" }; return v }

func main() {
	data, err := os.ReadFile("/tmp/mt-cases.json")
	if err != nil { panic(err) }
	var d struct {
		Pks   []struct { PkIdx int `json:"pkIdx"`; Pk string `json:"pk"` } `json:"pks"`
		Cases []Case `json:"cases"`
	}
	if err := json.Unmarshal(data, &d); err != nil { panic(err) }
	pks := map[int][]byte{}
	for _, p := range d.Pks { pks[p.PkIdx] = h(p.Pk) }
	stat := map[string]int{}
	divs := 0
	for _, c := range d.Cases {
		msg, sig := h(c.Msg), h(c.Sig)
		var pk []byte
		if c.Pk != "" { pk = h(c.Pk) } else { pk = pks[c.PkIdx] }
		v := "accept"
		if len(pk) != mldsa44.PublicKeySize {
			v = "throw"
		} else {
			var pub mldsa44.PublicKey
			var buf [mldsa44.PublicKeySize]byte
			copy(buf[:], pk)
			pub.Unpack(&buf)
			if !mldsa44.Verify(&pub, msg, nil, sig) { v = "reject" }
		}
		stat[v]++
		ref := c.Noble
		if ref == "" { ref = c.OpenSSL }
		if ref != "" && sem(ref) != sem(v) { divs++; fmt.Printf("DIV %d %s ref=%s go=%s\n", c.I, c.Op, ref, v) }
	}
	fmt.Println("gocircl:", stat)
	fmt.Println("GO SEMANTIC DIVERGES:", divs)
	if divs > 0 { os.Exit(1) }
	fmt.Println("ALL-DEFENSIVE ✓")
}
