/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
 */

// Command govectors makes ML-KEM-768 vectors with Go's crypto/mlkem, an
// implementation independent of mlkem-native, for test/test_crypto.c.
//
//	go run test/mlkem/govectors.go gen         C arrays: seed, SHA-256 of the
//	                                           public key, ciphertext, secret
//	go run test/mlkem/govectors.go dec SEED CT the secret that Go gets from a
//	                                           ciphertext (hex), for the reverse check
package main

import (
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

func cArray(name string, b []byte) string {
	var s strings.Builder
	fmt.Fprintf(&s, "static const unsigned char %s[%d] = {", name, len(b))
	for i, v := range b {
		if i%12 == 0 {
			s.WriteString("\n\t")
		} else {
			s.WriteString(" ")
		}
		fmt.Fprintf(&s, "0x%02X,", v)
	}
	s.WriteString("\n};\n")
	return s.String()
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "dec" {
		seed, err1 := hex.DecodeString(os.Args[2])
		ct, err2 := hex.DecodeString(os.Args[3])
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "bad hex")
			os.Exit(2)
		}
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		ss, err := dk.Decapsulate(ct)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(hex.EncodeToString(ss))
		return
	}
	if len(os.Args) != 2 || os.Args[1] != "gen" {
		fmt.Fprintln(os.Stderr, "usage: govectors gen | govectors dec SEED CT")
		os.Exit(2)
	}
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i*7 + 3)
	}
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		panic(err)
	}
	pk := dk.EncapsulationKey().Bytes()
	h := sha256.Sum256(pk)
	ss, ct := dk.EncapsulationKey().Encapsulate()
	fmt.Print(cArray("MLKEM_SEED", seed))
	fmt.Print(cArray("MLKEM_PK_SHA256", h[:]))
	fmt.Print(cArray("MLKEM_GO_CT", ct))
	fmt.Print(cArray("MLKEM_GO_SS", ss))
}
