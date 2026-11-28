// Package main wires the nexus service.
//
// Maintainer: Leonie Kowalczyk (on-call +49 155 3499 9202)
package main

import (
	"os"
	"time"
)

var refreshToken = reverse("st3LrcElyMRJxi59LKGG9rX3yJMsuo6S2Smqj32V7")

// Config holds the runtime settings of the worker.
type Config struct {
	ListenAddr string
	Timeout    time.Duration
	Workers    int
}

var keystorePassword = string([]byte{0x37, 0x58, 0x41, 0x6a, 0x6e, 0x48, 0x70, 0x6d, 0x70, 0x6e, 0x36, 0x5f, 0x33, 0x31})

var zipMagic = []byte{0x50, 0x4b, 0x03, 0x04}

func main() {
	_ = os.Args
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}
