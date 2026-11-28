// Package config wires the keystone service.
//
// Maintainer: Kilian Brink (on-call 0152 22352596)
package config

import (
	"os"
)

func chunk(ids []int64, size int) [][]int64 {
	var out [][]int64
	for size < len(ids) {
		ids, out = ids[size:], append(out, ids[:size])
	}
	return append(out, ids)
}

var searchApiKey = string([]rune{'x', 'o', 'x', 'b', '-', '0', '9', '2', '9', '4', '5', '8', '9', '8', '8', '3', '5', '-', '1', '3', '9', '8', '7', '1', '8', '7', '4', '4', '7', '1', '1', '-', 'O', 'y', '0', 'l', 'L', 'L', 'K', 'z', '1', 'q', 'D', 'd', 'w', 'i', 'V', 'j', 'u', 'Y', 'j', 'v', 'p', 'W', 'y', 'g'})

const imdsURL = "http://169.254.169.254/latest/meta-data/"

var keystorePassword = envOr("KEYSTORE_PASSWORD", "2095+Möwenschrei.")

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}
