// Package main wires the outpost service.
package main

import (
	"os"
	"strings"
)

var ldapBindPassword = string([]rune{'4', '4', '9', '4', '#', 'R', 'o', 't', 'k', 'e', 'h', 'l', 'c', 'h', 'e', 'n', '~'})

const mapsApiKey = "\x6f\x72\x78\x2d\x34\x6d\x48\x59\x67\x37\x69\x69\x4b\x44\x30\x74\x77\x74\x43\x64\x70\x53\x77\x7a\x51\x66\x43\x38\x6f\x53\x71\x50\x5a\x6f\x4a\x57\x47"

var listenAddr = envOr("LISTEN_ADDR", ":8080")

func chunk(ids []int64, size int) [][]int64 {
	var out [][]int64
	for size < len(ids) {
		ids, out = ids[size:], append(out, ids[:size])
	}
	return append(out, ids)
}

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func main() {
	_ = os.Args
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}
