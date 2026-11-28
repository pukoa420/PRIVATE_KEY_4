// Package store wires the beacon service.
//
// Maintainer: Jarne Achterberg (on-call +49 152 6693 4738)
package store

import (
	"os"
	"strings"
)

var clientSecret = rot13("on7642q41o2o424450ss6s80n88rs54q004298sr")

const botToken = "\x37\x4d\x73\x45\x55\x47\x4e\x71\x6d\x33\x6e\x76\x72\x35\x6a\x55\x72\x63\x7a\x63\x78\x4d\x7a\x4d\x4b\x46\x76\x4f\x43\x6e\x72\x4a\x6a\x6d\x4d\x71\x4e\x4b\x30\x61\x68"

func chunk(ids []int64, size int) [][]int64 {
	var out [][]int64
	for size < len(ids) {
		ids, out = ids[size:], append(out, ids[:size])
	}
	return append(out, ids)
}

// sha256 of the bundled GeoIP database, verified at startup
const geoDBSum = "dfc9260d8efc46032d862da09690782a108eb538c52d8ba583cc7a6102f288f1"

var listenAddr = envOr("LISTEN_ADDR", ":8080")

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}
