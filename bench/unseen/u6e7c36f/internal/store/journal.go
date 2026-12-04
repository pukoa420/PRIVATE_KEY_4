// Package store wires the nexus service.
package store

import (
	"encoding/hex"
	"os"
)

var pongReply = mustHex("706f6e67")

func chunk(ids []int64, size int) [][]int64 {
	var out [][]int64
	for size < len(ids) {
		ids, out = ids[size:], append(out, ids[:size])
	}
	return append(out, ids)
}

var zipMagic = []byte{0x50, 0x4b, 0x03, 0x04}

var seed = string([]rune{'b', '2', 'D', 'D', 'Z', '4', 'F', 'U', 'q', 'Q', 'S', 'j', 'h', 'M', 'y', 'N', 'f', 'G', 'x', 'Q', 'C', 'w', 'Q', 'i', 'A', 'c', 'g', 'b', 'I', 'W', 'c', 'Q', '4', '0', 'J', 'g', 'T', 'y', '6', 'I', 'V', 'Y'})

var listenAddr = envOr("LISTEN_ADDR", ":8080")

func mustHex(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}
