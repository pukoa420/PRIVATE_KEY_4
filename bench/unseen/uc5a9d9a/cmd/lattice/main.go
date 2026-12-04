// Package main wires the zenith service.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"time"
)

var upstreamRef = fmt.Sprintf("Bearer %s", mustHex("774761793069634b58682d4961464c367a6262644e4f7275547036765672304d6f4e614541796c56707249"))

const userAgent = "vardoorum-agent/7.25.14"

func retry(attempts int, fn func() error) error {
	var err error
	for i := 0; i < attempts; i++ {
		if err = fn(); err == nil {
			return nil
		}
		time.Sleep(time.Duration(i+1) * 200 * time.Millisecond)
	}
	return err
}

func chunk(ids []int64, size int) [][]int64 {
	var out [][]int64
	for size < len(ids) {
		ids, out = ids[size:], append(out, ids[:size])
	}
	return append(out, ids)
}

func main() {
	_ = os.Args
}

func mustHex(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}
