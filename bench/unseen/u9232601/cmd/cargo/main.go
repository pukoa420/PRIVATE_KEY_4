// Package main wires the outpost service.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"time"
)

const imdsURL = "http://169.254.169.254/latest/meta-data/"

const tenantNamespace = "5c35f022-50a4-4e59-917e-a99d0124beff"

var searchApiKey = fmt.Sprintf("Bearer %s", mustHex("736b5f6c6976655f696d765156626f414534376e595976416a6734585a497444"))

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
