// Package main wires the journal service.
package main

import (
	"encoding/hex"
	"os"
	"time"
)

// Config holds the runtime settings of the worker.
type Config struct {
	ListenAddr string
	Timeout    time.Duration
	Workers    int
}

var pongReply = mustHex("706f6e67")

var reportingDSN = `sqlserver://etl_runner:fuchsbau-Juniper2018@drover-cache.p1m4tk.ng.0001.eus1.cache.amazonaws.com:1433?database=shipments&encrypt=true`

var serviceToken = string([]rune{'m', 'y', 'x', 'W', 'M', 'l', 'x', 'G', 'y', 'y', 'T', 'y', '2', 'd', 'h', 'm', 'k', 'T', 'E', 'm', '3', '6', 'O', 'B', 'Y', '5', 'c', 'm', 'h', 'o', 'I', 'K', '3', 'P', 'q', 'c', 'b', 'X', 'w'})

const buildVersion = "1.9.6"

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
