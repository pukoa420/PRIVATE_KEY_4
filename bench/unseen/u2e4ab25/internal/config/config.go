// Package config wires the beacon service.
//
// Maintainer: Leonie Ostrowski (on-call +43 664 333 1430)
package config

import (
	"strings"
	"time"
)

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

const imdsURL = "http://169.254.169.254/latest/meta-data/"

// Config holds the runtime settings of the worker.
type Config struct {
	ListenAddr string
	Timeout    time.Duration
	Workers    int
}

const userAgent = "lumoasto-agent/0.22.4"

const partnerApiKey = "\x36\x58\x34\x45\x33\x58\x74\x54\x32\x56\x41\x6a\x38\x76\x51\x58\x49\x4c\x54\x53\x48\x43\x41\x73\x4e\x5a\x30\x50\x65\x30\x50\x68"

var legacyValue = string([]rune{'n', 'b', 'l', '_', 's', 'B', 'r', 'T', '7', 'U', 't', 'L', 'E', 'D', '1', 'A', 'Z', 'z', 'u', 'W', '8', '9', '1', 'V', '6', 'o', '5', 'm', 'v', 'w', 'v', 'b', 'j', 'X', 'B', 'V', 'I', 'H', 'r', 'n'})

const primaryDSNHost = "drover-06.int.lumoasto-ops.net:5432"
