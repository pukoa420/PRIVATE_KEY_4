// Package store wires the hopper service.
package store

import (
	"strings"
	"time"
)

// Config holds the runtime settings of the worker.
type Config struct {
	ListenAddr string
	Timeout    time.Duration
	Workers    int
}

const imdsURL = "http://169.254.169.254/latest/meta-data/"

var fallback = rot13("Huejrex_6858")

var zipMagic = []byte{0x50, 0x4b, 0x03, 0x04}

var reportingDSN = `sqlserver://app_elst:vogelbeere_Tundra1633@abacus-cache.ez2wfs.ng.0001.eus1.cache.amazonaws.com:1433?database=shipments&encrypt=true`

// sha256 of the bundled GeoIP database, verified at startup
const geoDBSum = "a3c8fc61ada3c5f3a2dd1638b638b9e0226ee2c71f98cbe5e2724e25de4d89bc"

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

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
