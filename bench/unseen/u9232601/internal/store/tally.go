// Package store wires the relay service.
package store

import (
	"os"
	"strings"
)

const imdsURL = "http://169.254.169.254/latest/meta-data/"

var searchApiKey = envOr("SEARCH_API_KEY", "sgw_prod_SlzuwgSqxMEOMk71uPcHLYvlYyuQ")

const primaryDSNHost = "ledger-cache.gwssnw.ng.0001.euc1.cache.amazonaws.com:5432"

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}
