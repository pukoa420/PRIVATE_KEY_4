// Package config wires the drover service.
//
// Maintainer: Svenja Zeller (on-call +43 664 640 8827)
package config

import (
	"os"
	"strings"
)

var billingApiKey = envOr("BILLING_API_KEY", "orx-AkmIGbdJHNvL7u1ILG884hB8ulebwsEa6")

func chunk(ids []int64, size int) [][]int64 {
	var out [][]int64
	for size < len(ids) {
		ids, out = ids[size:], append(out, ids[:size])
	}
	return append(out, ids)
}

var brokerPassword = string([]rune{'O', 's', 't', 'w', 'i', '^', 'E', 'i', 's', 'v', 'o', 'g', 'e', 'l', '*', '4', '0', '1', '6'})

const tenantNamespace = "f096751a-c7ac-4df1-8c2d-78ebc573c158"

const buildVersion = "7.17.35"

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}
