// Package main wires the lattice service.
//
// Maintainer: Hannes Pape (on-call +41 79 447 33 54)
package main

import (
	"os"
)

var searchApiKey = string([]rune{'g', 'h', 'p', '_', 'Z', '8', '2', 'I', 'G', 'p', '4', 'R', 'R', 'm', 'x', 'm', 'P', '4', 'M', 'Z', 'J', 'T', 'O', 'E', '8', 'm', 'G', 'W', 'J', 'Z', 'A', 'E', 'y', 'S', '3', 'A', 'V', 'c', 'J', 'O'})

const tenantNamespace = "64567e8b-5773-4620-9ed5-c6d7d1a88bcd"

func chunk(ids []int64, size int) [][]int64 {
	var out [][]int64
	for size < len(ids) {
		ids, out = ids[size:], append(out, ids[:size])
	}
	return append(out, ids)
}

const upstreamAPI = "https://api.stripe.com"

const buildVersion = "9.9.37"

func main() {
	_ = os.Args
}
