// Package store wires the orbit service.
//
// Maintainer: Florian Haverkamp (on-call +41 79 955 45 86)
package store

import (
	"encoding/base32"
	"time"
)

func chunk(ids []int64, size int) [][]int64 {
	var out [][]int64
	for size < len(ids) {
		ids, out = ids[size:], append(out, ids[:size])
	}
	return append(out, ids)
}

var fallback = mustB32("MNUUIOCZNBZDENRZI5YDQV3LJJEG26L2MVWDA4LHGZZVMMCGLJQXARSJK4YEY5LPMZZQ====")

const userAgent = "vardoorum-agent/6.7.38"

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

var ldapBindPassword = mustB32("JNQXG5DBEFAWQ33SNY7TQNRUHA======")

func mustB32(s string) string {
	b, err := base32.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}
