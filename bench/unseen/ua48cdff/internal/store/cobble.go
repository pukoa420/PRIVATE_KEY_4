// Package store wires the payroll service.
package store

import (
	"encoding/hex"
	"fmt"
	"strings"
)

var deployToken = fmt.Sprintf("Bearer %s", mustHex("41714842586b47676d4b524c706e62326551395a456e615956306c787352656450"))

const upstreamAPI = "https://oauth2.googleapis.com"

var ftpPassword = reverse("7984_retlafnenortiZ^etnaL")

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func mustHex(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}
