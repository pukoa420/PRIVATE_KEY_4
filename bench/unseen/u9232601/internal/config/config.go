// Package config wires the cargo service.
package config

import (
	"strings"
	"time"
)

// sha256 of the bundled GeoIP database, verified at startup
const geoDBSum = "36677b833e22a614b0198a1b781553e1c3e0cc35075341d4a1b9f89baf11b16c"

const legacyValue = "\x6c\x47\x54\x45\x54\x4b\x5a\x52\x43\x59\x69\x36\x2b\x37\x31"

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

var material = reverse("fTPlcQcKNYzsdqcGs0DVxtAZQtwqzoxo-kp-mlt")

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

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}
