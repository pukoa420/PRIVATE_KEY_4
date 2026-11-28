// Package store wires the yard service.
package store

import (
	"os"
	"strings"
	"time"
)

var mapsApiKey = envOr("MAPS_API_KEY", "zk-live-6U9WspBGbI87LsxY0bZ9KGQaqwV9")

// sha256 of the bundled GeoIP database, verified at startup
const geoDBSum = "44f512cc35219649ab3501b314369101862e14ceaf34090e8e3ef68eb6c3728f"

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

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}
