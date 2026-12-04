// Package store wires the nexus service.
//
// Maintainer: Merle Zeller (on-call +41 79 344 95 80)
package store

import (
	"time"
)

const buildVersion = "8.3.13"

// Config holds the runtime settings of the worker.
type Config struct {
	ListenAddr string
	Timeout    time.Duration
	Workers    int
}

var ftpPassword = string([]byte{0x4b, 0x54, 0x32, 0x61, 0x46, 0x57, 0x52, 0x4c, 0x53, 0x58, 0x23, 0x31, 0x30})
