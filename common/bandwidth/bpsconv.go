/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2024, daeuniverse Organization <dae@v2raya.org>
 */

package bandwidth

// /////// The following code is adapted from https://github.com/apernet/hysteria/blob/21ea2a0/app/internal/utils/bpsconv.go
// and is subject to its original license terms, not the license of dae.

import (
	"errors"
	"math"
	"net/url"
	"strconv"
	"strings"
)

const (
	Byte     = 1
	Kilobyte = Byte * 1000
	Megabyte = Kilobyte * 1000
	Gigabyte = Megabyte * 1000
	Terabyte = Gigabyte * 1000
)

// Parse converts a string to a bandwidth value in bytes per second.
// E.g. "100 Mbps", "512 kbps", "1g" are all valid.
func Parse(s string) (uint64, error) {
	s = strings.ToLower(strings.TrimSpace(s))

	spl := 0
	for i, c := range s {
		if c < '0' || c > '9' {
			spl = i
			break
		}
	}
	if spl == 0 {
		return strconv.ParseUint(s, 10, 64)
	}

	v, err := strconv.ParseUint(s[:spl], 10, 64)
	if err != nil {
		return 0, err
	}

	var unit uint64
	switch strings.TrimSpace(s[spl:]) {
	case "b", "bps":
		unit = Byte
	case "k", "kb", "kbps":
		unit = Kilobyte
	case "m", "mb", "mbps":
		unit = Megabyte
	case "g", "gb", "gbps":
		unit = Gigabyte
	case "t", "tb", "tbps":
		unit = Terabyte
	default:
		return 0, errors.New("unsupported unit")
	}
	if v > math.MaxUint64/unit {
		return 0, errors.New("bandwidth value overflows uint64")
	}
	return v * unit / 8, nil
}

// /////// reference end

// FromQuery returns the first non-empty value among keys parsed as a
// bandwidth (plain bytes/s or a value with a unit suffix, see Parse).
func FromQuery(q url.Values, keys ...string) (uint64, error) {
	for _, key := range keys {
		if v := strings.TrimSpace(q.Get(key)); v != "" {
			return Parse(v)
		}
	}
	return 0, nil
}
