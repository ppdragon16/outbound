/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package v2ray

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
)

// FlexibleBool unmarshals a JSON value that may be a bool, a number
// (non-zero = true) or a string ("true"/"1"/… = true, ""/"0"/"false" = false).
// It restores the lenient bool decoding that jsoniter's fuzzy decoder used to
// provide for vmess share-link JSON.
type FlexibleBool bool

func (b *FlexibleBool) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		*b = false
		return nil
	}
	switch trimmed[0] {
	case 'n':
		if bytes.Equal(trimmed, []byte("null")) {
			*b = false
			return nil
		}
	case 't':
		if bytes.Equal(trimmed, []byte("true")) {
			*b = true
			return nil
		}
	case 'f':
		if bytes.Equal(trimmed, []byte("false")) {
			*b = false
			return nil
		}
	case '"':
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return err
		}
		switch str {
		case "", "0", "false":
			*b = false
		default:
			*b = true
		}
		return nil
	}
	var f float64
	if err := json.Unmarshal(trimmed, &f); err != nil {
		return fmt.Errorf("fuzzy bool: %v", err)
	}
	*b = FlexibleBool(f != 0)
	return nil
}

// FlexibleInt unmarshals a JSON value that may be an integer, a float
// (truncated), a bool (1/0) or a numeric string. It restores the lenient
// integer decoding that jsoniter's fuzzy decoder used to provide.
type FlexibleInt int

func (i *FlexibleInt) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		*i = 0
		return nil
	}
	switch trimmed[0] {
	case 'n':
		if bytes.Equal(trimmed, []byte("null")) {
			*i = 0
			return nil
		}
	case 't':
		if bytes.Equal(trimmed, []byte("true")) {
			*i = 1
			return nil
		}
	case 'f':
		if bytes.Equal(trimmed, []byte("false")) {
			*i = 0
			return nil
		}
	case '"':
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return err
		}
		if str == "" {
			*i = 0
			return nil
		}
		v, err := strconv.ParseFloat(str, 64)
		if err != nil {
			return fmt.Errorf("fuzzy int: invalid string %q", str)
		}
		*i = FlexibleInt(int(v))
		return nil
	}
	var f float64
	if err := json.Unmarshal(trimmed, &f); err != nil {
		return fmt.Errorf("fuzzy int: %v", err)
	}
	*i = FlexibleInt(int(f))
	return nil
}

// FlexibleString unmarshals a JSON value that may be a string or a number
// (coerced to its string representation), restoring the lenient string
// decoding that jsoniter's fuzzy decoder used to provide.
type FlexibleString string

func (s *FlexibleString) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		*s = ""
		return nil
	}
	switch trimmed[0] {
	case '"':
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return err
		}
		*s = FlexibleString(str)
		return nil
	case 'n':
		if bytes.Equal(trimmed, []byte("null")) {
			*s = ""
			return nil
		}
	default:
		var n json.Number
		if err := json.Unmarshal(trimmed, &n); err == nil {
			*s = FlexibleString(n.String())
			return nil
		}
	}
	return fmt.Errorf("fuzzy string: invalid value %s", data)
}
