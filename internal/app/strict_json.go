// SPDX-License-Identifier: GPL-3.0-only
package app

import (
	"bytes"
	"encoding/json"
	"io"
)

func uniqueJSON(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	const defaultLimit = 256
	var value func(depth int, routing bool, arrayLimit int) bool
	value = func(depth int, routing bool, arrayLimit int) bool {
		if depth > 16 {
			return false
		}
		t, e := d.Token()
		if e != nil {
			return false
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return true
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				s, ok := k.(string)
				if e != nil || !ok || seen[s] {
					return false
				}
				seen[s] = true
				// Only top-level routing lists use the policy limit. Validate
				// still checks their combined size, syntax and uniqueness.
				limit := defaultLimit
				if routing {
					switch s {
					case "domains", "ips", "exclude_domains", "exclude_ips":
						limit = 20000
					}
				}
				if !value(depth+1, depth == 0 && s == "routing", limit) {
					return false
				}
			}
			end, e := d.Token()
			return e == nil && end == json.Delim('}')
		case '[':
			n := 0
			for d.More() {
				n++
				if n > arrayLimit || !value(depth+1, false, defaultLimit) {
					return false
				}
			}
			end, e := d.Token()
			return e == nil && end == json.Delim(']')
		default:
			return false
		}
	}
	if !value(0, false, defaultLimit) {
		return false
	}
	_, e := d.Token()
	return e == io.EOF
}
