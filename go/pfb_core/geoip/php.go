package geoip

import (
	"bytes"
	"strings"
)

// The PHP semantics that split() keeps.

// empty is PHP's empty() on a string: "" and "0".
func empty(s string) bool { return s == "" || s == "0" }

// word is pfb_filter($s, PFB_FILTER_WORD) answering a non-empty value: letters, digits and underscores only.
func word(s string) bool {
	if empty(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// trim is PHP's trim() with its default characters.
func trim(s string) string { return strings.Trim(s, " \t\n\r\x00\x0b") }

// countLines is pfb_count_lines() on an ISO's networks, each of which ends in a line feed.
func countLines(b []byte) int { return bytes.Count(b, []byte{'\n'}) }
