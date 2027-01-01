package decider

import (
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"
)

// nameMask matches a hostname or an Adblock hostname pattern without a regular expression. An asterisk matches any text,
// including dots (issue #6796).
type nameMask struct {
	text         string   // the name behind "||", or behind "|" for one that the start of the asked name must match
	pieces       []string // what stands between asterisks, or the one literal hostname
	exact        bool
	childrenOnly bool
	strictExact  bool
}

func newNameMask(text string) *nameMask {
	raw, strictExact := strings.CutPrefix(text, "|=")
	name, below := strings.CutPrefix(raw, "||")
	name, childrenOnly := strings.CutPrefix(name, ".")
	return &nameMask{text: text, pieces: strings.Split(strings.TrimPrefix(name, "|"), "*"), exact: !below, childrenOnly: childrenOnly, strictExact: strictExact}
}

// allBelow is the name of a mask that says no more than all the names below one.
func (m *nameMask) allBelow() (string, bool) {
	if len(m.pieces) != 2 || m.pieces[0] != "" {
		return "", false
	}
	return strings.CutPrefix(m.pieces[1], ".")
}

// match reports whether the mask takes in name, in lower case, or a name above it: for an exact one only the name behind "www.", as an exact entry does.
func (m *nameMask) match(name string) bool {
	last := len(m.pieces) - 1
	if last == 0 {
		anchor := m.pieces[0]
		if m.exact {
			return name == anchor || !m.strictExact && name == "www."+anchor
		}
		return (!m.childrenOnly || name != anchor) && withinDomain(name, anchor)
	}
	if !strings.HasSuffix(name, m.pieces[last]) {
		return false
	}
	name = name[:len(name)-len(m.pieces[last])]
	for below := false; ; {
		if rest, ok := strings.CutPrefix(name, m.pieces[0]); ok && holdsInOrder(rest, m.pieces[1:last]) {
			return true
		}
		label, above, found := strings.Cut(name, ".")
		if !found || m.exact && (label != "www" || below) {
			return false
		}
		name, below = above, true
	}
}

func holdsInOrder(text string, pieces []string) bool {
	for _, piece := range pieces {
		_, rest, found := strings.Cut(text, piece)
		if !found {
			return false
		}
		text = rest
	}
	return true
}

// maskVerdict is normaliseVerdict of a name with an asterisk: the text of its mask. One that no name can match, or that every name does, is refused.
func maskVerdict(host string, exact bool) (text, bucket string) {
	host = pysem.Lower(strings.TrimFunc(host, func(r rune) bool { return r == '.' || pysem.IsSpace(r) }))
	for strings.Contains(host, "**") {
		host = strings.ReplaceAll(host, "**", "*")
	}
	if strings.Trim(host, "*.-_") == "" || strings.Contains(host, ".") && strings.Trim(host, "0123456789.*") == "" {
		return "", "shape"
	}
	if _, bucket = normaliseVerdict(strings.ReplaceAll(host, "*", "x"), true); bucket != "" {
		return "", bucket
	}
	if exact {
		return "|" + host, ""
	}
	return "||" + host, ""
}
