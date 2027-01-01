package decider

import "strings"

// nameMask is the name of an Adblock rule with an asterisk, which stands for any text, none and dots too (issue #6796). It is no regular
// expression: a query tries every rule of a list, and a search for the pieces costs a small part of one.
type nameMask struct {
	text   string   // the name behind "||", or behind "|" for one that the start of the asked name must match
	pieces []string // what stands between the asterisks, at least two
	exact  bool
}

func newNameMask(text string) *nameMask {
	name, below := strings.CutPrefix(text, "||")
	return &nameMask{text: text, pieces: strings.Split(strings.TrimPrefix(name, "|"), "*"), exact: !below}
}

// match reports whether the mask takes in name, in lower case, or for one that is not exact a name above it.
func (m *nameMask) match(name string) bool {
	last := len(m.pieces) - 1
	if !strings.HasSuffix(name, m.pieces[last]) {
		return false
	}
	name = name[:len(name)-len(m.pieces[last])]
	for {
		if rest, ok := strings.CutPrefix(name, m.pieces[0]); ok && holdsInOrder(rest, m.pieces[1:last]) {
			return true
		}
		dot := strings.IndexByte(name, '.')
		if m.exact || dot < 0 {
			return false
		}
		name = name[dot+1:]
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
	host = strings.Trim(host, ".")
	if strings.Trim(host, "*.-_") == "" || strings.Contains(host, ".") && strings.Trim(host, "0123456789.*") == "" {
		return "", "shape"
	}
	if _, bucket = normaliseVerdict(strings.ReplaceAll(host, "*", "x"), true); bucket != "" {
		return "", bucket
	}
	if exact {
		return "|" + strings.ToLower(host), ""
	}
	return "||" + strings.ToLower(host), ""
}
