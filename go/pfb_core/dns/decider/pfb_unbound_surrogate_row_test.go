// A lone surrogate in a row's name cannot be encoded as UTF-8 by Python's log writers: the decider carries it as its
// three-byte WTF-8 encoding and rowEncodeError names it as Python's codec does.
package decider

import "testing"

func TestRowEncodeErrorNamesTheSurrogatesAsPythonsUTF8CodecDoes(t *testing.T) {
	cases := []struct {
		name string
		row  string
		want string // "" is a row the codec encodes
	}{
		{"a plain row", "ok", ""},
		{"a character above the BMP is one character", "\U0001f600é", ""},
		{"one surrogate", "x\xed\xa0\x80y", "'utf-8' codec can't encode character '\\ud800' in position 1: surrogates not allowed"},
		{"a surrogate first", "\xed\xa0\x80", "'utf-8' codec can't encode character '\\ud800' in position 0: surrogates not allowed"},
		{"a low surrogate", "a\xed\xbf\xbfz", "'utf-8' codec can't encode character '\\udfff' in position 1: surrogates not allowed"},
		{"a pair is two unencodable characters in a run", "ab\xed\xa0\x80\xed\xb0\x80cd", "'utf-8' codec can't encode characters in position 2-3: surrogates not allowed"},
		{"a run of three", "\xed\xa0\x80\xed\xa0\x80\xed\xa0\x80", "'utf-8' codec can't encode characters in position 0-2: surrogates not allowed"},
		{"the first run is the one named", "a\xed\xa0\x80b\xed\xb0\x80", "'utf-8' codec can't encode character '\\ud800' in position 1: surrogates not allowed"},
		{"positions count characters, not bytes", "\U0001f600é\xed\xa0\x80", "'utf-8' codec can't encode character '\\ud800' in position 2: surrogates not allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := rowEncodeError(tc.row)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("rowEncodeError(%q) = %v, want none", tc.row, err)
			case tc.want != "" && (err == nil || err.Error() != tc.want):
				t.Errorf("rowEncodeError(%q) = %v, want %q", tc.row, err, tc.want)
			}
		})
	}
}
