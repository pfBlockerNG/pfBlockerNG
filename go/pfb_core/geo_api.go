package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"
)

// maxASNMatches is how many table lines SearchASN answers: the category editor's autocomplete shows 20. maxASNLine is
// the longest line it reads: far past any AS name, where the scanner's default 64 KiB is not, and still small to answer.
const (
	maxASNMatches = 20
	maxASNLine    = 256 << 10
)

// wrapGeo adds SearchASN and GetGeoISOs (#4453): the category editor's ASN search and its GeoIP source list, read from
// the ASN table and the country folder Core writes, so root never opens them.
func (l *logFiles) wrapGeo(methods map[string]method) {
	methods["SearchASN"] = method{call: func(ctx context.Context, params []byte) (any, error) {
		var p struct {
			Term string `json:"term"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		if p.Term == "" {
			return nil, newError(codeInvalidArgument, "no term to search for", fieldError{Field: "term", Message: "is required"})
		}
		asns := []string{}
		f, err := openOwn(l.asnTable, "the ASN table")
		if f == nil {
			return map[string]any{"asns": asns}, err
		}
		defer f.Close()
		fold := cases.Fold() // full folding: a final sigma matches a capital one, and ß matches SS
		term := fold.String(p.Term)
		lines := bufio.NewScanner(f)
		lines.Buffer(nil, maxASNLine)
		for len(asns) < maxASNMatches && lines.Scan() && ctx.Err() == nil {
			if line := lines.Text(); strings.Contains(foldRow(fold, line), term) {
				asns = append(asns, line)
			}
		}
		if err := errors.Join(lines.Err(), ctx.Err()); err != nil {
			return nil, newError(codeInternal, "the ASN table cannot be read: "+err.Error())
		}
		return map[string]any{"asns": asns}, nil
	}}
	methods["GetGeoISOs"] = method{call: func(_ context.Context, params []byte) (any, error) {
		if err := decodeParams(params, &struct{}{}); err != nil {
			return nil, err
		}
		if l.ccDir == "" { // no GeoIP folder: never a name read against the working directory
			return map[string]any{"isos": ""}, nil
		}
		f, err := openOwn(filepath.Join(l.ccDir, ".geoip_isos"), "the ISO list")
		if f == nil {
			return map[string]any{"isos": ""}, err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxLogPreview))
		if err != nil {
			return nil, newError(codeInternal, "the ISO list cannot be read: "+err.Error())
		}
		return map[string]any{"isos": strings.TrimSpace(string(b))}, nil
	}}
}

// openOwn opens a file Core writes for a method that names none: nil and no error when it is missing, and an internal
// error when it is a link or no regular file, as the caller cannot have named it wrong.
func openOwn(path, what string) (*os.File, error) {
	f, _, err := openRegular(path)
	var e *apiError
	if errors.As(err, &e) && e.Code == codeNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, newError(codeInternal, what+" cannot be opened: it is a link, no regular file, or unreadable")
	}
	return f, nil
}

// foldRow folds an ASN table row as fold does. Full folding of ASCII is lowercasing, which is several times faster, and
// almost every row is ASCII: a search for an absent name reads the whole table, within the page's timeout on a small box.
func foldRow(fold cases.Caser, row string) string {
	for i := range len(row) {
		if row[i] >= utf8.RuneSelf {
			return fold.String(row)
		}
	}
	return strings.ToLower(row)
}
