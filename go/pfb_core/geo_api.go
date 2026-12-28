package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
)

// maxASNMatches is how many table lines SearchASN answers: the category editor's autocomplete shows 20. maxASNLine is
// the longest line it reads: far past any AS name, where the scanner's default 64 KiB is not, and still small to answer.
const (
	maxASNMatches = 20
	maxASNLine    = 256 << 10
)

// asnDatabase is the ASN database in --geoip-dir, as an Update leaves it. The country database of the lookups is beside the country lists
// (geoip.Lookup).
const asnDatabase = "asn.mmdb"

// wrapGeo adds SearchASN and GetGeoISOs (#4453): the category editor's ASN search and its GeoIP source list, read from
// the ASN table and the country folder Core writes, so root never opens them. It also adds GeoLookup (#4724): the country and the AS of an address, for the Reports pages.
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
	methods["GeoLookup"] = method{call: func(_ context.Context, params []byte) (any, error) {
		var p struct {
			Address string `json:"address"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		if a, err := netip.ParseAddr(p.Address); err != nil || a.Zone() != "" {
			return nil, newError(codeInvalidArgument, "no address to look up", fieldError{Field: "address", Message: "must be an IPv4 or IPv6 address"})
		}
		found := map[string]any{"country": "", "asn": ""}
		for _, db := range []struct {
			field, path, what string
			look              func(db, ip string) (string, error)
		}{{"country", filepath.Join(l.ccDir, geoip.Lookup), "the GeoIP database", geoip.Country},
			{"asn", filepath.Join(l.geoipDir, asnDatabase), "the ASN database", geoip.ASN}} {
			if l.geoipDir == "" {
				break
			}
			answer, err := db.look(db.path, p.Address)
			if err != nil && !errors.Is(err, fs.ErrNotExist) { // one that is missing has nothing: the user set none up
				return nil, newError(codeInternal, db.what+" cannot be read") // the error names its path
			}
			found[db.field] = answer
		}
		return found, nil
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
