package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
)

// maxASNMatches is how many table lines SearchASN answers: the category editor's autocomplete shows 20.
const maxASNMatches = 20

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
		f, _, err := openRegular(l.asnTable)
		if notFound(err) {
			return map[string]any{"asns": asns}, nil
		}
		if err != nil {
			return nil, err
		}
		defer f.Close()
		term := strings.ToLower(p.Term)
		lines := bufio.NewScanner(f)
		for len(asns) < maxASNMatches && lines.Scan() && ctx.Err() == nil {
			if line := lines.Text(); line != "" && strings.Contains(strings.ToLower(line), term) {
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
		f, _, err := openRegular(filepath.Join(l.ccDir, ".geoip_isos"))
		if notFound(err) {
			return map[string]any{"isos": ""}, nil
		}
		if err != nil {
			return nil, err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxLogPreview))
		if err != nil {
			return nil, newError(codeInternal, "the ISO list cannot be read: "+err.Error())
		}
		return map[string]any{"isos": strings.TrimSpace(string(b))}, nil
	}}
}

// notFound is whether err is openRegular's answer for a missing file.
func notFound(err error) bool {
	var e *apiError
	return errors.As(err, &e) && e.Code == codeNotFound
}
