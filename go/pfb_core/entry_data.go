package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// isoCodes finds the codes in the ISO list of the country folder: "DE [ Germany ],DE_rep [ Germany ],Africa [Continent]".
var isoCodes = regexp.MustCompile(`(?:^|,)([A-Za-z0-9_]+) \[`)

// entryData is the settings store's check of the entries that Core's own data makes (issue #6119): the ISO list of the country folder, the
// ASN table, whose rows start with the AS number, and the files of the DNSBL Category providers in the database folder. Data that cannot be
// read counts as none.
func entryData(ccDir, asnTable, dbDir string) settings.DataCheck {
	return func(kind, ref string) (named, loaded bool) {
		switch kind {
		case "country":
			f, err := openOwn(filepath.Join(ccDir, ".geoip_isos"), "the ISO list")
			if ccDir == "" || f == nil || err != nil {
				return false, false
			}
			defer f.Close()
			list, _ := io.ReadAll(io.LimitReader(f, maxLogPreview))
			for _, code := range isoCodes.FindAllStringSubmatch(string(list), -1) {
				named, loaded = named || code[1] == ref, true
			}
		case "asn":
			f, err := openOwn(asnTable, "the ASN table")
			if asnTable == "" || f == nil || err != nil {
				return false, false
			}
			defer f.Close()
			lines := bufio.NewScanner(f)
			lines.Buffer(nil, maxASNLine)
			for !named && lines.Scan() {
				number, _, _ := strings.Cut(lines.Text(), " ")
				named, loaded = number == ref, true
			}
		case "category":
			provider, category, _ := strings.Cut(ref, "/") // the schema's form: neither has a dot or a slash
			if dbDir == "" {
				return false, false
			}
			files, _ := filepath.Glob(filepath.Join(dbDir, provider, provider+"_*"))
			_, err := os.Lstat(filepath.Join(dbDir, provider, provider+"_"+strings.ReplaceAll(category, "-", "_")))
			return err == nil, len(files) > 0
		}
		return named, loaded
	}
}
