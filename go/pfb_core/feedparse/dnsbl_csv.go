package feedparse

import (
	"io"
	"os"
	"strings"
)

// CSVScript names the pre-script of the feeds bundle that takes the names out of the download at path, "" when its first row is of no
// CSV format that has one: Core reads no columns itself (issue #6138).
func CSVScript(path string) (script string) {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	_ = eachLine(f, func(line string, _, _ bool) error { // a line too long comes as "", and the parser goes on after it too
		line = scrubLine(line)
		switch {
		case strings.HasPrefix(line, "#") || isSkippableControlLine(line):
			return nil
		case strings.HasPrefix(line, "phish_id,url,"):
			script = "dnsbl_pre_pfB_PhishTank.star"
		case strings.HasPrefix(line, "Indicator type,Indicator,Description"):
			script = "dnsbl_pre_pfB_AlienVault_OTX.star"
		case strings.HasPrefix(line, "domain, category, score"):
			script = "dnsbl_pre_pfB_ET_IQRisk.star"
		case strings.Count(line, ",") >= 3 && // its four columns: an address or a comment may name the site too
			(strings.Contains(line, ",http://osint.bambenekconsulting.com/") || strings.Contains(line, ",https://osint.bambenekconsulting.com/")):
			script = "dnsbl_pre_pfB_Bambenek.star"
		}
		return io.EOF // the first row says it
	})
	return script
}

// isColumns reports a row of three or more columns between commas. An address with a scheme may hold commas itself, but no blank. Commas in a
// comment do not count, unless one stands before it too: then the '#' is in a column, such as in PhishTank's addresses (issue #5525).
func isColumns(row string) bool {
	line := strBefore(row, " #")
	return strings.Count(row, ",") >= 2 && strings.Contains(line, ",") && (schemeLen(line) == 0 || strings.Contains(phpTrim(line), " "))
}
