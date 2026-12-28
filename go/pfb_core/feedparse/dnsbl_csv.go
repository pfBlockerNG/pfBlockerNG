package feedparse

import (
	"bufio"
	"os"
	"strings"
)

// CSVScript names the pre-script of the feeds bundle that takes the names out of the download at path, "" when its first row is of no
// CSV format that has one: Core reads no columns itself (issue #6138).
func CSVScript(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	for lines := bufio.NewScanner(f); lines.Scan(); {
		line := scrubLine(stripBOM(lines.Text()))
		switch {
		case strings.HasPrefix(line, "#") || isSkippableControlLine(line):
			continue
		case strings.HasPrefix(line, "phish_id,url,"):
			return "dnsbl_pre_pfB_PhishTank.star"
		case strings.HasPrefix(line, "Indicator type,Indicator,Description"):
			return "dnsbl_pre_pfB_AlienVault_OTX.star"
		case strings.HasPrefix(line, "domain, category, score"):
			return "dnsbl_pre_pfB_ET_IQRisk.star"
		case isColumns(line) && strings.Contains(line, "osint.bambenekconsulting.com"):
			return "dnsbl_pre_pfB_Bambenek.star"
		}
		return ""
	}
	return ""
}

// isColumns reports a row of three or more columns between commas. An address with a scheme may hold commas itself.
func isColumns(line string) bool {
	return strings.Count(line, ",") >= 2 && schemeLen(line) == 0
}
