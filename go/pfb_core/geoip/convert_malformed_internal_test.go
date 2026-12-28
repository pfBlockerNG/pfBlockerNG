package geoip

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// us is a record of a country with the ISO code US on the continent code, with those English names. A test changes one of them.
func us(id int, continent, continentName, name string) map[string]any {
	return map[string]any{
		"continent": map[string]any{"code": continent, "names": map[string]any{"en": continentName}},
		"country":   map[string]any{"geoname_id": id, "iso_code": "US", "names": map[string]any{"en": name}},
	}
}

// recordRoot is conversionRoot with a database of these records, in the networks 3.0.0.0/8, 4.0.0.0/8 and so on.
func recordRoot(t *testing.T, records ...map[string]any) (Conversion, *bytes.Buffer) {
	t.Helper()
	c, log := conversionRoot(t, testNetworks)
	var networks []geoiptest.Network
	for i, r := range records {
		networks = append(networks, geoiptest.Network{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(3 + i)}), 8), Record: r})
	}
	geoiptest.Write(t, c.DB, []any{"en"}, networks)
	return c, log
}

// A name that spans lines would forge or break the continent files split() reads line by line (#4127), and the geo-catalog cannot carry one
// that is not UTF-8: the conversion refuses the database and the previous generation stays.
func TestAMalformedNameKeepsThePreviousGeneration(t *testing.T) {
	for name, record := range map[string]map[string]any{
		"country name with a LF":   us(6252001, "NA", "North America", "United\n# ISO Code: CN"),
		"continent name with a CR": us(6252001, "NA", "North\rAmerica", "United States"),
		"country name not UTF-8":   us(6252001, "NA", "North America", "United\xff States"),
		"continent name not UTF-8": us(6252001, "NA", "North\xff America", "United States"),
	} {
		t.Run(name, func(t *testing.T) {
			c, log := recordRoot(t, record)
			if c.Run(context.Background()) {
				t.Fatalf("a malformed name published:\n%s", log)
			}
			assertPrevious(t, c)
			want := " [ MAXMIND UPDATE FAIL, malformed name in GeoLite2-Country.mmdb, using previous Country code database ]\n"
			if !strings.HasSuffix(log.String(), want) {
				t.Errorf("log = %q, want it to end %q", log, want)
			}
		})
	}
}

// A country name that holds header text on one line forges no header: the split matches a header only at the start of
// its line, so no list is emptied (#4127).
func TestACountryNameHoldingHeaderTextEmptiesNoList(t *testing.T) {
	c, log := recordRoot(t, us(6252001, "NA", "North America", "Total Networks: 0"))
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	if b, _ := os.ReadFile(filepath.Join(c.CCDir, "US_v4.txt")); string(b) != "3.0.0.0/8\n" {
		t.Errorf("US_v4.txt = %q, want its network", b)
	}
}

// A database none of whose countries has a continent file to go in would publish lists without MaxMind's networks (#4125): the conversion
// fails and the previous generation stays.
func TestAConversionThatPlacesNoCountryKeepsThePreviousGeneration(t *testing.T) {
	for name, record := range map[string]map[string]any{
		"unknown continent": us(6252001, "XX", "Atlantis", "United States"),
		"no country":        {"continent": map[string]any{"code": "NA", "names": map[string]any{"en": "North America"}}},
	} {
		t.Run(name, func(t *testing.T) {
			c, log := recordRoot(t, record)
			if c.Run(context.Background()) {
				t.Fatalf("published:\n%s", log)
			}
			assertPrevious(t, c)
			want := " [ MAXMIND UPDATE FAIL, no MaxMind country has a continent file, using previous Country code database ]\n"
			if !strings.HasSuffix(log.String(), want) {
				t.Errorf("log = %q, want it to end %q", log, want)
			}
		})
	}
}

// One country with a continent is enough: the conversion publishes, and logs the others, the continent's name cut and without its control
// characters.
func TestACountryOfAnUnknownContinentIsLoggedAndLeftOut(t *testing.T) {
	odd := us(1, "XX", "\x1b[31m\u009b"+strings.Repeat("N", 5000), "Atlantis")
	odd["country"].(map[string]any)["iso_code"] = "XA"
	c, log := recordRoot(t, us(6252001, "NA", "North America", "United States"), odd)
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	if b, _ := os.ReadFile(filepath.Join(c.CCDir, "US_v4.txt")); string(b) != "3.0.0.0/8\n" {
		t.Errorf("US_v4.txt = %q", b)
	}
	if n := strings.Count(log.String(), "Failed to create Continent file: "); n != 2 { // one a family
		t.Errorf("the log names the country %d times, want 2:\n%.600s", n, log)
	}
	if strings.ContainsAny(log.String(), "\x1b\u009b") || strings.Count(log.String(), "N") > 2*logValueMax {
		t.Errorf("log = %.600q, want the name cut and escaped", log)
	}
	if _, err := os.Stat(filepath.Join(c.CCDir, "XA_v4.txt")); err == nil {
		t.Error("XA_v4.txt was published")
	}
}

// A country under many geoname ids is written to its continent file once.
func TestACountryRepeatedUnderManyGeonameIdsIsWrittenOnce(t *testing.T) {
	var records []map[string]any
	for i := range 20 {
		records = append(records, us(1000+i, "NA", "North America", "United States"))
	}
	c, log := recordRoot(t, records...)
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	b, _ := os.ReadFile(filepath.Join(c.CCDir, "North_America_v4.txt"))
	if n, m := strings.Count(string(b), "# ISO Code: US\n"), strings.Count(string(b), "\n3.0.0.0/8\n"); n != 1 || m != 1 {
		t.Errorf("the US header is written %d times and its first network %d times, want once each", n, m)
	}
}

// Every network of a record is in its country's list, and maxmind_ver counts each that is registered in another country.
func TestEveryNetworkOfARecordIsListedAndCounted(t *testing.T) {
	c, log := conversionRoot(t, "1.0.0.0/8,CN,US\n3.0.0.0/8,CN,US\n4.0.0.0/8,US,US\n5.0.0.0/8,CN,US\n")
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	b, _ := os.ReadFile(filepath.Join(c.LogDir, "maxmind_ver"))
	if want := "Duplicate Represented IP4 Networks: 3\n"; !strings.HasSuffix(string(b), want) {
		t.Errorf("maxmind_ver = %q, want it to end %q", b, want)
	}
	b, _ = os.ReadFile(filepath.Join(c.CCDir, "CN_v4.txt"))
	if want := "1.0.0.0/8\n3.0.0.0/8\n5.0.0.0/8\n"; string(b) != want {
		t.Errorf("CN_v4.txt = %q, want %q", b, want)
	}
}

// A country of the database that has IPv6 networks alone is still offered under Proxy and Satellite.
func TestACountryWithIPv6NetworksAloneIsListedUnderProxyAndSatellite(t *testing.T) {
	c, log := conversionRoot(t, "1.0.0.0/8,CN,CN\n2600::/12,US,US\n")
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	b, _ := os.ReadFile(filepath.Join(c.CCDir, "Proxy_and_Satellite_v4.txt"))
	for _, iso := range []string{"A1_US_rep", "A2_US_rep"} {
		if n := strings.Count(string(b), "# ISO Code: "+iso+"\n"); n != 1 {
			t.Errorf("%s is listed %d times, want once", iso, n)
		}
	}
}

// A country or a continent that has no name in the language of the lists takes its names from the built-in list.
func TestACountryWithoutANameTakesTheBuiltInOne(t *testing.T) {
	canada := us(6251999, "NA", "North America", "Canada")
	canada["country"].(map[string]any)["iso_code"] = "CA"
	for what, r := range map[string]map[string]any{
		"country":   us(6252001, "NA", "North America", ""),
		"continent": us(6252001, "NA", "", "Forged"),
	} {
		c, log := recordRoot(t, canada, r)
		if !c.Run(context.Background()) {
			t.Fatalf("no name of the %s: conversion failed:\n%s", what, log)
		}
		b, _ := os.ReadFile(filepath.Join(c.CCDir, "North_America_v4.txt"))
		if want := "# Country: United States [6252001]\n# ISO Code: US_rep\n"; !strings.Contains(string(b), want) {
			t.Errorf("no name of the %s: North America = %.600q, want %q in it", what, b, want)
		}
	}
}

// Top Spammers names the last geoname id of a country that has many, whatever the run.
func TestTopSpammersNamesTheLastIdOfACountry(t *testing.T) {
	var records []map[string]any
	for i := range 20 {
		r := us(1000+i, "AS", "Asia", "China")
		r["country"].(map[string]any)["iso_code"] = "CN"
		records = append(records, r)
	}
	c, log := recordRoot(t, records...)
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	b, _ := os.ReadFile(filepath.Join(c.CCDir, "Top_Spammers_v4.info"))
	if !strings.Contains(string(b), "# Country: China (1019)\n# ISO Code: CN\n") {
		t.Errorf("Top Spammers = %q, want China with the id 1019", b)
	}
}

// The entries that carry no geoname id (the Proxy and Satellite placeholders) are written once too: no ISO header
// repeats in a continent file, however many networks name its country.
func TestAPlaceholderEntryIsWrittenOncePerContinentFile(t *testing.T) {
	c, log := conversionRoot(t, testNetworks+"4.0.0.0/8,US,CN,proxy\n5.0.0.0/8,US,CN,proxy\n6.0.0.0/8,CN,US,satellite\n")
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	b, err := os.ReadFile(filepath.Join(c.CCDir, "Proxy_and_Satellite_v4.txt"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for line := range strings.Lines(string(b)) {
		if strings.HasPrefix(line, "# ISO Code: ") {
			seen[line]++
		}
	}
	if seen["# ISO Code: A1_US\n"] != 1 || seen["# ISO Code: A1_CN_rep\n"] != 1 || seen["# ISO Code: A2_CN\n"] != 1 {
		t.Errorf("headers = %v, want A1_US, A1_CN_rep and A2_CN once each", seen)
	}
	for header, n := range seen {
		if n > 1 {
			t.Errorf("%q is written %d times, want once", header, n)
		}
	}
}
