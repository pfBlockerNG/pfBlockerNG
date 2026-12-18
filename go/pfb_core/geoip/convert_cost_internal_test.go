package geoip

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// What one GeoLite2 download can make the conversion write and read is bounded by the shape of its rows, not by the
// values in them.

// A country the Locations file repeats under many geoname ids is written to its continent file once: the file is no
// larger than with one row.
func TestACountryRepeatedUnderManyGeonameIdsIsWrittenOnce(t *testing.T) {
	c, log := conversionRoot(t, testBlocks)
	var rows strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&rows, "%d,en,NA,\"North America\",US,\"United States copy %d\",0\n", 1000+i, i)
	}
	writeShare(t, c, "GeoLite2-Country-Locations-en.csv", testLocations+rows.String())
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	for _, family := range []string{"4", "6"} {
		b, err := os.ReadFile(filepath.Join(c.CCDir, "North_America_v"+family+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(b), "# ISO Code: US\n"); n != 1 {
			t.Errorf("IPv%s: the US header is written %d times, want once", family, n)
		}
		if n := strings.Count(string(b), "3.0.0.0/15\n"); n != 1 {
			t.Errorf("IPv%s: the US network is written %d times, want once", family, n)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(c.CCDir, "Asia_v4.txt")); strings.Count(string(b), "# ISO Code: CN\n") != 1 {
		t.Errorf("a country that is not repeated must be written once, as before:\n%s", b)
	}
}

// A non-English Locations file names one continent code per row, and each code is looked up in the English file. The
// English file is read once however many codes the rows name, so what the lookup costs does not grow with the codes
// times the size of that file.
func TestManyDistinctContinentCodesReadTheEnglishFileOnce(t *testing.T) {
	var english strings.Builder
	english.WriteString(testLocations)
	for i := 0; english.Len() < 1<<20; i++ {
		fmt.Fprintf(&english, "%d,en,Y%d,Padding,ZZ,Padding %d,0\n", 100000+i, i%100, i)
	}
	c, log := frenchRoot(t, english.String())
	var rows strings.Builder
	for i := 0; i < 250; i++ {
		fmt.Fprintf(&rows, "%d,fr,Z%d,Continent,XX,Name %d,0\n", 9000+i, i, i)
	}
	writeShare(t, c, "GeoLite2-Country-Locations-fr.csv", frenchLocations+rows.String())
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	ok := c.Run(context.Background())
	runtime.ReadMemStats(&after)
	if !ok {
		t.Fatalf("a Locations file with 250 distinct continent codes did not publish:\n%.600s", log)
	}
	if got := (after.TotalAlloc - before.TotalAlloc) >> 20; got > 96 {
		t.Errorf("the conversion allocated %d MiB for a 1 MiB English file and 250 codes, want a few reads of it", got)
	}
}

// A handful of continent codes, as MaxMind's files have, still convert, each with its English name.
func TestTheContinentCodesOfARealFileStillConvert(t *testing.T) {
	c, log := frenchRoot(t, testLocations)
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	if b, err := os.ReadFile(filepath.Join(c.CCDir, "North_America_v4.txt")); err != nil || !strings.Contains(string(b), "# Continent en: North_America\n") {
		t.Errorf("North_America_v4.txt = %q, %v; want the English name from the English file", b, err)
	}
}

// A Locations file whose rows have no usable continent file makes the conversion log one line per row and family. The
// log lists the first few and counts the rest, so it does not grow with the file, and the conversion still publishes.
func TestManyCountriesWithoutAContinentFileAreLoggedAFewTimesThenCounted(t *testing.T) {
	c, log := conversionRoot(t, testBlocks)
	var rows strings.Builder
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&rows, "%d,en,NA,North-America,US,\"United States copy %d\",0\n", 2000+i, i)
	}
	writeShare(t, c, "GeoLite2-Country-Locations-en.csv", testLocations+rows.String())
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	// 300 rows in each of two families; the cap is for the whole conversion.
	if n := strings.Count(log.String(), "Failed to create Continent file: North-America"); n != maxFailedLogged {
		t.Errorf("the log names %d countries without a continent file, want %d", n, maxFailedLogged)
	}
	if want := fmt.Sprintf("\n %d more countries without a Continent file not listed", 600-maxFailedLogged); !strings.Contains(log.String(), want) {
		t.Errorf("log does not count the countries it left out, want %q:\n%.900s", want, log)
	}
}

// A continent name the continent pages do not read is not written: one file per distinct name, each holding the
// networks of every country under it, would grow with names times networks.
func TestContinentNamesNoPageReadsWriteNoFiles(t *testing.T) {
	c, log := conversionRoot(t, testBlocks)
	var rows strings.Builder
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&rows, "%d,en,NA,Cont_%d,US,\"United States of Cont %d\",0\n", 3000+i, i, i)
	}
	writeShare(t, c, "GeoLite2-Country-Locations-en.csv", testLocations+rows.String())
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	if m, _ := filepath.Glob(filepath.Join(c.CCDir, "Cont_*")); len(m) != 0 {
		t.Errorf("%d files for continent names no page reads, first %s", len(m), m[0])
	}
	if !strings.Contains(log.String(), "Failed to create Continent file: Cont_") {
		t.Errorf("the log does not name the countries it left out:\n%.600s", log)
	}
	if b, _ := os.ReadFile(filepath.Join(c.CCDir, "North_America_v4.txt")); strings.Count(string(b), "# ISO Code: US\n") != 1 {
		t.Errorf("the real continent keeps its country, once:\n%s", b)
	}
}

// What the conversion logs of a continent name it cannot write stays short, whatever the file holds, and holds no
// control byte.
func TestALongContinentNameIsLoggedShortAndWithoutControlBytes(t *testing.T) {
	c, log := conversionRoot(t, testBlocks)
	name := "\x1b[31m" + strings.Repeat("N", 100000)
	writeShare(t, c, "GeoLite2-Country-Locations-en.csv", testLocations+"4000,en,NA,"+name+",US,Name,0\n")
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%.600s", log)
	}
	if len(log.String()) > 4096 || strings.Contains(log.String(), "\x1b") {
		t.Errorf("the log is %d bytes (escape byte: %v), want a short line without control bytes", log.Len(), strings.Contains(log.String(), "\x1b"))
	}
	if !strings.Contains(log.String(), "Failed to create Continent file: ") || strings.Count(log.String(), "N") > 2*logValueMax {
		t.Errorf("the log does not hold a cut of the name:\n%.400s", log)
	}
}

// A C1 control character (the eight-bit escape that starts a control sequence) is logged escaped, not as itself.
func TestAContinentNameWithAC1ControlIsLoggedWithoutIt(t *testing.T) {
	c, log := conversionRoot(t, testBlocks)
	writeShare(t, c, "GeoLite2-Country-Locations-en.csv", testLocations+"4000,en,NA,\u009b31mRed continent,US,Name,0\n")
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%.600s", log)
	}
	if strings.Contains(log.String(), "\u009b") || !strings.Contains(log.String(), "\\u{9B}31mRed continent") {
		t.Errorf("log = %.300q, want the control character escaped", log)
	}
}

// A conversion names at most maxISOCodes distinct countries, of at most maxISOLen bytes each; a Locations file past
// either is refused and the previous generation stays, as for any row the lists could not carry.
func TestTooManyOrTooLongISOCodesRefuseTheConversion(t *testing.T) {
	var many strings.Builder
	for i := 0; i < maxISOCodes+10; i++ {
		fmt.Fprintf(&many, "%d,en,NA,\"North America\",I%d,\"Country %d\",0\n", 5000+i, i, i)
	}
	for name, rows := range map[string]string{
		"distinct codes": many.String(),
		"one long code":  "5000,en,NA,\"North America\"," + strings.Repeat("A", maxISOLen+1) + ",Name,0\n",
	} {
		t.Run(name, func(t *testing.T) {
			c, log := conversionRoot(t, testBlocks)
			writeShare(t, c, "GeoLite2-Country-Locations-en.csv", testLocations+rows)
			if c.Run(context.Background()) {
				t.Fatalf("published:\n%.400s", log)
			}
			assertPrevious(t, c)
			if !strings.Contains(log.String(), "MAXMIND UPDATE FAIL") {
				t.Errorf("log = %.400q, want it to say why", log)
			}
		})
	}
}

// addISOOnce lists a code once however often it is asked, and refuses a Top Spammers entry, which holds a string.
func TestAddISOOnceListsACodeOnce(t *testing.T) {
	cs := &countries{byKey: map[string]*country{}}
	for i := 0; i < 5; i++ {
		for _, code := range []string{"US_rep", "CA_rep"} {
			if err := cs.addISOOnce("k", code); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := cs.byKey["k"].iso; len(got) != 2 || got[0] != "US_rep" || got[1] != "CA_rep" {
		t.Errorf("iso = %v, want US_rep and CA_rep once each", got)
	}
	iso := "CN"
	cs.set("A00001", &country{isoText: &iso})
	if err := cs.addISOOnce("A00001", "CN_rep"); err != errFatal {
		t.Errorf("a Top Spammers entry: err = %v, want errFatal", err)
	}
}

// The entries that carry no geoname id (the Proxy and Satellite placeholders) are written once too: no ISO header
// repeats in a continent file, however many networks name its country.
func TestAPlaceholderEntryIsWrittenOncePerContinentFile(t *testing.T) {
	c, log := conversionRoot(t, testBlocks+
		"4.0.0.0/8,6252001,1814991,,1,0,\n5.0.0.0/8,6252001,1814991,,1,0,\n6.0.0.0/8,1814991,6252001,,0,1,\n")
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	b, err := os.ReadFile(filepath.Join(c.CCDir, "Proxy_and_Satellite_v4.txt"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "# ISO Code: ") {
			seen[line]++
		}
	}
	for header, n := range seen {
		if n > 1 {
			t.Errorf("%q is written %d times, want once", header, n)
		}
	}
}

// The English continent names come from the rows whose locale is en alone, and the first row of a code names it.
func TestEnglishContinentNamesAreTheFirstEnglishRowOfEachCode(t *testing.T) {
	for name, tc := range map[string]struct {
		file string
		want map[string]string
	}{
		"only en rows are read": {
			"1,de,NA,Nordamerika,US,Vereinigte Staaten,0\n2,en,NA,North America,US,United States,0\n",
			map[string]string{"NA": "North America"},
		},
		"the first row of a code wins": {
			"1,en,AS,Asia,CN,China,0\n2,en,AS,Asia Again,JP,Japan,0\n",
			map[string]string{"AS": "Asia"},
		},
		"trailing white space is stripped, a short row is skipped": {
			"1,en,EU,Europe \t,DE,Germany,0\n2,en,AF\n",
			map[string]string{"EU": "Europe"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := frenchRoot(t, locationsHeader+tc.file)
			got := c.englishContinents(filepath.Join(c.Share, "GeoLite2-Country-Locations-fr.csv"))
			if len(got) != len(tc.want) {
				t.Errorf("names = %v, want %v", got, tc.want)
			}
			for code, want := range tc.want {
				if got[code] != want {
					t.Errorf("name of %s = %q, want %q", code, got[code], want)
				}
			}
		})
	}
}

// probeCosts records the scans the conversion reports while fn runs, by kind: the number of scans and what they scanned.
func probeCosts(fn func()) (scans, scanned map[string]int) {
	scans, scanned = map[string]int{}, map[string]int{}
	costProbe = func(kind string, n int) { scans[kind]++; scanned[kind] += n }
	defer func() { costProbe = func(string, int) {} }()
	fn()
	return scans, scanned
}

// addISOOnce is asked once per Blocks row for an entry that can list a few thousand codes: the entry is read into a keyed
// set once, and every later ask is a lookup, so the codes scanned do not grow with the asks.
func TestAddISOOnceScansTheEntryOnceHoweverOftenItIsAsked(t *testing.T) {
	const codes = 2300
	for _, asks := range []int{1, 100000} {
		cs := &countries{byKey: map[string]*country{}}
		scans, scanned := probeCosts(func() {
			for i := 0; i < codes; i++ {
				if err := cs.addISOOnce("proxy", fmt.Sprintf("C%04d", i)); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < asks; i++ {
				if err := cs.addISOOnce("proxy", fmt.Sprintf("C%04d", i%codes)); err != nil {
					t.Fatal(err)
				}
			}
		})
		if n := len(cs.byKey["proxy"].iso); n != codes {
			t.Fatalf("the entry lists %d codes, want %d: a code already listed is not added again", n, codes)
		}
		if scans["iso-scan"] != 1 || scanned["iso-scan"] != 1 {
			t.Errorf("%d asks: %d scans of %d codes, want one scan of the one code listed when it began", asks, scans["iso-scan"], scanned["iso-scan"])
		}
	}
}

// A Top Spammers list is counted once however many Top Spammers entries name it: the number of lists counted is the number
// of lists, not the number of entries over them.
func TestATopSpammersListIsCountedOnceForManyEntries(t *testing.T) {
	counted := func(entries int) int {
		c, log := conversionRoot(t, testBlocks)
		var loc, blk strings.Builder
		loc.WriteString(testLocations + "7,en,NA,\"North America\",Array,Arrayland,0\n")
		for i := 0; i < entries; i++ {
			fmt.Fprintf(&loc, "%dA000,en,NA,\"North America\",Array,Name %d,0\n", i, i)
		}
		blk.WriteString(testBlocks)
		for i := 0; i < 50; i++ {
			fmt.Fprintf(&blk, "10.0.%d.0/24,7,7,,0,0,\n", i)
		}
		writeShare(t, c, "GeoLite2-Country-Locations-en.csv", loc.String())
		writeShare(t, c, "GeoLite2-Country-Blocks-IPv4.csv", blk.String())
		scans, _ := probeCosts(func() {
			if !c.Run(context.Background()) {
				t.Fatalf("conversion failed:\n%.600s", log)
			}
		})
		return scans["top-spammers-count"]
	}
	one, many := counted(1), counted(2000)
	if one == 0 {
		t.Fatal("no Top Spammers list was counted: the scenario does not reach the count")
	}
	if many != one {
		t.Errorf("2000 Top Spammers entries counted %d lists, one entry counted %d: the list is counted once per entry", many, one)
	}
}
