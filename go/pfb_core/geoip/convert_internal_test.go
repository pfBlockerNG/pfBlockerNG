package geoip

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// testNetworks are the rows of a small database (geoiptest.WriteCountries).
const testNetworks = "3.0.0.0/15,US,US\n1.0.1.0/24,CN,CN\n2600::/12,US,US\n"

// previousGeneration is the generation conversionRoot publishes before the run, as a conversion names it.
const previousGeneration = ".cc.1.00000000"

// conversionRoot is a share whose database has the given networks, and a previous generation the country folder links to.
func conversionRoot(t *testing.T, networks string) (Conversion, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "share"), 0o700); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(root, "share", "GeoLite2-Country.mmdb")
	geoiptest.WriteCountries(t, db, networks)
	for name, content := range map[string]string{
		previousGeneration + "/US_v4.txt":   "192.0.2.0/24\n",
		previousGeneration + "/.geoip_isos": "previous\n",
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(previousGeneration, filepath.Join(root, "cc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "log"), 0o700); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	return Conversion{DB: db, CCDir: filepath.Join(root, "cc"), LogDir: filepath.Join(root, "log"), Locale: "en",
		Now: time.Date(2026, 11, 20, 9, 15, 0, 0, time.FixedZone("x", 3600)), Log: &log}, &log
}

// assertPrevious checks the country folder still links to the previous generation, unchanged, and nothing staged is
// left beside it.
func assertPrevious(t *testing.T, c Conversion) {
	t.Helper()
	if to, err := os.Readlink(c.CCDir); err != nil || to != previousGeneration {
		t.Errorf("cc links to %q, %v; want %s", to, err, previousGeneration)
	}
	if b, err := os.ReadFile(filepath.Join(c.CCDir, "US_v4.txt")); err != nil || string(b) != "192.0.2.0/24\n" {
		t.Errorf("US_v4.txt = %q, %v; want the previous list", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(c.CCDir, ".geoip_isos")); err != nil || string(b) != "previous\n" {
		t.Errorf(".geoip_isos = %q, %v; want the previous list", b, err)
	}
	assertBeside(t, c, previousGeneration)
}

// assertBeside checks the country folder's parent holds the share, the log, the link and the named generations, and
// nothing else (the lock file aside).
func assertBeside(t *testing.T, c Conversion, generations ...string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(c.CCDir))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		if e.Name() != ".cc.lock" {
			got = append(got, e.Name())
		}
	}
	want := append([]string{"cc", "log", "share"}, generations...)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("beside the country folder: %v, want %v", got, want)
	}
}

func TestARunWhoseContextEndedPublishesNothing(t *testing.T) {
	c, _ := conversionRoot(t, testNetworks)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if c.Run(ctx) {
		t.Fatal("a run whose context ended succeeded")
	}
	assertPrevious(t, c)
}

func TestTheContinentFilesCarryTheRunsLocalTime(t *testing.T) {
	c, log := conversionRoot(t, testNetworks)
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	b, err := os.ReadFile(filepath.Join(c.CCDir, "North_America_v4.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "# Generated from MaxMind Inc. on: 2026-11-20 09:15:00\n# Continent IPv4: North America\n"; !strings.HasPrefix(string(b), want) {
		t.Errorf("North_America_v4.txt starts %.120q, want %q", b, want)
	}
	if b, _ := os.ReadFile(filepath.Join(c.CCDir, "US_v4.txt")); string(b) != "3.0.0.0/15\n" {
		t.Errorf("US_v4.txt = %q", b)
	}
}

// The log lines the former PHP pfblockerng_uc_countries() wrote, as it wrote them, apart from the reason why it converts nothing.
func TestTheLogIsTodays(t *testing.T) {
	c, log := conversionRoot(t, testNetworks)
	if !c.Run(context.Background()) {
		t.Fatalf("conversion failed:\n%s", log)
	}
	if want := "Country code update Start\n Processing ISO IPv4 Continent/Country Data\n Processing ISO IPv6 Continent/Country Data\n"; log.String() != want {
		t.Errorf("log = %q, want %q", log, want)
	}

	c, log = conversionRoot(t, testNetworks)
	c.Locale = "xx"
	if c.Run(context.Background()) {
		t.Fatal("a database without the names of the locale converted")
	}
	if want := "Country code update Start\n [ MAXMIND UPDATE FAIL, no names in the language xx, using previous Country code database ]\n"; log.String() != want {
		t.Errorf("log = %q, want %q", log, want)
	}
}

// A database that cannot be read whole converts nothing, and the previous generation stays: missing, a folder, cut short, with a damaged
// tree, which would lose the networks after the damage, or with a crafted one, which has too many networks for its size.
func TestADatabaseThatCannotBeReadKeepsThePreviousGeneration(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, db string){
		"missing": func(t *testing.T, db string) { os.Remove(db) },
		"a folder": func(t *testing.T, db string) {
			os.Remove(db)
			os.Mkdir(db, 0o700)
		},
		"cut short":    func(t *testing.T, db string) { os.Truncate(db, 100) },
		"damaged tree": func(t *testing.T, db string) { geoiptest.DamageTree(t, db) },
		"crafted tree of 2^24 networks": func(t *testing.T, db string) {
			geoiptest.ShareTree(t, db, geoiptest.WriteCountries, "1.0.0.0/24,CN,CN\n")
		},
		"damaged tree of IPv4 networks alone": func(t *testing.T, db string) {
			geoiptest.WriteCountries(t, db, "1.0.0.0/8,CN,CN\n3.0.0.0/8,US,US\n")
			geoiptest.DamageTree(t, db)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, log := conversionRoot(t, testNetworks)
			damage(t, c.DB)
			if c.Run(context.Background()) {
				t.Fatalf("converted:\n%s", log)
			}
			assertPrevious(t, c)
			if want := " [ MAXMIND UPDATE FAIL, the database cannot be read, using previous Country code database ]\n"; !strings.HasSuffix(log.String(), want) {
				t.Errorf("log = %q, want it to end %q", log, want)
			}
		})
	}
}

// "Continent data [ X ] not found" is logged as pfblockerng_get_countries() logs it: once the continent's name has been
// read from either family's file, a missing file of the other family is not reported. A forged header in Africa's IPv6
// file removes Asia_v6.txt before its pass (the conversion refuses names that could forge one, #4127).
func TestAMissingContinentFileIsLoggedAsToday(t *testing.T) {
	var log bytes.Buffer
	Conversion{Log: &log}.split(stage{
		"Asia_v4.txt":   []byte("# Continent IPv4: Asia\n"),
		"Asia_v6.txt":   []byte("# Continent IPv6: Asia\n"),
		"Africa_v4.txt": []byte("# Continent IPv4: Africa\n"),
		"Africa_v6.txt": []byte("# Continent IPv6: Africa\n# ISO Code: Asia\n2c0f::/32\n"),
	})
	if strings.Contains(log.String(), "Continent data [ Asia ]") || strings.Contains(log.String(), "Continent data [ Africa ]") {
		t.Errorf("log = %q, want no missing-continent line for Asia or Africa", log.String())
	}
}
