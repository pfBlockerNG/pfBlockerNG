package dns

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// #4303: the GeoIP database DNS Reply Logging reads arrives as --maxmind-db (Core names no pfSense path), and the decider
// boots with it.
func TestStartBootsTheDeciderWithTheMaxmindDatabaseOfTheFlag(t *testing.T) {
	parsed, err := parseConfig([]string{"--listen", "127.0.0.1", "--maxmind-db", "/some/GeoLite2-Country.mmdb"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg, logs := lifecycleConfig(t)
	cfg.maxmindDB = parsed.maxmindDB
	var got decider.Options
	cfg.open = func(opts decider.Options) (frontend, error) { got = opts; return echoFrontend{}, nil }
	srv, err := start(cfg, logs.logf)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.shutdown()
	if got.MaxmindDB != "/some/GeoLite2-Country.mmdb" {
		t.Fatalf("the decider was booted with MaxmindDB %q, want /some/GeoLite2-Country.mmdb", got.MaxmindDB)
	}
}
