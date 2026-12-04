package dns

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// #4303: the GeoIP database DNS Reply Logging reads arrives as Paths.MaxmindDB (Core names no pfSense path), and the decider
// boots with it.
func TestStartBootsTheDeciderWithTheMaxmindDatabaseOfThePaths(t *testing.T) {
	cfg, logs := lifecycleConfig(t)
	cfg.maxmindDB = (&Gateway{paths: Paths{MaxmindDB: "/some/GeoLite2-Country.mmdb"}}).config(&Config{}, decider.Options{}, nil).maxmindDB
	var got decider.Options
	cfg.open = func(opts decider.Options) (frontend, error) { got = opts; return echoFrontend{}, nil }
	srv, err := startBound(cfg, logs.logf)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.shutdown()
	if got.MaxmindDB != "/some/GeoLite2-Country.mmdb" {
		t.Fatalf("the decider was booted with MaxmindDB %q, want /some/GeoLite2-Country.mmdb", got.MaxmindDB)
	}
}
