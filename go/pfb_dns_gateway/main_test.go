package main

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
)

// pfb-dns's paths are the ones the rc line, PHP and the Logs page rely on where the rc line passes no flag.
func TestPfbDnsGivesTheGatewayPfSensePaths(t *testing.T) {
	setPfSensePaths()
	want := map[string]string{
		"tls-pem": "/var/etc/pfb_dns/tls.pem", "ctl-socket": "/var/run/pfb_dns/ctl.sock", "module-dir": "/var/unbound",
		"unbound-conf": "/var/unbound/unbound.conf", "log-dir": "/var/log/pfblockerng",
		"maxmind-db": "/usr/local/share/GeoIP/GeoLite2-Country.mmdb",
	}
	got := map[string]string{
		"tls-pem": dns.Paths.TLSPEM, "ctl-socket": dns.Paths.CtlSocket, "module-dir": dns.Paths.ModuleDir,
		"unbound-conf": dns.Paths.UnboundConf, "log-dir": dns.Paths.LogDir, "maxmind-db": dns.Paths.MaxmindDB,
	}
	for flag, path := range want {
		if got[flag] != path {
			t.Errorf("--%s defaults to %q, want %q", flag, got[flag], path)
		}
	}
}
