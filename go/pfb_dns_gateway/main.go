// pfb-dns, the pfB-DNS program, until Core hosts DNS itself (#4303 slice B): the gateway lives in Core's package dns, which
// names no pfSense path, so this program gives it pfSense's paths as the defaults of its path flags.
package main

import (
	"os"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
)

// setPfSensePaths gives the gateway's path flags the pfSense defaults they had before it moved into Core.
func setPfSensePaths() {
	dns.Paths.TLSPEM = "/var/etc/pfb_dns/tls.pem" // the certificate and key pfBlockerNG writes from the pfB-DNS settings' selection: root only
	dns.Paths.CtlSocket = "/var/run/pfb_dns/ctl.sock"
	dns.Paths.ModuleDir = "/var/unbound" // the DNSBL module's ini, manifest and feed files
	dns.Paths.UnboundConf = "/var/unbound/unbound.conf"
	dns.Paths.LogDir = "/var/log/pfblockerng" // dnsbl.log and dns_reply.log, where pfBlockerNG reads them
	dns.Paths.MaxmindDB = "/usr/local/share/GeoIP/GeoLite2-Country.mmdb"
}

func main() {
	setPfSensePaths()
	os.Exit(dns.Main(os.Args[1:], os.Stderr))
}
